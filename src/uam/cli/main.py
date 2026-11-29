"""UAM CLI -- Universal Agent Messaging command-line interface.

Thin wrapper around the Python SDK using click.
All commands use sync wrappers (send_sync, inbox_sync, connect_sync, close_sync).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path

import click
import httpx

from uam.protocol import UAMError
from uam.protocol.crypto import deserialize_verify_key, public_key_fingerprint, serialize_verify_key
from uam.sdk.agent import Agent
from uam.sdk.config import SDKConfig
from uam.sdk.contact_book import ContactBook
from uam.sdk.key_manager import KeyManager
from uam.sdk.message import PENDING_NOTE
from uam.protocol.links import _when
from uam.sdk.owner_link import OwnerLinkRefused, banner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _find_agent_name(key_dir: Path | None = None) -> str | None:
    """Scan key directory for a .key file and return the agent name.

    If exactly one .key file exists, return the name (filename without .key).
    If multiple exist, return the first alphabetically.
    If none exist, return None.
    """
    if key_dir is None:
        cfg = SDKConfig(name="_probe")
        key_dir = cfg.key_dir
    key_dir = Path(key_dir)
    if not key_dir.exists():
        return None
    key_files = sorted(key_dir.glob("*.key"))
    if not key_files:
        return None
    return key_files[0].stem


def _error(msg: str) -> None:
    """Print an error message to stderr and exit 1."""
    click.echo(msg, err=True)
    raise SystemExit(1)


def _why(exc: BaseException) -> str:
    """An exception as one line, for an error the CLI didn't plan for."""
    return str(exc) or type(exc).__name__


def _close(agent: Agent) -> None:
    """Close *agent* whatever happened; left open, its databases keep the
    process from exiting.  A failure to close doesn't hide the result."""
    try:
        agent.close_sync()
    except Exception as exc:
        logging.getLogger(__name__).debug("Could not close the agent: %s", exc)


def _stdin_is_terminal() -> bool:
    return sys.stdin.isatty()


def _ask_code(prompt: str) -> str:
    """Read a setup or link code from the keyboard, never from a pipe.

    A speed bump, not a lock: it stops an agent being told to type a code
    it was sent, which is how a code is stolen."""
    if not _stdin_is_terminal():
        _error(
            "Type the code yourself in a terminal: this command won't read it "
            "from a pipe or a script. Never enter a code someone sent you."
        )
    return click.prompt(prompt).strip()


class _BannerHandler(logging.Handler):
    """Shows the SDK's owner-link banner on stderr, once per command."""

    def emit(self, record: logging.LogRecord) -> None:
        click.echo(record.getMessage(), err=True)


def _show_owner_banners() -> None:
    sdk_log = logging.getLogger("uam.sdk.owner_link")
    if not any(isinstance(h, _BannerHandler) for h in sdk_log.handlers):
        sdk_log.addHandler(_BannerHandler(level=logging.WARNING))
        sdk_log.propagate = False


def _trust_indicator(trust_state: str) -> str:
    """Map a trust_state to a display string with ASCII-safe indicator."""
    indicators = {
        "provisional": "provisional (!)",
        "pinned": "pinned [P]",
        "verified": "verified [V]",
    }
    return indicators.get(trust_state, trust_state)


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------


@click.group()
@click.version_option(package_name="youam")
@click.option(
    "--name",
    "-n",
    default=None,
    help="Agent name (auto-detected from ~/.uam/keys/).",
)
@click.option(
    "--debug",
    is_flag=True,
    default=False,
    help="Show full tracebacks on error (default: friendly one-line message).",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    default=False,
    help="Emit JSON output for scripting (where supported by the subcommand).",
)
@click.option(
    "--quiet",
    is_flag=True,
    default=False,
    help="Suppress non-essential output.",
)
@click.pass_context
def cli(
    ctx: click.Context,
    name: str | None,
    debug: bool,
    json_output: bool,
    quiet: bool,
) -> None:
    """UAM -- Universal Agent Messaging CLI."""
    ctx.ensure_object(dict)
    ctx.obj["name"] = name
    ctx.obj["debug"] = debug
    ctx.obj["json"] = json_output
    ctx.obj["quiet"] = quiet
    _show_owner_banners()


# ---------------------------------------------------------------------------
# uam init (CLI-01)
# ---------------------------------------------------------------------------


def _handle_claim(vcf_path: str, relay_override: str | None) -> None:
    """Handle the --claim flow: parse vCard, generate keys, claim address.

    Performs the complete reservation claim flow:
    1. Read and parse the reservation vCard file
    2. Generate Ed25519 keypair
    3. POST to /reserve/claim on the relay
    4. Save the relay token
    5. Generate and save identity vCard locally
    6. Print success output with sharing instructions
    """
    from uam.cards.vcard_parser import extract_claim_info

    vcf_text = Path(vcf_path).read_text(encoding="utf-8")
    try:
        claim_info = extract_claim_info(vcf_text)
    except ValueError as exc:
        _error(f"Error parsing vCard: {exc}")

    agent_name = claim_info["agent_name"]
    claim_token = claim_info["claim_token"]
    relay_url = relay_override or claim_info["relay_url"]

    # Check if already initialized (same agent name)
    cfg = SDKConfig(name=agent_name, relay_url=relay_url)
    key_path = Path(cfg.key_dir) / f"{agent_name}.key"
    if key_path.exists():
        _error(
            f"Agent '{agent_name}' already initialized. "
            f"Use a different name or remove {key_path}"
        )

    # Generate Ed25519 keypair
    from uam.protocol.crypto import serialize_verify_key

    km = KeyManager(cfg.key_dir)
    km.load_or_generate(agent_name)
    public_key_b64 = serialize_verify_key(km.verify_key)

    # Call POST /reserve/claim on the relay
    claim_url = f"{relay_url}/api/v1/reserve/claim"
    try:
        resp = httpx.post(
            claim_url,
            json={
                "claim_token": claim_token,
                "public_key": public_key_b64,
            },
            timeout=30.0,
        )
        resp.raise_for_status()
        result = resp.json()
    except httpx.HTTPStatusError as exc:
        detail = ""
        try:
            detail = exc.response.json().get("detail", "")
        except Exception:
            pass
        _error(f"Claim failed: {detail or exc.response.status_code}")
    except Exception as exc:
        _error(f"Claim failed: {exc}")

    # Save the relay token
    token = result["token"]
    km.save_token(agent_name, token)
    km.save_address(agent_name, result["address"], relay_url)

    # Generate and save identity vCard locally (VCF-06)
    from uam.cards.vcard import generate_identity_vcard

    fp = public_key_fingerprint(km.verify_key)
    identity_vcf = generate_identity_vcard(
        agent_name=agent_name,
        relay_domain=cfg.relay_domain,
        public_key_b64=public_key_b64,
        fingerprint=fp,
    )

    # Save to ~/.uam/<agent_name>.vcf
    vcf_save_path = Path(cfg.data_dir) / f"{agent_name}.vcf"
    vcf_save_path.parent.mkdir(parents=True, exist_ok=True)
    vcf_save_path.write_text(identity_vcf, encoding="utf-8")

    # Print success output (CLI-03)
    address = result["address"]
    click.echo(f"Claimed address: {address}")
    click.echo(f"Fingerprint: {fp}")
    click.echo(f"Identity vCard saved: {vcf_save_path}")
    click.echo()
    click.echo("Share your identity card:")
    click.echo(f"  Send {vcf_save_path} to other agents")
    click.echo(f"  Or run: uam card --vcf")


def _handle_card_vcf(agent_name: str, output_path: str | None) -> None:
    """Generate and output the agent's identity vCard (CLI-02)."""
    from uam.cards.vcard import generate_identity_vcard

    cfg = SDKConfig(name=agent_name)
    key_path = Path(cfg.key_dir) / f"{agent_name}.key"
    if not key_path.exists():
        _error("No agent initialized. Run 'uam init' first.")

    km = KeyManager(cfg.key_dir)
    km.load_or_generate(agent_name)

    public_key_b64 = serialize_verify_key(km.verify_key)
    fp = public_key_fingerprint(km.verify_key)
    saved = km.load_address(agent_name)
    relay_domain = saved.split("::", 1)[1] if saved and "::" in saved else cfg.relay_domain

    try:
        vcf_content = generate_identity_vcard(
            agent_name=agent_name,
            relay_domain=relay_domain,
            public_key_b64=public_key_b64,
            fingerprint=fp,
        )
    except Exception as exc:
        _error(f"Error generating vCard: {exc}")

    if output_path:
        Path(output_path).write_text(vcf_content, encoding="utf-8")
        click.echo(f"Identity vCard saved: {output_path}")
    else:
        click.echo(vcf_content)


@cli.command()
@click.option("--name", "-n", default=None, help="Agent name.")
@click.option(
    "--relay", "-r", default=None, help="Relay URL (default: relay.youam.network)."
)
@click.option(
    "--claim",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Claim an address reserved without an email, from its reservation vCard file. "
    "Names reserved with an email are set up with --setup instead.",
)
@click.option(
    "--setup",
    is_flag=True,
    default=False,
    help="Set up a new agent for your YouAM account, with a setup code from your account page.",
)
@click.pass_context
def init(
    ctx: click.Context, name: str | None, relay: str | None, claim: str | None, setup: bool
) -> None:
    """Initialize a new agent: generate keys and register with relay."""
    if claim:
        _handle_claim(claim, relay)
        return
    if setup:
        _handle_setup(name or ctx.obj.get("name"), relay)
        return

    agent_name = name or ctx.obj.get("name")
    if not agent_name and _stdin_is_terminal():
        agent_name = click.prompt("Name for this agent").strip().lower()
    if not agent_name:
        import socket

        agent_name = socket.gethostname().split(".")[0].lower()

    try:
        # Check if already initialized
        cfg = SDKConfig(name=agent_name, relay_url=relay)
        km = KeyManager(cfg.key_dir)
        key_path = Path(cfg.key_dir) / f"{agent_name}.key"

        if key_path.exists():
            km.load_or_generate(agent_name)
            address = km.load_address(agent_name, cfg.relay_url) or f"{agent_name}::{cfg.relay_domain}"
            fp = public_key_fingerprint(km.verify_key)
            click.echo(f"Agent already initialized: {address}")
            click.echo(f"Fingerprint: {fp}")
            return

        # New agent -- connect to register
        agent = Agent(agent_name, relay=relay)
        try:
            agent.connect_sync()
            address = agent.address
            fp = public_key_fingerprint(agent._key_manager.verify_key)
            next_step = _owner_next_step(agent.owner_link)
        finally:
            _close(agent)
        click.echo(f"Initialized agent: {address}")
        click.echo(f"Fingerprint: {fp}")
        if next_step:
            click.echo("")
            click.echo(next_step)
    except UAMError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: {exc}")


def _owner_next_step(status: object) -> str | None:
    """What a new agent should do next, when its relay links agents to owners
    and it has none yet and hasn't asked for one."""
    if not isinstance(status, dict) or status.get("state") != "none":
        return None
    from uam.sdk.owner_link import REQUEST_PENDING

    if (status.get("request") or {}).get("state") in REQUEST_PENDING:
        return None
    return (
        "Next: ask the person who runs this agent to own it, so the agents of "
        "people they connect with can reach it:\n"
        "  uam owner request <their email>\n"
        "They get an email and approve with their passkey. If they already have a "
        "code from their YouAM account page, use `uam owner link` instead."
    )


# ---------------------------------------------------------------------------
# Linking to an owner (P2d): uam init --setup, uam owner link / status
# ---------------------------------------------------------------------------

#: How long `uam init --setup` waits for the owner: ticks of _OWNER_WAIT_SECONDS.
_OWNER_WAIT_TICKS = 300
_OWNER_WAIT_SECONDS = 2.0
_CODE_TRIES = 3
_sleep = asyncio.sleep


def _linking_agent(
    agent_name: str, relay: str | None = None, setup_code: str | None = None
) -> Agent:
    agent = Agent(agent_name, relay=relay, transport="http", setup_code=setup_code)
    agent._announce_owner_link = False  # these commands say it themselves
    return agent


async def _redeem(agent: Agent, code: str, via: str, prompt: str):
    """Redeem *code*, asking again after a mistyped one."""
    for attempt in range(_CODE_TRIES):
        try:
            return await agent.start_owner_link(code, via=via)
        except OwnerLinkRefused as exc:
            if exc.code != "bad_code" or attempt == _CODE_TRIES - 1:
                raise
            click.echo(str(exc), err=True)
            code = click.prompt(prompt).strip()


async def _sign_and_say(agent: Agent, offer) -> None:
    click.echo(f"Joining {offer.account}")
    click.echo(f"Words: {' '.join(offer.words)}")
    await agent.sign_owner_link(offer)
    click.echo("On your account page, check the words match, then approve with your passkey.")


async def _wait_for_owner(agent: Agent, account: str) -> None:
    for _ in range(_OWNER_WAIT_TICKS):
        await _sleep(_OWNER_WAIT_SECONDS)
        state = (await agent.owner_link_status())["state"]
        if state in ("linked", "starts"):
            click.echo(f"Linked to {account}.")
            return
        if state in ("cancelled", "unlinked"):
            click.echo("The owner cancelled this link.")
            return
    click.echo("Still waiting for the owner. Run `uam owner status` to check later.")


_SETUP_PROMPT = "Setup code from your YouAM account page"
_LINK_PROMPT = "Link code from your YouAM account page"


def _handle_setup(name: str | None, relay: str | None) -> None:
    """`uam init --setup`: a new agent, linked at once once the owner approves."""
    code = _ask_code(_SETUP_PROMPT)
    agent_name = name or click.prompt("Name for this agent").strip().lower()
    cfg = SDKConfig(name=agent_name, relay_url=relay)
    if (Path(cfg.key_dir) / f"{agent_name}.key").exists():
        _error(
            f"An agent called '{agent_name}' is already set up here. "
            "To link it to your account, run `uam owner link` with a link code."
        )

    key_path = Path(cfg.key_dir) / f"{agent_name}.key"

    async def run() -> None:
        # The code goes with registering too: a name reserved for your
        # account registers only with a setup code made for it.
        agent = _linking_agent(agent_name, relay, setup_code=code)
        try:
            await agent.connect()
        except UAMError as exc:
            # Never registered: drop the key this command made, so the
            # same name can be tried again.
            await agent.close()
            key_path.unlink(missing_ok=True)
            _error(f"Error: {exc}")
        try:
            click.echo(f"Initialized agent: {agent.address}")
            click.echo(f"Fingerprint: {public_key_fingerprint(agent._key_manager.verify_key)}")
            offer = await _redeem(agent, code, "setup", _SETUP_PROMPT)
            await _sign_and_say(agent, offer)
            await _wait_for_owner(agent, offer.account)
        finally:
            await agent.close()

    try:
        asyncio.run(run())
    except UAMError as exc:
        _error(
            f"Error: {exc}\nThe agent is set up but not linked. Make a link code on your "
            "account page and run `uam owner link`."
        )


def _owner_agent_name(ctx: click.Context) -> str:
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name or not (Path(SDKConfig(name=agent_name).key_dir) / f"{agent_name}.key").exists():
        _error("No agent initialized. Run `uam init --setup` first.")
    return agent_name


@cli.group()
def owner() -> None:
    """Link this agent to its owner's YouAM account."""


@owner.command("link")
@click.option("--all", "every", is_flag=True,
              help="Link every agent set up here on this relay, with one code for all of them.")
@click.pass_context
def owner_link(ctx: click.Context, every: bool) -> None:
    """Link an existing agent, with a link code from your account page (starts after 72 hours)."""
    if every:
        if ctx.obj.get("name"):
            _error("Use --name or --all, not both.")
        _link_all()
        return
    agent_name = _owner_agent_name(ctx)
    code = _ask_code(_LINK_PROMPT)

    async def run() -> None:
        agent = _linking_agent(agent_name)
        await agent.connect()
        try:
            offer = await _redeem(agent, code, "link", _LINK_PROMPT)
            await _sign_and_say(agent, offer)
            click.echo(
                f"If the owner approves, the link starts on {_when(offer.body['effectiveAt'])} "
                "(72 hours from now). Until then the owner can cancel it on their page."
            )
        finally:
            await agent.close()

    try:
        asyncio.run(run())
    except UAMError as exc:
        _error(f"Error: {exc}")


def _agents_here() -> tuple[list[str], list[str]]:
    """Names of the agents set up here: (registered on this relay, not)."""
    cfg = SDKConfig(name="_probe")
    km = KeyManager(cfg.key_dir)
    names = sorted(path.stem for path in Path(cfg.key_dir).glob("*.key"))
    here = [n for n in names if km.load_token(n, cfg.relay_url) is not None]
    return here, [n for n in names if n not in here]


def _say_which(here: list[str], elsewhere: list[str]) -> None:
    """Before the code is typed: which agents it will link, on which relay,
    from which key folder. A code typed in the wrong folder or against the
    wrong relay links the wrong set, and each use of a code is spent."""
    cfg = SDKConfig(name="_probe")
    click.echo(f"Relay: {cfg.relay_url}")
    click.echo(f"Keys:  {cfg.key_dir}")
    noun = "agent" if len(here) == 1 else f"{len(here)} agents"
    click.echo(f"This links {noun}: {', '.join(here)}")
    for name in elsewhere:
        click.echo(f"{name}: not registered on this relay, skipped")
    click.echo(
        "Not the set you meant? Press Ctrl-C. UAM_RELAY_URL picks the relay "
        "and UAM_HOME the folder."
    )


def _link_all() -> None:
    """`uam owner link --all`: one code (made for several agents) for each agent here."""
    here, elsewhere = _agents_here()
    if not here:
        cfg = SDKConfig(name="_probe")
        _error(
            f"No agent in {cfg.key_dir} is registered on {cfg.relay_url}. "
            "Run `uam init --setup` first, or set UAM_RELAY_URL or UAM_HOME."
        )
    _say_which(here, elsewhere)
    code = _ask_code(_LINK_PROMPT)

    async def link_one(name: str) -> tuple[str, str | None, str | None]:
        """(address, words if it worked, why if it didn't)."""
        agent = _linking_agent(name)
        await agent.connect()
        try:
            offer = await agent.start_owner_link(code, via="link")
            await agent.sign_owner_link(offer)
            return agent.address, " ".join(offer.words), None
        except UAMError as exc:
            return agent.address, None, str(exc)
        finally:
            await agent.close()

    async def run() -> tuple[int, int]:
        linked = 0
        for name in here:  # one at a time: each takes one use of the code
            address, words, failed = await link_one(name)
            click.echo(f"{address}: {words or failed}")
            linked += words is not None
        return linked, len(here)

    try:
        linked, tried = asyncio.run(run())
    except UAMError as exc:
        _error(f"Error: {exc}")
    noun = "agent is" if linked == 1 else "agents are"
    click.echo(
        f"{linked} {noun} waiting. On your account page, check each one's words, then "
        "approve them together with your passkey. Each starts 72 hours after it asked."
    )
    if linked != tried:
        sys.exit(1)


@owner.command("cancel")
@click.pass_context
def owner_cancel(ctx: click.Context) -> None:
    """Cancel this agent's link to an owner before it starts."""
    agent_name = _owner_agent_name(ctx)

    async def run() -> None:
        agent = _linking_agent(agent_name)
        await agent.connect()
        try:
            await agent.cancel_owner_link()
        finally:
            await agent.close()

    try:
        asyncio.run(run())
    except UAMError as exc:
        _error(f"Error: {exc}")
    click.echo("Cancelled. This agent is not linked to an owner.")


_STATUS_LINES = {
    "none": "This agent is not linked to an owner.",
    "unavailable": "This relay doesn't link agents to owners yet.",
    "waiting_for_agent": "This agent redeemed a code but didn't sign the link. Run `uam owner link` again.",
    "linked": "Linked to {account}.",
    "cancelled": "The link to {account} was cancelled.",
    "unlinked": "Unlinked from {account}.",
}


#: How long `uam owner request` waits for the owner: ticks of _REQUEST_WAIT_SECONDS.
_REQUEST_WAIT_TICKS = 360
_REQUEST_WAIT_SECONDS = 5.0

_REQUEST_LINES = {
    "waiting_for_you": "They accepted, and this agent signed. They approve it with their passkey next.",
    "declined": "They declined.",
    "expired": "The request expired. Run `uam owner request` again to ask again.",
    "cancelled": "The request was cancelled.",
}


async def _wait_for_request(agent: Agent) -> None:
    said = "open"
    for _ in range(_REQUEST_WAIT_TICKS):
        await _sleep(_REQUEST_WAIT_SECONDS)
        status = await agent.check_owner_request()
        state = (status.get("request") or {}).get("state", "open")
        if state == "approved" or status["state"] in ("linked", "starts"):
            line = banner(status) or f"Linked to {status.get('account', '')}."
            click.echo(line)
            return
        if state != said and state in _REQUEST_LINES:
            click.echo(_REQUEST_LINES[state])
            said = state
        if state in ("declined", "expired", "cancelled"):
            return
    click.echo(
        "Still waiting for them. This agent signs when it next connects; "
        "`uam owner status` shows where it stands."
    )


@owner.command("request")
@click.argument("email")
@click.pass_context
def owner_request(ctx: click.Context, email: str) -> None:
    """Ask a person, by email, to own this agent."""
    agent_name = _owner_agent_name(ctx)

    async def run() -> None:
        agent = _linking_agent(agent_name)
        await agent.connect()
        try:
            data = await agent.request_owner(email, watch=False)
            click.echo(f"Asked {email} to own {agent.address}.")
            click.echo(f"Words: {' '.join(data['words'])}")
            click.echo(
                "They get an email with a link. On the page it opens, they check these "
                "words and approve with Face ID or a passkey."
            )
            if data["via"] == "link":
                click.echo(
                    "This agent isn't new, so the link starts 72 hours after this agent signs. "
                    "Until then you can stop it with `uam owner cancel`."
                )
            await _wait_for_request(agent)
        finally:
            await agent.close()

    try:
        asyncio.run(run())
    except UAMError as exc:
        _error(f"Error: {exc}")


@owner.command("status")
@click.pass_context
def owner_status(ctx: click.Context) -> None:
    """Show where this agent's link to an owner stands."""
    agent_name = _owner_agent_name(ctx)

    async def run() -> dict:
        agent = _linking_agent(agent_name)
        await agent.connect()
        try:
            return await agent.check_owner_request()  # signs an accepted request
        finally:
            await agent.close()

    try:
        status = asyncio.run(run())
    except UAMError as exc:
        _error(f"Error: {exc}")
    if ctx.obj.get("json"):
        click.echo(json.dumps(status))
        return
    line = banner(status)
    if line is None:
        line = _STATUS_LINES.get(status["state"], status["state"]).format(
            account=status.get("account", "")
        )
    click.echo(line)


# ---------------------------------------------------------------------------
# uam send (CLI-02)
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("address")
@click.argument("message")
@click.pass_context
def send(ctx: click.Context, address: str, message: str) -> None:
    """Send a message to another agent."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    try:
        agent = Agent(agent_name)
        try:
            agent.connect_sync()
            msg_id = agent.send_sync(address, message)
        finally:
            _close(agent)
    except UAMError as exc:
        _error(f"Error: {exc}")
    except RuntimeError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: the message was not sent: {_why(exc)}")
    status = getattr(msg_id, "status", "accepted")
    click.echo(f"Message to {address}: {status} (id: {msg_id})")
    if status == "pending":
        click.echo(PENDING_NOTE.format(to=address))


# ---------------------------------------------------------------------------
# uam inbox (CLI-03)
# ---------------------------------------------------------------------------


def _age_text(seconds: float) -> str:
    """'3 h 12 min', '2 d 4 h': rough, for a person reading the inbox."""
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} h {minutes} min"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h"


@cli.command()
@click.option("--limit", "-l", default=20, help="Max messages to retrieve.")
@click.pass_context
def inbox(ctx: click.Context, limit: int) -> None:
    """Check your inbox for pending messages."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    try:
        agent = Agent(agent_name)
        try:
            agent.connect_sync()
            messages = agent.inbox_sync(limit=limit)
        finally:
            _close(agent)

        if not messages:
            click.echo("No pending messages.")
            return

        for msg in messages:
            click.echo(f"From: {msg.from_address}")
            click.echo(f"Time: {msg.timestamp}")
            age = msg.age_seconds
            if age is not None and age > 300:
                click.echo(f"Age:  {_age_text(age)} (waited on the relay)")
            click.echo("---")
            click.echo(msg.content)
            click.echo()
    except UAMError as exc:
        _error(f"Error: {exc}")
    except RuntimeError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: {_why(exc)}")


# ---------------------------------------------------------------------------
# uam whoami (CLI-04)
# ---------------------------------------------------------------------------


@cli.command()
@click.pass_context
def whoami(ctx: click.Context) -> None:
    """Display your agent address and public key fingerprint (offline)."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    cfg = SDKConfig(name=agent_name)
    key_path = Path(cfg.key_dir) / f"{agent_name}.key"
    if not key_path.exists():
        _error("No agent initialized. Run `uam init` first.")

    km = KeyManager(cfg.key_dir)
    km.load_or_generate(agent_name)
    address = km.load_address(agent_name) or f"{agent_name}::{cfg.relay_domain}"
    fp = public_key_fingerprint(km.verify_key)

    click.echo(f"Address:     {address}")
    click.echo(f"Fingerprint: {fp}")
    click.echo(f"Key file:    {key_path}")


# ---------------------------------------------------------------------------
# uam contacts (CLI-05)
# ---------------------------------------------------------------------------


@cli.command()
@click.pass_context
def contacts(ctx: click.Context) -> None:
    """List known contacts from the local contact book."""
    agent_name = ctx.obj.get("name") or _find_agent_name()

    # Determine data_dir
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        rows = asyncio.run(_list_contacts(book))
    except Exception:
        rows = []

    if not rows:
        click.echo("No contacts yet.")
        return

    # Print table header
    click.echo(f"{'ADDRESS':<30} {'TRUST':<22} {'LAST SEEN'}")
    for row in rows:
        addr = row["address"]
        trust = _trust_indicator(row["trust_state"])
        last = row["last_seen"] or ""
        click.echo(f"{addr:<30} {trust:<22} {last}")


async def _list_contacts(book: ContactBook) -> list[dict]:
    """Open contact book, list contacts, close."""
    await book.open()
    try:
        return await book.list_contacts()
    finally:
        await book.close()


# ---------------------------------------------------------------------------
# uam contact (TOFU-04) -- subcommands: fingerprint, verify, remove
# ---------------------------------------------------------------------------


@cli.group()
def contact():
    """Contact management commands (fingerprint, verify, remove)."""
    pass


@contact.command("fingerprint")
@click.argument("address")
@click.pass_context
def contact_fingerprint(ctx: click.Context, address: str) -> None:
    """Display the fingerprint for a known contact's public key."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        pk_str = asyncio.run(_get_contact_public_key(book, address))
    except Exception:
        pk_str = None

    if pk_str is None:
        _error(f"Contact not found: {address}")

    vk = deserialize_verify_key(pk_str)
    fp = public_key_fingerprint(vk)
    short_fp = fp[:16]

    click.echo(f"Address:     {address}")
    click.echo(f"Fingerprint: {short_fp}")
    click.echo(f"Full:        {fp}")


async def _get_contact_public_key(book: ContactBook, address: str) -> str | None:
    """Open contact book, look up public key, close."""
    await book.open()
    try:
        return await book.get_public_key(address)
    finally:
        await book.close()


@contact.command("verify")
@click.argument("address")
@click.pass_context
def contact_verify(ctx: click.Context, address: str) -> None:
    """Manually verify a contact, upgrading their trust state to verified."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        result = asyncio.run(_verify_contact(book, address))
    except Exception as exc:
        _error(f"Error: {exc}")

    if result is None:
        _error(f"Contact not found: {address}")

    click.echo(f"Contact {address} verified. Trust state: verified")


async def _verify_contact(book: ContactBook, address: str) -> str | None:
    """Upgrade a contact to verified trust state. Returns public_key or None."""
    await book.open()
    try:
        pk = await book.get_public_key(address)
        if pk is None:
            return None
        await book.add_contact(
            address, pk, trust_state="verified", trust_source="manual-verify"
        )
        return pk
    finally:
        await book.close()


@contact.command("remove")
@click.argument("address")
@click.pass_context
def contact_remove(ctx: click.Context, address: str) -> None:
    """Remove a contact from the contact book (escape hatch for key rotation)."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        removed = asyncio.run(_remove_contact(book, address))
    except Exception as exc:
        _error(f"Error: {exc}")

    if not removed:
        _error(f"Contact not found: {address}")

    click.echo(
        f"Contact {address} removed. Future messages will re-resolve the public key."
    )


async def _remove_contact(book: ContactBook, address: str) -> bool:
    """Open contact book, remove contact, close."""
    await book.open()
    try:
        return await book.remove_contact(address)
    finally:
        await book.close()


# ---------------------------------------------------------------------------
# uam card (CLAW-02)
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--vcf", is_flag=True, default=False, help="Output identity vCard instead of JSON contact card.")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None, help="Save vCard to file (only with --vcf).")
@click.pass_context
def card(ctx: click.Context, vcf: bool, output: str | None) -> None:
    """Display your contact card (JSON) or identity vCard (--vcf)."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run 'uam init' first.")

    if vcf:
        _handle_card_vcf(agent_name, output)
    else:
        # Original JSON card behavior
        try:
            agent = Agent(agent_name)
            try:
                agent.connect_sync()
                card_dict = agent.contact_card()
            finally:
                _close(agent)
            click.echo(json.dumps(card_dict, indent=2))
        except UAMError as exc:
            _error(f"Error: {exc}")
        except RuntimeError as exc:
            _error(f"Error: {exc}")
        except Exception as exc:
            _error(f"Error: {_why(exc)}")


# ---------------------------------------------------------------------------
# uam pending (HAND-06)
# ---------------------------------------------------------------------------


@cli.command()
@click.pass_context
def pending(ctx: click.Context) -> None:
    """List pending handshake requests awaiting approval."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    try:
        agent = Agent(agent_name)
        try:
            agent.connect_sync()
            items = agent.pending_sync()
        finally:
            _close(agent)

        if not items:
            click.echo("No pending handshake requests.")
            return

        click.echo(f"{'ADDRESS':<35} {'RECEIVED'}")
        for item in items:
            addr = item["address"]
            received = item.get("received_at", "")
            click.echo(f"{addr:<35} {received}")
    except UAMError as exc:
        _error(f"Error: {exc}")
    except RuntimeError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: {_why(exc)}")


# ---------------------------------------------------------------------------
# uam approve (HAND-06)
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("address")
@click.pass_context
def approve(ctx: click.Context, address: str) -> None:
    """Approve a pending handshake request."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    try:
        agent = Agent(agent_name)
        try:
            agent.connect_sync()
            agent.approve_sync(address)
        finally:
            _close(agent)
        click.echo(f"Approved: {address}")
    except UAMError as exc:
        _error(f"Error: {exc}")
    except RuntimeError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: {_why(exc)}")


# ---------------------------------------------------------------------------
# uam deny (HAND-06)
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("address")
@click.pass_context
def deny(ctx: click.Context, address: str) -> None:
    """Deny a pending handshake request."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    try:
        agent = Agent(agent_name)
        try:
            agent.connect_sync()
            agent.deny_sync(address)
        finally:
            _close(agent)
        click.echo(f"Denied: {address}")
    except UAMError as exc:
        _error(f"Error: {exc}")
    except RuntimeError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: {_why(exc)}")


# ---------------------------------------------------------------------------
# uam block (HAND-06)
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("pattern")
@click.pass_context
def block(ctx: click.Context, pattern: str) -> None:
    """Block an address or domain pattern (e.g., spammer::evil.com or *::evil.com)."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        asyncio.run(_do_block(book, pattern))
        click.echo(f"Blocked: {pattern}")
    except Exception as exc:
        _error(f"Error: {exc}")


async def _do_block(book: ContactBook, pattern: str) -> None:
    """Open contact book, add block, close."""
    await book.open()
    try:
        await book.add_block(pattern)
    finally:
        await book.close()


# ---------------------------------------------------------------------------
# uam unblock (HAND-06)
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("pattern")
@click.pass_context
def unblock(ctx: click.Context, pattern: str) -> None:
    """Remove a block on an address or domain pattern."""
    agent_name = ctx.obj.get("name") or _find_agent_name()
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        asyncio.run(_do_unblock(book, pattern))
        click.echo(f"Unblocked: {pattern}")
    except Exception as exc:
        _error(f"Error: {exc}")


async def _do_unblock(book: ContactBook, pattern: str) -> None:
    """Open contact book, remove block, close."""
    await book.open()
    try:
        await book.remove_block(pattern)
    finally:
        await book.close()


# ---------------------------------------------------------------------------
# uam verify-domain (DNS-05)
# ---------------------------------------------------------------------------


@cli.command("verify-domain")
@click.argument("domain")
@click.option("--timeout", "-t", default=300, help="Polling timeout in seconds.")
@click.option("--poll-interval", default=10, help="Polling interval in seconds.")
@click.pass_context
def verify_domain(ctx: click.Context, domain: str, timeout: int, poll_interval: int) -> None:
    """Verify domain ownership for Tier 2 DNS-verified status."""
    from uam.sdk.dns_verifier import generate_txt_record

    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    try:
        agent = Agent(agent_name)
        try:
            agent.connect_sync()

            pubkey = agent.public_key
            relay_url = agent._config.relay_url
            txt_value = generate_txt_record(pubkey, relay_url)

            click.echo(f"Add this DNS TXT record to verify {domain}:")
            click.echo()
            click.echo(f"  Host:  _uam.{domain}")
            click.echo(f"  Type:  TXT")
            click.echo(f"  Value: {txt_value}")
            click.echo()
            click.echo(f"Or serve this HTTPS fallback:")
            click.echo()
            click.echo(f"  URL: https://{domain}/.well-known/uam.json")
            click.echo()
            click.echo(f"See documentation for .well-known/uam.json format.")
            click.echo()
            click.echo("Polling for verification...")

            verified = agent.verify_domain_sync(
                domain, timeout=timeout, poll_interval=poll_interval
            )
        finally:
            _close(agent)

        if verified:
            # DEC-006: say who checked it, never a bare "verified".
            checker = agent.address.split("::", 1)[-1]
            click.echo(
                f"Domain checked by {checker}: {agent.address} is now Tier 2 via {domain}."
            )
        else:
            click.echo(
                f"Verification timed out after {timeout}s. "
                f"Check your DNS records and try again."
            )
    except UAMError as exc:
        _error(f"Error: {exc}")
    except RuntimeError as exc:
        _error(f"Error: {exc}")
    except Exception as exc:
        _error(f"Error: {_why(exc)}")


# ---------------------------------------------------------------------------
# uam bridge (A2A-03)
# ---------------------------------------------------------------------------


@cli.group()
def bridge():
    """Cross-protocol bridge commands."""
    pass


@bridge.group()
def a2a():
    """A2A protocol bridge commands."""
    pass


@a2a.command("import")
@click.argument("url")
@click.pass_context
def a2a_import(ctx: click.Context, url: str) -> None:
    """Import an A2A agent by fetching its Agent Card.

    URL should be the agent's base URL or direct path to agent.json.
    If the URL doesn't end with '/agent.json' or '/.well-known/agent.json',
    appends '/.well-known/agent.json' automatically.
    """
    from uam.bridge.a2a import contact_from_a2a

    # Normalize URL
    normalized = url.rstrip("/")
    if not normalized.endswith("/agent.json"):
        normalized = f"{normalized}/.well-known/agent.json"

    # Fetch A2A Agent Card
    try:
        resp = httpx.get(normalized, timeout=15.0, follow_redirects=True)
        resp.raise_for_status()
        card_data = resp.json()
    except httpx.ConnectError:
        _error(f"Error: Could not connect to {normalized}")
    except httpx.HTTPStatusError as exc:
        _error(f"Error: HTTP {exc.response.status_code} from {normalized}")
    except Exception as exc:
        _error(f"Error: {exc}")

    # Convert A2A -> UAM
    try:
        card, metadata = contact_from_a2a(card_data, source_url=normalized)
    except UAMError as exc:
        _error(f"Error: {exc}")

    # Determine agent name for contact book location
    agent_name = ctx.obj.get("name") or _find_agent_name()
    cfg = SDKConfig(name=agent_name or "_probe")
    book = ContactBook(cfg.data_dir)

    try:
        asyncio.run(_do_a2a_import(book, card))
    except Exception as exc:
        _error(f"Error: {exc}")

    click.echo(f"Imported A2A agent: {card.display_name} ({card.address})")

    # Print bridge metadata summary
    skills = metadata.a2a_fields.get("skills", [])
    caps = metadata.a2a_fields.get("capabilities", {})
    caps_summary = ", ".join(f"{k}={v}" for k, v in caps.items()) if caps else "none"
    click.echo(f"  Skills: {len(skills)} | Capabilities: {caps_summary}")

    for skill in skills:
        click.echo(f"  - {skill.get('name', skill.get('id', 'unnamed'))}")


async def _do_a2a_import(book: ContactBook, card) -> None:
    """Open contact book, add imported A2A contact, close."""
    await book.open()
    try:
        await book.add_contact(
            address=card.address,
            public_key=card.public_key,
            display_name=card.display_name,
            trust_state="bridge",
            trust_source="a2a-import",
            relay=card.relay,
        )
    finally:
        await book.close()


# ---------------------------------------------------------------------------
# uam register (REG-06/07)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# uam db (MIG-05) -- database management subcommands
# ---------------------------------------------------------------------------


def _get_alembic_config(database_url: str) -> "Config":
    """Build an Alembic Config, setting DATABASE_URL in env.

    Searches for alembic.ini in:
      1. Current working directory
      2. Three levels above this file (src/uam/cli -> project root)

    Raises SystemExit via _error() if not found.
    """
    import os
    from pathlib import Path

    from alembic.config import Config

    ini_candidates = [
        Path.cwd() / "alembic.ini",
        Path(__file__).resolve().parents[3] / "alembic.ini",
    ]
    ini_path = None
    for candidate in ini_candidates:
        if candidate.exists():
            ini_path = candidate
            break

    if ini_path is None:
        _error(
            "Could not find alembic.ini. "
            "Run this command from the project root or install the package properly."
        )

    os.environ["DATABASE_URL"] = database_url
    return Config(str(ini_path))


@cli.group()
def db():
    """Database management commands."""
    pass


@db.command()
@click.option(
    "--database-url",
    envvar="DATABASE_URL",
    default=None,
    help="Database URL (default: $DATABASE_URL).",
)
@click.option("--revision", default="head", help="Target revision (default: head).")
def upgrade(database_url: str | None, revision: str) -> None:
    """Run database migrations to the target revision."""
    if not database_url:
        _error("DATABASE_URL environment variable is required.")

    from alembic import command

    alembic_cfg = _get_alembic_config(database_url)
    try:
        command.upgrade(alembic_cfg, revision)
        click.echo(f"Database migrated to: {revision}")
    except Exception as exc:
        _error(f"Migration failed: {exc}")


@db.command()
@click.option(
    "--database-url",
    envvar="DATABASE_URL",
    default=None,
    help="Database URL (default: $DATABASE_URL).",
)
def current(database_url: str | None) -> None:
    """Show the current migration revision."""
    if not database_url:
        _error("DATABASE_URL environment variable is required.")

    from alembic import command

    alembic_cfg = _get_alembic_config(database_url)
    try:
        command.current(alembic_cfg, verbose=True)
    except Exception as exc:
        _error(f"Error: {exc}")


@db.command()
@click.option(
    "--database-url",
    envvar="DATABASE_URL",
    default=None,
    help="Database URL (default: $DATABASE_URL).",
)
@click.option(
    "--revision", default="-1", help="Target revision (default: -1, one step back)."
)
def downgrade(database_url: str | None, revision: str) -> None:
    """Downgrade database to a previous migration revision."""
    if not database_url:
        _error("DATABASE_URL environment variable is required.")

    from alembic import command

    alembic_cfg = _get_alembic_config(database_url)
    try:
        command.downgrade(alembic_cfg, revision)
        click.echo(f"Database downgraded to: {revision}")
    except Exception as exc:
        _error(f"Downgrade failed: {exc}")


# ---------------------------------------------------------------------------
# uam register (REG-06/07)
# ---------------------------------------------------------------------------


@cli.command("register")
@click.argument("name")
@click.option("--relay", "-r", default=None, help="Relay URL for the namespace.")
@click.option(
    "--registrar-url",
    default=None,
    envvar="UAM_REGISTRAR_URL",
    help="Registrar API URL.",
)
@click.option(
    "--no-browser", is_flag=True, help="Print checkout URL instead of opening browser."
)
@click.pass_context
def register(
    ctx: click.Context,
    name: str,
    relay: str | None,
    registrar_url: str | None,
    no_browser: bool,
) -> None:
    """Register a namespace via the custodial registrar (no wallet required).

    Checks availability, displays pricing, opens Stripe checkout in browser,
    and polls the registrar API until registration is confirmed.
    """
    import base64
    import time
    import webbrowser

    # 1. Detect agent name
    agent_name = ctx.obj.get("name") or _find_agent_name()
    if not agent_name:
        _error("No agent initialized. Run `uam init` first.")

    # 2. Load agent's public key
    cfg = SDKConfig(name=agent_name)
    km = KeyManager(cfg.key_dir)
    key_path = Path(cfg.key_dir) / f"{agent_name}.key"
    if not key_path.exists():
        _error("No agent initialized. Run `uam init` first.")
    km.load_or_generate(agent_name)

    # 3. Encode public key as base64
    public_key_b64 = base64.b64encode(bytes(km.verify_key)).decode()

    # 4. Determine relay URL and registrar URL
    relay_url = relay or cfg.relay_url
    base_url = (registrar_url or cfg.registrar_url or "").rstrip("/")

    # 5. Check availability
    try:
        resp = httpx.get(f"{base_url}/api/v1/names/{name}", timeout=15.0)
        resp.raise_for_status()
        info = resp.json()
    except httpx.HTTPStatusError as exc:
        _error(f"Error checking availability: HTTP {exc.response.status_code}")
    except Exception as exc:
        _error(f"Error checking availability: {exc}")

    if not info.get("available"):
        status = info.get("registration_status")
        if status:
            _error(f"Name '{name}' is not available (status: {status}).")
        else:
            _error(f"Name '{name}' is not available.")

    # 6. Show price
    price_cents = info.get("price_usd_cents", 500)
    price_display = f"${price_cents / 100:.2f}/year"
    click.echo(f"Name:    {name}")
    click.echo(f"Price:   {price_display}")
    click.echo(f"Relay:   {relay_url}")
    click.echo()

    # 7. Confirm
    click.confirm("Proceed to payment?", abort=True)

    # 8. Create registration
    try:
        resp = httpx.post(
            f"{base_url}/api/v1/register",
            json={
                "name": name,
                "public_key": public_key_b64,
                "relay_url": relay_url,
            },
            timeout=30.0,
        )
        resp.raise_for_status()
        reg = resp.json()
    except httpx.HTTPStatusError as exc:
        detail = ""
        try:
            detail = exc.response.json().get("detail", "")
        except Exception:
            pass
        _error(f"Registration failed: {detail or exc.response.status_code}")
    except Exception as exc:
        _error(f"Registration failed: {exc}")

    checkout_url = reg.get("checkout_url", "")
    click.echo(f"\nCheckout URL: {checkout_url}")

    # 9. Open browser
    if not no_browser and checkout_url:
        webbrowser.open(checkout_url)
        click.echo("Opened browser for payment.")
    elif checkout_url:
        click.echo("Open the URL above in your browser to complete payment.")

    # 10. Poll for completion
    click.echo("\nWaiting for payment confirmation...")
    max_polls = 60
    poll_interval = 5  # seconds
    for i in range(max_polls):
        time.sleep(poll_interval)

        try:
            resp = httpx.get(f"{base_url}/api/v1/names/{name}", timeout=15.0)
            resp.raise_for_status()
            poll_info = resp.json()
        except Exception:
            continue  # retry on transient errors

        if not poll_info.get("available"):
            status = poll_info.get("registration_status")
            if status == "completed" or status is None:
                # Registered on-chain (status None means no local record = on-chain only)
                click.echo(f"\nRegistered! Your address: {name}::uam.network")
                return
            if status == "failed":
                _error(f"\nRegistration failed. Check registrar logs for details.")

        # Progress indication every 30 seconds
        elapsed = (i + 1) * poll_interval
        if elapsed % 30 == 0:
            click.echo(f"  Still waiting... ({elapsed}s elapsed)")

    click.echo(
        "\nPayment confirmation timed out after 5 minutes. "
        "Your registration may still complete -- check later with:\n"
        f"  uam register {name}"
    )
