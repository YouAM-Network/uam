"""Agent class -- the primary SDK interface (SDK-01).

Provides send(), inbox(), handshake flow, contact management,
trust policies, approve/deny/block/unblock, and sync wrappers
for the complete UAM messaging experience.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx

from uam.protocol import (
    parse_address,
    MessageType,
    UAMError,
    SignatureVerificationError,
    DecryptionError,
    KeyPinningError,
    create_envelope,
    verify_envelope,
    decrypt_payload,
    to_wire_dict,
    from_wire_dict,
    serialize_verify_key,
    deserialize_verify_key,
    create_contact_card,
    contact_card_to_dict,
    contact_card_from_dict,
    verify_contact_card,
)
from uam.protocol.didkey import ED25519, encode_did_key
from uam.protocol.links import sign_as_agent
from uam.protocol.register_proof import create_register_proof
from uam.protocol.signed import SignedObjectError, object_hash, parse_body
from uam.protocol.types import MAX_ENVELOPE_AGE
from uam.sdk.freshness import RELAY_META_FEATURE, relay_vouches
from uam.sdk.config import SDKConfig
from uam.sdk.key_manager import KeyManager
from uam.sdk.message import ReceivedMessage, SendResult, send_status
from uam.sdk import owner_link as _owner_link
from uam.sdk.transport.http import relay_answer
from uam.sdk.contact_book import ContactBook
from uam.sdk.handshake import HandshakeManager
from uam.sdk.replay_cache import PersistentReplayCache
from uam.sdk.resolver import AddressResolver, SmartResolver
from uam.sdk.transport import create_transport
from uam.sdk._sync import _run_sync

logger = logging.getLogger(__name__)


def _detail(resp: httpx.Response) -> str:
    """The relay's ``detail`` for a refusal, or the body as it came."""
    try:
        data = resp.json()
    except ValueError:
        data = None
    detail = data.get("detail") if isinstance(data, dict) else None
    return detail if isinstance(detail, str) else resp.text


# How long a relay's "no, I don't write relay_meta" is believed.
_RELAY_NO_SECONDS = 60.0


class Agent:
    """A UAM agent -- the primary SDK interface.

    Usage::

        agent = Agent("myagent")
        await agent.connect()
        msg_id = await agent.send("other::domain", "Hello!")
        messages = await agent.inbox()

    Async context manager::

        async with Agent("myagent") as agent:
            print(agent.address)

    Sync usage::

        agent = Agent("myagent")
        agent.connect_sync()
        agent.send_sync("other::domain", "Hello!")
        agent.close_sync()
    """

    def __init__(
        self,
        name: str,
        *,
        relay: str | None = None,
        domain: str | None = None,
        key_dir: str | None = None,
        auto_register: bool = True,
        display_name: str | None = None,
        transport: str = "websocket",
        trust_policy: str = "auto-accept",
        setup_code: str | None = None,
    ) -> None:
        """Create an Agent.  No I/O happens here -- call ``connect()`` to initialize.

        *setup_code* is a setup code from a YouAM account page. Registering
        a name reserved for that account needs it; redeem it after
        connecting with ``start_owner_link(code, via="setup")``.
        """
        self._config = SDKConfig(
            name=name,
            relay_url=relay,
            relay_domain=domain or "",
            key_dir=key_dir,
            display_name=display_name or name,
            transport_type=transport,
            trust_policy=trust_policy,
        )
        self._key_manager = KeyManager(self._config.key_dir)
        self._resolver: AddressResolver = SmartResolver(self._config.relay_domain)
        self._transport = None  # Lazy-initialized on connect()
        self._address: str | None = None
        self._token: str | None = None
        self._connected: bool = False
        self._auto_register = auto_register
        self._setup_code = setup_code
        #: Where this agent's link to an owner stands, read on connect (P2d).
        self.owner_link: dict | None = None
        self._announce_owner_link = True
        #: Watches an open request for an owner (P2s-3) until the agent signs.
        self._owner_request_task: asyncio.Task | None = None

        # Contact management
        self._contact_book = ContactBook(self._config.data_dir)
        self._relay_stamps = False
        self._relay_no_until = 0.0
        self._handshake = HandshakeManager(
            self._contact_book, self._config.trust_policy
        )

        # T3.1: replay cache for inbound envelopes, kept on disk under the
        # data dir so it outlives restarts and is shared by every process
        # using it (stored mail can arrive long after it was signed).
        cap = int(os.environ.get("UAM_REPLAY_CACHE_CAPACITY", "1000000"))
        self._replay_cache = PersistentReplayCache(
            Path(self._config.data_dir) / "replay" / "replay.db", capacity=cap
        )

    # -- Properties ----------------------------------------------------------

    @property
    def address(self) -> str:
        """The agent's full UAM address (e.g., ``myagent::youam.network``)."""
        if self._address is None:
            raise RuntimeError(
                "Agent not yet connected. Call await agent.connect() first."
            )
        return self._address

    @property
    def version(self) -> str:
        """UAM package version."""
        from uam import __version__
        return __version__

    @property
    def public_key(self) -> str:
        """The agent's public key (base64-encoded Ed25519 verify key)."""
        return serialize_verify_key(self._key_manager.verify_key)

    @property
    def is_connected(self) -> bool:
        """Whether the agent has completed connection setup."""
        return self._connected

    def contact_card(self) -> dict:
        """Generate and return a signed contact card for this agent (SDK-07)."""
        if not self._connected:
            raise RuntimeError("Agent not connected. Call connect() first.")
        card = create_contact_card(
            address=self._address,
            display_name=self._config.display_name,
            relay=self._config.relay_ws_url,
            signing_key=self._key_manager.signing_key,
        )
        return contact_card_to_dict(card)

    # -- Lifecycle -----------------------------------------------------------

    async def connect(self) -> None:
        """Initialize the agent: load/generate keys, register, connect transport.

        Idempotent -- calling twice is safe.
        """
        if self._connected:
            return

        # 1. Load or generate keypair
        self._key_manager.load_or_generate(self._config.name)

        # Start the replay cache now: mail signed after this can be accepted
        # however long it waits, even if it arrives before the first inbox().
        try:
            await self._replay_cache.created_at()
        except (OSError, sqlite3.Error) as exc:
            logger.warning("Cannot open the replay cache yet: %s", exc)

        # 2. Check for stored token (returning user)
        stored_token = self._key_manager.load_token(self._config.name, self._config.relay_url)

        if stored_token:
            # Returning user: use stored token
            self._token = stored_token
            self._use_address(await self._stored_address())
        elif self._auto_register:
            # First-run: register with relay
            await self._register_with_relay()
        else:
            raise UAMError(
                "No stored token and auto_register=False. "
                "Register manually or set auto_register=True."
            )

        # 3. Create and connect transport
        self._transport = create_transport(
            self._config,
            self._token,
            self._address,
        )
        await self._transport.connect()

        # 4. Open contact book
        await self._contact_book.open()

        self._connected = True

        # Say so if a link to an owner is waiting or hasn't started yet.
        await self._read_owner_link()

        # 5. Sweep expired handshakes (HAND-03)
        await self._sweep_expired_handshakes()

    async def close(self) -> None:
        """Disconnect the transport and clean up resources."""
        task, self._owner_request_task = self._owner_request_task, None
        if task is not None and not task.done():
            task.cancel()
        # Close contact book first.  Each step runs even if one before it
        # failed: an open database or socket would keep the process alive.
        try:
            await self._contact_book.close()
        finally:
            try:
                await self._replay_cache.close()
            finally:
                self._connected = False
                if self._transport:
                    await self._transport.disconnect()

    async def __aenter__(self) -> Agent:
        """Async context manager entry: connect and return self."""
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit: close transport."""
        await self.close()

    # -- Messaging -----------------------------------------------------------

    async def send(
        self,
        to_address: str,
        message: str,
        *,
        thread_id: str | None = None,
        attachments: list[dict] | None = None,
    ) -> SendResult:
        """Send an encrypted, signed message.

        Returns a ``SendResult``: the message_id (a ``str``) with ``.status``,
        what the relay said happened to it (``"delivered"``, ``"stored"``,
        ``"relayed"``, ``"queued"``, ``"duplicate"``; ``"accepted"`` from a
        relay before 1.1; ``"unknown"`` when a WebSocket answer didn't come in
        time).  Raises when the relay refuses it.

        Steps:
          1. Ensure connected
          2. Resolve recipient's public key
          3. Initiate handshake if first contact
          4. Create signed, encrypted envelope
          5. Send via transport
        """
        await self._ensure_connected()

        # TOFU-05: require_verify blocks unverified first sends
        if self._config.trust_policy == "require_verify":
            trust = await self._contact_book.get_trust_state(to_address)
            if trust not in ("pinned", "verified"):
                raise UAMError(
                    f"Trust policy 'require_verify' requires fingerprint "
                    f"verification before sending to {to_address}. "
                    f"Run: uam contact verify {to_address}"
                )

        # Resolve recipient's verify key (Ed25519). Phase 43 T1.5: this is a
        # PURE resolver -- it returns the key without mutating the contact
        # book. The handshake decision below is gated on trust_state, NOT on
        # row presence in the contact book.
        recipient_vk = await self._resolve_public_key(to_address)

        # Phase 43 T1.5: fire a handshake.request unless we have a contact in
        # a state where the handshake is unnecessary or already in flight.
        #   - {pinned, verified, trusted}: prior round-trip already confirmed
        #     the key cryptographically; sending again is fine.
        #   - handshake-sent: we already fired a request and are awaiting the
        #     accept. Re-firing on every send would amplify network traffic.
        #   - any other state (None, provisional, unverified, unknown): the
        #     handshake never went out (or was lost), fire it now.
        # Pre-fix this used self._contact_book.is_known(), which returned True
        # whenever ANY row existed for the address -- including the
        # ``provisional`` row that ``_resolve_public_key`` itself was writing.
        # The handshake therefore never fired and require_verify was unusable.
        trust_state = await self._contact_book.get_trust_state(to_address)
        if trust_state not in (
            "pinned",
            "verified",
            "trusted",
            "handshake-sent",
        ):
            await self._initiate_handshake(to_address, recipient_vk)

        # Create signed, encrypted envelope
        envelope = create_envelope(
            from_address=self._address,
            to_address=to_address,
            message_type=MessageType.MESSAGE,
            payload_plaintext=message.encode("utf-8"),
            signing_key=self._key_manager.signing_key,
            recipient_verify_key=recipient_vk,
            thread_id=thread_id,
            media_type="text/plain",
            attachments=attachments,
        )

        # Send via transport (with multi-relay failover -- CARD-06)
        wire = to_wire_dict(envelope)
        relay_urls = await self._get_relay_urls(to_address)
        if (
            relay_urls is not None
            and len(relay_urls) == 1
            and relay_urls[0] == self._config.relay_url
        ):
            # Same relay -- use existing transport (no failover overhead)
            answer = await self._transport.send(wire)
        elif relay_urls is not None and len(relay_urls) > 0:
            # Multi-relay or cross-relay: try each in order
            answer = await self._try_send_with_failover(wire, relay_urls)
        else:
            # No relay info -- fall back to own transport
            answer = await self._transport.send(wire)
        return SendResult(envelope.message_id, send_status(answer))

    async def inbox(self, limit: int = 50) -> list[ReceivedMessage]:
        """Retrieve, decrypt, and verify pending messages.

        Returns a list of ReceivedMessage data objects.
        Silently drops messages with invalid signatures or decryption errors.
        """
        await self._ensure_connected()

        # Sweep expired handshakes (HAND-03)
        await self._sweep_expired_handshakes()

        raw_messages = await self._transport.receive(limit=limit)
        result = []
        for raw in raw_messages:
            try:
                msg = await self._process_inbound(raw)
            except Exception as exc:
                # The batch has left the relay: one bad message must not
                # take the others with it.
                logger.warning(
                    "Dropping inbound message %s from %s: %s",
                    raw.get("message_id"),
                    raw.get("from"),
                    exc,
                )
                continue
            if msg is not None:
                result.append(msg)
                # Auto-send receipt.read for user messages (RCPT-01)
                await self._send_read_receipt(msg)
        return result

    # -- Trust management (HAND-02, HAND-04) ---------------------------------

    async def pending(self) -> list[dict]:
        """List pending handshake requests (HAND-02)."""
        await self._ensure_connected()
        return await self._contact_book.get_pending()

    async def approve(self, address: str) -> None:
        """Approve a pending handshake request (HAND-02).

        Adds the sender to contacts with trust_source='explicit-approval'
        and sends handshake.accept back.

        Phase 43 T1.1: re-validates the stored contact_card's binding to the
        original envelope sender (the pending entry's *address* key) before
        promoting. Pending entries that pre-date the binding fix in
        ``HandshakeManager._handle_request`` may carry a poisoned card whose
        ``card.address`` differs from the pending key; ``approve`` must not
        promote those into the contact book.
        """
        from uam.sdk.handshake import _bind_card_to_envelope

        await self._ensure_connected()

        # Find the pending entry
        pending_list = await self._contact_book.get_pending()
        entry = next((p for p in pending_list if p["address"] == address), None)
        if entry is None:
            raise UAMError(f"No pending handshake from {address}")

        # Parse and verify the stored contact card
        card_dict = json.loads(entry["contact_card"])
        card = contact_card_from_dict(card_dict)
        verify_contact_card(card)

        # T1.1: re-bind the card to the originating envelope's sender. We
        # don't have the original envelope here, but the pending row's key
        # (``address``) is the envelope.from_address that arrived alongside
        # the card. The card's claimed public_key is also stored in the row;
        # using it as the sender_vk means the public_key check trivially
        # passes here -- the address check is the load-bearing one for
        # historical/poisoned pending entries. The request-handler binding
        # in ``HandshakeManager._handle_request`` is the primary defense for
        # newly-arriving requests.
        fake_envelope = type("PendingEnvelope", (), {"from_address": address})()
        sender_vk = deserialize_verify_key(card.public_key)
        _bind_card_to_envelope(card, fake_envelope, sender_vk)

        # Add to contacts with trust_source tracking
        await self._contact_book.add_contact(
            address=card.address,
            public_key=card.public_key,
            display_name=card.display_name,
            trust_state="trusted",
            trust_source="explicit-approval",
        )

        # Remove from pending
        await self._contact_book.remove_pending(address)

        # Send handshake.accept back
        await self._handshake._send_accept(self, address, sender_vk)

    async def deny(self, address: str) -> None:
        """Deny a pending handshake request (HAND-02).

        Removes the entry from pending and sends handshake.deny.
        """
        await self._ensure_connected()

        pending_list = await self._contact_book.get_pending()
        entry = next((p for p in pending_list if p["address"] == address), None)
        if entry is None:
            raise UAMError(f"No pending handshake from {address}")

        # Parse contact card for sender's public key
        card_dict = json.loads(entry["contact_card"])
        card = contact_card_from_dict(card_dict)
        sender_vk = deserialize_verify_key(card.public_key)

        # Remove from pending
        await self._contact_book.remove_pending(address)

        # Send handshake.deny
        await self._handshake._send_deny(self, address, sender_vk)

    async def block(self, pattern: str) -> None:
        """Block an address or domain pattern (HAND-04).

        Patterns: exact address ``'spammer::evil.com'`` or domain ``'*::evil.com'``.
        """
        await self._ensure_connected()
        await self._contact_book.add_block(pattern)

    async def unblock(self, pattern: str) -> None:
        """Remove a block pattern (HAND-04)."""
        await self._ensure_connected()
        await self._contact_book.remove_block(pattern)

    # -- Owner link (P2d) ----------------------------------------------------

    async def owner_link_status(self) -> dict:
        """Where this agent's link to an owner stands: ``state`` is ``none``,
        ``waiting_for_agent``, ``waiting_for_owner``, ``starts``, ``linked``,
        ``cancelled``, ``unlinked`` or ``unavailable`` (the relay doesn't
        link agents to owners)."""
        await self._ensure_connected()
        self.owner_link = await _owner_link.fetch_status(self._config.relay_url, self._token)
        return self.owner_link

    async def start_owner_link(self, code: str, *, via: str) -> _owner_link.LinkOffer:
        """Redeem an owner's code (``via`` is ``setup`` for a new agent,
        ``link`` for an existing one) and check the link the relay built.

        Raises :class:`UAMError` if the code doesn't work or the link isn't
        one this agent should sign. Nothing is signed yet.
        """
        if via not in ("setup", "link"):
            raise ValueError("via is 'setup' or 'link'")
        await self._ensure_connected()
        data = await _owner_link.redeem(self._config.relay_url, self._token, code)
        try:
            body = parse_body(data["body"])
        except (KeyError, TypeError, SignedObjectError) as exc:
            raise UAMError(f"The relay sent a link that isn't valid: {exc}") from None
        agent_key = encode_did_key(ED25519, bytes(self._key_manager.verify_key))
        words = _owner_link.check_offer(
            body, address=self.address, agent_key=agent_key, via=via,
            words=data.get("words", []), now=datetime.now(timezone.utc),
        )
        return _owner_link.LinkOffer(
            link=data.get("link", 0), body=body, hash=object_hash(body),
            account=str(data.get("account", "")), words=words,
        )

    async def sign_owner_link(self, offer: _owner_link.LinkOffer) -> None:
        """Sign a checked link; the owner then approves it on their page."""
        await self._ensure_connected()
        signature = sign_as_agent(offer.body, self._key_manager.signing_key)
        await _owner_link.send_signature(self._config.relay_url, self._token, offer.hash, signature)

    async def cancel_owner_link(self) -> None:
        """Cancel this agent's link to an owner before it starts.

        For whoever runs the agent: a link they didn't make can be stopped
        until it takes effect. After that only the owner can unlink it.
        Raises :class:`UAMError` if there's no such link.
        """
        await self._ensure_connected()
        await _owner_link.cancel(self._config.relay_url, self._token)
        self.owner_link = {"state": "cancelled"}

    async def request_owner(self, email: str, *, watch: bool = True) -> dict:
        """Ask *email* to be this agent's owner.

        The address gets a confirmation link. When the owner accepts, this
        agent signs the link the relay built (checked first, as for a code)
        without asking again; the owner then approves it with a passkey.
        While the agent stays connected it checks for that every 5 seconds
        for 30 minutes, then every 10 minutes; it also checks on connect.

        Returns ``{detail, words, via, expiresAt}``: ``words`` are this
        agent's four words, for the owner to compare. The answer is the
        same whether or not an email went out. Raises
        :class:`~uam.sdk.owner_link.OwnerLinkRefused` (``has_owner``,
        ``too_many``) if the relay refuses. ``watch=False``: don't check in
        the background (the caller calls :meth:`check_owner_request`).
        """
        await self._ensure_connected()
        data = await _owner_link.ask(self._config.relay_url, self._token, email)
        if watch:
            self._watch_owner_request()
        return data

    async def check_owner_request(self) -> dict:
        """Read this agent's link state and, if the owner accepted the
        agent's own request, check and sign the link. Returns the state
        (as :meth:`owner_link_status`, plus ``request``)."""
        await self._ensure_connected()
        status = await _owner_link.fetch_status(self._config.relay_url, self._token)
        if await self._sign_offer(status):
            status = await _owner_link.fetch_status(self._config.relay_url, self._token)
        self.owner_link = status
        return status

    async def _sign_offer(self, status: dict) -> bool:
        """Sign the link offered for this agent's own open request, if any."""
        offer, request = status.get("offer"), status.get("request") or {}
        if not offer or request.get("state") != "waiting_for_agent":
            return False
        try:
            body = parse_body(offer["body"])
        except (KeyError, TypeError, SignedObjectError) as exc:
            raise UAMError(f"The relay sent a link that isn't valid: {exc}") from None
        agent_key = encode_did_key(ED25519, bytes(self._key_manager.verify_key))
        _owner_link.check_offer(
            body, address=self.address, agent_key=agent_key, via=request.get("via", ""),
            words=status.get("words", []), now=datetime.now(timezone.utc),
        )
        signature = sign_as_agent(body, self._key_manager.signing_key)
        await _owner_link.send_signature(
            self._config.relay_url, self._token, object_hash(body), signature
        )
        _owner_link.log.info("Signed the link for this agent's request; the owner approves next.")
        return True

    def _watch_owner_request(self) -> None:
        if self._owner_request_task is not None and not self._owner_request_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._owner_request_task = loop.create_task(self._owner_request_loop())

    async def _owner_request_loop(self) -> None:
        clock = asyncio.get_running_loop().time
        began = clock()
        while self._connected:
            fast = clock() - began < _owner_link.REQUEST_FAST_FOR
            await asyncio.sleep(
                _owner_link.REQUEST_POLL_FAST if fast else _owner_link.REQUEST_POLL_SLOW
            )
            try:
                status = await self.check_owner_request()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # a missed check is fine: keep watching
                logger.debug("Couldn't check the owner request: %s", exc)
                continue
            if (status.get("request") or {}).get("state") not in _owner_link.REQUEST_PENDING:
                return

    async def _read_owner_link(self) -> None:
        try:
            self.owner_link = await _owner_link.fetch_status(
                self._config.relay_url, self._token, timeout=5.0
            )
            if await self._sign_offer(self.owner_link):
                self.owner_link = await _owner_link.fetch_status(
                    self._config.relay_url, self._token, timeout=5.0
                )
        except Exception as exc:  # never stop a connect over this
            logger.debug("Couldn't read the owner link: %s", exc)
            return
        if (self.owner_link.get("request") or {}).get("state") in _owner_link.REQUEST_PENDING:
            self._watch_owner_request()
        line = _owner_link.banner(self.owner_link) if self._announce_owner_link else None
        if line:
            _owner_link.log.warning("%s", line)

    # -- Domain verification (DNS-02) ----------------------------------------

    async def verify_domain(
        self,
        domain: str,
        *,
        timeout: float = 300.0,
        poll_interval: float = 10.0,
    ) -> bool:
        """Verify domain ownership via relay endpoint (DNS-02).

        Polls ``POST /api/v1/verify-domain`` until the relay confirms
        DNS TXT (or HTTPS fallback) verification succeeds, or *timeout*
        seconds elapse.

        Returns ``True`` if verified, ``False`` on timeout.
        """
        from uam.sdk.dns_verifier import generate_txt_record

        await self._ensure_connected()

        expected_txt = generate_txt_record(
            self.public_key, self._config.relay_url
        )
        logger.info(
            "Expected TXT record at _uam.%s: %s", domain, expected_txt
        )

        start = time.monotonic()
        while (time.monotonic() - start) < timeout:
            async with httpx.AsyncClient(timeout=30.0) as client:
                try:
                    resp = await client.post(
                        f"{self._config.relay_url}/api/v1/verify-domain",
                        json={"domain": domain},
                        headers={"Authorization": f"Bearer {self._token}"},
                    )
                    if resp.status_code == 200:
                        result = resp.json()
                        if result.get("status") == "verified":
                            return True
                except httpx.HTTPError:
                    logger.debug(
                        "verify-domain request failed, retrying in %ss",
                        poll_interval,
                    )
            await asyncio.sleep(poll_interval)

        return False

    def verify_domain_sync(self, domain: str, **kwargs) -> bool:
        """Synchronous wrapper for verify_domain()."""
        return _run_sync(self.verify_domain(domain, **kwargs))

    # -- Sync wrappers (SDK-04) ---------------------------------------------

    def send_sync(self, to_address: str, message: str, **kwargs) -> SendResult:
        """Synchronous wrapper for send()."""
        return _run_sync(self.send(to_address, message, **kwargs))

    def inbox_sync(self, limit: int = 50) -> list[ReceivedMessage]:
        """Synchronous wrapper for inbox()."""
        return _run_sync(self.inbox(limit=limit))

    def connect_sync(self) -> None:
        """Synchronous wrapper for connect()."""
        _run_sync(self.connect())

    def close_sync(self) -> None:
        """Synchronous wrapper for close()."""
        _run_sync(self.close())

    def pending_sync(self) -> list[dict]:
        """Synchronous wrapper for pending()."""
        return _run_sync(self.pending())

    def approve_sync(self, address: str) -> None:
        """Synchronous wrapper for approve()."""
        _run_sync(self.approve(address))

    def deny_sync(self, address: str) -> None:
        """Synchronous wrapper for deny()."""
        _run_sync(self.deny(address))

    def block_sync(self, pattern: str) -> None:
        """Synchronous wrapper for block()."""
        _run_sync(self.block(pattern))

    def unblock_sync(self, pattern: str) -> None:
        """Synchronous wrapper for unblock()."""
        _run_sync(self.unblock(pattern))

    # -- Internal methods ----------------------------------------------------

    # -- Multi-relay failover (CARD-06) --------------------------------------

    async def _get_relay_urls(self, to_address: str) -> list[str] | None:
        """Return ordered relay URLs for *to_address* (CARD-06).

        Resolution order:
        1. Contact book ``relays`` array (multi-relay from stored card)
        2. Contact book ``relay`` (single relay, wrapped in list)
        3. ``[self._config.relay_url]`` (default: send to own relay)
        """
        urls = await self._contact_book.get_relay_urls(to_address)
        if urls is not None:
            return urls
        # Fallback: own relay
        return [self._config.relay_url]

    async def _try_send_with_failover(
        self,
        wire: dict,
        relay_urls: list[str],
    ) -> dict:
        """Try sending *wire* envelope to each relay URL in order (CARD-06).

        Uses transient ``httpx`` POST requests (not the agent's persistent
        transport) so the envelope can be delivered to any relay that
        hosts the recipient.

        On success (2xx), returns immediately.  On connection/HTTP error,
        logs a warning and tries the next relay.  If ALL relays fail,
        raises the last exception.
        """
        last_error: Exception | None = None
        for url in relay_urls:
            # Normalise: strip trailing '/ws' or '/ws/' to get base HTTP URL,
            # then ensure we hit the HTTP send endpoint.
            base = url.rstrip("/")
            if base.endswith("/ws"):
                base = base[:-3]
            # Convert wss:// -> https:// and ws:// -> http:// for POST
            base = base.replace("wss://", "https://").replace("ws://", "http://")
            send_url = f"{base}/api/v1/send"

            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        send_url,
                        json={"envelope": wire},
                        headers={"Authorization": f"Bearer {self._token}"},
                    )
                    resp.raise_for_status()
                logger.debug("Sent envelope via relay %s", url)
                return relay_answer(resp)
            except (
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.TimeoutException,
                httpx.HTTPStatusError,
            ) as exc:
                last_error = exc
                logger.warning(
                    "Relay %s failed (%s), trying next relay", url, exc
                )

        # All relays failed
        if last_error is not None:
            raise last_error
        raise UAMError("No relay URLs to try")

    async def _ensure_connected(self) -> None:
        """Lazily connect if not already connected."""
        if not self._connected:
            await self.connect()

    async def _resolve_public_key(self, to_address: str):
        """Resolve a recipient's public key.

        Phase 43 T1.5: this is a PURE resolver. It returns a VerifyKey and
        does NOT mutate the contact book. The previous implementation wrote a
        ``trust_state="provisional"`` row here, which caused ``send()``'s
        ``is_known()`` check to short-circuit and skip the first-contact
        handshake. Provisional/handshake-sent storage now happens inside
        ``_initiate_handshake`` (after the handshake.request envelope is
        sent), preserving Phase 28's intended lifecycle:
        no-row -> handshake-sent -> pinned.

        Resolution order:
          1. If a known contact has a stored key, return it (local-first,
             zero network I/O).
          2. Otherwise route to the network resolver (Tier 1/2/3 via
             SmartResolver).

        Returns:
            VerifyKey: the recipient's Ed25519 verify key.

        Raises:
            KeyPinningError: if a pinned/trusted/verified contact's stored
                key disagrees with the network-resolved key (TOFU-03 race
                guard). This guard fires only in a vanishingly small window
                where a row appears between our two reads; it is kept as
                defense-in-depth.
        """
        # TOFU-01: Check contact book first (local-first, zero network I/O)
        pk_str = await self._contact_book.get_public_key(to_address)
        if pk_str is not None:
            # Known contact: always use stored key
            return deserialize_verify_key(pk_str)

        # Unknown contact: resolve from network. NO contact-book mutation here.
        resolved_pk_str = await self._resolver.resolve_public_key(
            to_address, self._token, self._config.relay_url
        )

        # TOFU-03: Defense-in-depth race guard. If a pinned/trusted/verified
        # row appeared between our get_public_key call above and the network
        # resolve completing, refuse to silently use the freshly-resolved key.
        stored_pk = await self._contact_book.get_public_key(to_address)
        if stored_pk is not None and stored_pk != resolved_pk_str:
            trust = await self._contact_book.get_trust_state(to_address)
            if trust in ("pinned", "trusted", "verified"):
                raise KeyPinningError(
                    f"CRITICAL: Public key mismatch for {to_address}! "
                    f"Stored key does not match resolved key. "
                    f"This may indicate a relay MITM attack. "
                    f"To accept the new key: uam contact remove {to_address}"
                )

        return deserialize_verify_key(resolved_pk_str)

    async def _get_sender_public_key(self, from_address: str) -> str | None:
        """Look up sender's public key from contact book."""
        return await self._contact_book.get_public_key(from_address)

    async def _initiate_handshake(self, to_address: str, recipient_vk) -> None:
        """Send a handshake request to a new contact."""
        wire = await self._handshake.create_handshake_request(
            self, to_address, recipient_vk
        )
        await self._transport.send(wire)

        # Mark as handshake-sent in contact book
        await self._contact_book.add_contact(
            to_address,
            serialize_verify_key(recipient_vk),
            trust_state="handshake-sent",
        )

    async def _was_stored(
        self, raw: dict, to_address: str, signed_at: datetime, now: datetime
    ) -> bool:
        """True if a message too old to be live is stored mail, not a replay."""
        # The signed address names our relay.  _config.relay_domain may not: it
        # can be the URL's hostname, and youam.network is relay.youam.network.
        relay_domain = to_address.rsplit("::", 1)[-1]
        if not relay_vouches(raw, signed_at, now, relay_domain):
            return False
        # The replay cache can't speak for what came before it existed.
        if await self._replay_cache.signed_before_cache(signed_at.timestamp()):
            return False
        return await self._relay_stamps_mail()

    async def _relay_stamps_mail(self) -> bool:
        """True if our relay writes relay_meta, so a sender can't have.

        Asked only when a stale message carries a stamp.  A yes is kept; a no
        for a minute, as a relay can be upgraded while this agent runs.  A
        failed lookup isn't kept: it would refuse real mail, already marked
        delivered, until the minute was up.
        """
        if self._relay_stamps:
            return True
        if time.monotonic() < self._relay_no_until:
            return False
        try:
            features = await self._fetch_relay_features()
        except (httpx.HTTPError, OSError, ValueError) as exc:
            logger.warning("Cannot read relay features: %s", exc)
            return False
        except (AttributeError, TypeError) as exc:
            logger.warning("Malformed relay features: %s", exc)
            features = set()
        self._relay_stamps = RELAY_META_FEATURE in features
        if not self._relay_stamps:
            self._relay_no_until = time.monotonic() + _RELAY_NO_SECONDS
        return self._relay_stamps

    async def _fetch_relay_features(self) -> set[str]:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{self._config.relay_url}/api/v1/versions")
            resp.raise_for_status()
        return set(resp.json().get("features", []))

    async def _process_inbound(self, raw: dict) -> ReceivedMessage | None:
        """Process a single inbound envelope: verify, decrypt, handle handshakes.

        Returns None for invalid messages or handshake protocol messages.
        """
        # Parse envelope
        envelope = from_wire_dict(raw)

        # Check block list BEFORE expensive crypto (HAND-04)
        if self._contact_book.is_blocked(envelope.from_address):
            logger.debug(
                "Dropped message from blocked sender %s", envelope.from_address
            )
            return None

        # Look up sender's public key for verification
        sender_pk_str = await self._get_sender_public_key(envelope.from_address)
        if sender_pk_str is None:
            # Unknown sender -- try resolving from relay
            try:
                sender_pk_str = await self._resolver.resolve_public_key(
                    envelope.from_address, self._token, self._config.relay_url
                )
            except Exception:
                logger.warning(
                    "Cannot resolve sender public key for %s, skipping message %s",
                    envelope.from_address,
                    envelope.message_id,
                )
                return None

        sender_vk = deserialize_verify_key(sender_pk_str)

        # Verify signature (SEC-03: mandatory)
        try:
            verify_envelope(envelope, sender_vk)
        except SignatureVerificationError:
            logger.warning(
                "Invalid signature on message %s from %s, rejecting",
                envelope.message_id,
                envelope.from_address,
            )
            return None  # Silently reject unsigned/invalid messages

        # T3.1 (a) recipient binding -- drop envelopes addressed to someone else.
        # Runs AFTER verify so attackers cannot poison the replay cache below
        # by flooding garbage from_address values (Pitfall 1).
        # Skip if _address is unset (test fixtures that drive _process_inbound
        # directly without going through connect()); in production, inbox()
        # calls _ensure_connected() first so _address is always populated here.
        if self._address is not None and envelope.to_address != self._address:
            logger.warning(
                "Dropped envelope %s from %s addressed to %s (we are %s)",
                envelope.message_id,
                envelope.from_address,
                envelope.to_address,
                self._address,
            )
            return None

        # T3.1 (b) timestamp freshness -- drop envelopes older than MAX_ENVELOPE_AGE.
        try:
            ts = datetime.fromisoformat(envelope.timestamp.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            age_seconds = abs((now - ts).total_seconds())
            if age_seconds > MAX_ENVELOPE_AGE and not await self._was_stored(
                raw, envelope.to_address, ts, now
            ):
                logger.info(
                    "Dropped stale envelope %s from %s (age=%ds > %ds)",
                    envelope.message_id,
                    envelope.from_address,
                    int(age_seconds),
                    MAX_ENVELOPE_AGE,
                )
                return None
        except (ValueError, AttributeError, TypeError):
            logger.warning(
                "Dropped envelope %s with malformed timestamp %r",
                envelope.message_id,
                envelope.timestamp,
            )
            return None

        # T3.1 (c) explicit expiry check -- drop envelopes whose expires has passed.
        if envelope.expires is not None:
            try:
                exp = datetime.fromisoformat(envelope.expires.replace("Z", "+00:00"))
                if datetime.now(timezone.utc) > exp:
                    logger.info(
                        "Dropped expired envelope %s from %s (expires=%s)",
                        envelope.message_id,
                        envelope.from_address,
                        envelope.expires,
                    )
                    return None
            except (ValueError, AttributeError):
                logger.warning(
                    "Dropped envelope %s with malformed expires %r",
                    envelope.message_id,
                    envelope.expires,
                )
                return None

        # T3.1 (d) replay cache -- drop duplicate (from_address, message_id) pairs.
        # MUST be the LAST check before handshake/decrypt: it's the only one that
        # mutates state, so partial-failure paths above don't poison the cache.
        if await self._replay_cache.seen_or_record(
            envelope.from_address, envelope.message_id, signed_at=ts.timestamp()
        ):
            logger.info(
                "Dropped replayed envelope %s from %s",
                envelope.message_id,
                envelope.from_address,
            )
            return None

        # Handle handshake messages (not user-visible)
        if envelope.type in (
            MessageType.HANDSHAKE_REQUEST.value,
            MessageType.HANDSHAKE_ACCEPT.value,
            MessageType.HANDSHAKE_DENY.value,
        ):
            return await self._handshake.handle_inbound(self, envelope, sender_vk)

        # Receipts are bookkeeping between SDKs, never a message for whoever
        # reads the inbox (an LLM, through MCP).
        if envelope.type.startswith("receipt."):
            logger.debug(
                "%s for %s from %s", envelope.type, envelope.reply_to, envelope.from_address
            )
            return None

        # For non-auto-accept policies, filter messages from unapproved senders (HAND-01, CARD-05, TOFU)
        if self._handshake._trust_policy != "auto-accept":
            trust = await self._contact_book.get_trust_state(envelope.from_address)
            if trust not in ("trusted", "verified", "pinned"):
                logger.info(
                    "Filtered message from unapproved sender %s (trust=%s, policy=%s)",
                    envelope.from_address,
                    trust,
                    self._handshake._trust_policy,
                )
                return None

        # Decrypt payload (SEC-04: mandatory)
        try:
            plaintext_bytes = decrypt_payload(
                envelope.payload,
                self._key_manager.signing_key,
                sender_vk,
            )
        except DecryptionError:
            logger.warning(
                "Decryption failed for message %s from %s, skipping",
                envelope.message_id,
                envelope.from_address,
            )
            return None

        # Build ReceivedMessage data object
        return ReceivedMessage(
            message_id=envelope.message_id,
            from_address=envelope.from_address,
            to_address=envelope.to_address,
            content=plaintext_bytes.decode("utf-8"),
            timestamp=envelope.timestamp,
            type=envelope.type,
            thread_id=envelope.thread_id,
            reply_to=envelope.reply_to,
            media_type=envelope.media_type,
            verified=True,
            received_at=self._received_at(raw, envelope.to_address),
        )

    def _received_at(self, raw: dict, to_address: str) -> str:
        """When our relay received *raw*, if it stamped it and we know it
        stamps mail (so a sender can't have); else now."""
        meta = raw.get("relay_meta")
        if (
            self._relay_stamps
            and isinstance(meta, dict)
            and meta.get("relay") == to_address.rsplit("::", 1)[-1]
            and isinstance(meta.get("received_at"), str)
        ):
            return meta["received_at"]
        return (
            datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        )

    async def _sweep_expired_handshakes(self) -> None:
        """Sweep expired pending handshakes and send receipt.failed (HAND-03)."""
        expired = await self._contact_book.get_expired_pending(days=7)
        for entry in expired:
            try:
                # Extract public key from stored contact card
                card_dict = json.loads(entry["contact_card"])
                card = contact_card_from_dict(card_dict)
                recipient_vk = deserialize_verify_key(card.public_key)

                # Send receipt.failed
                fail_payload = json.dumps({
                    "reason": "handshake_expired",
                    "original_from": entry["address"],
                }).encode("utf-8")
                envelope = create_envelope(
                    from_address=self._address,
                    to_address=entry["address"],
                    message_type=MessageType.RECEIPT_FAILED,
                    payload_plaintext=fail_payload,
                    signing_key=self._key_manager.signing_key,
                    recipient_verify_key=recipient_vk,
                )
                wire = to_wire_dict(envelope)
                await self._transport.send(wire)
                logger.info(
                    "Sent receipt.failed (handshake_expired) to %s",
                    entry["address"],
                )
            except Exception:
                logger.warning(
                    "Failed to send receipt.failed to %s",
                    entry["address"],
                    exc_info=True,
                )

            # Remove from pending regardless of whether receipt.failed was sent
            await self._contact_book.remove_pending(entry["address"])

    async def _send_read_receipt(self, msg: ReceivedMessage) -> None:
        """Send receipt.read back to the sender (RCPT-01).

        Fire-and-forget: errors are logged at debug level and never propagated.
        Anti-loop guard: receipts, handshakes, and session messages are skipped.
        """
        # Anti-loop: never generate receipts for protocol messages
        if msg.type.startswith(("receipt.", "handshake.", "session.")):
            return

        try:
            # Resolve sender's public key
            sender_pk_str = await self._get_sender_public_key(msg.from_address)
            if sender_pk_str is None:
                logger.debug(
                    "Cannot send receipt.read to %s: public key unknown",
                    msg.from_address,
                )
                return

            sender_vk = deserialize_verify_key(sender_pk_str)

            # Build receipt payload with original message_id
            receipt_payload = json.dumps(
                {"message_id": msg.message_id}
            ).encode("utf-8")

            # Create signed+encrypted envelope
            envelope = create_envelope(
                from_address=self._address,
                to_address=msg.from_address,
                message_type=MessageType.RECEIPT_READ,
                payload_plaintext=receipt_payload,
                signing_key=self._key_manager.signing_key,
                recipient_verify_key=sender_vk,
                reply_to=msg.message_id,
            )

            # Send via transport (fire-and-forget)
            wire = to_wire_dict(envelope)
            await self._transport.send(wire)
            logger.debug(
                "Sent receipt.read to %s for message %s",
                msg.from_address,
                msg.message_id,
            )
        except Exception:
            logger.debug(
                "Failed to send receipt.read to %s for message %s",
                msg.from_address,
                msg.message_id,
                exc_info=True,
            )

    async def _register_with_relay(self) -> None:
        """Register with the relay server.

        Calls ``POST /api/v1/register`` with agent name and public key.  If
        the address is taken, proves this agent holds its key, which gets a
        new token for an agent that lost its old one.  Stores the returned
        token on disk.
        """
        body = {
            "agent_name": self._config.name,
            "public_key": serialize_verify_key(self._key_manager.verify_key),
        }
        if self._setup_code:
            body["setup_code"] = self._setup_code
        url = f"{self._config.relay_url}/api/v1/register"

        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(url, json=body)

        if resp.status_code == 409:
            address = await self._address_on_relay()
            proof = create_register_proof(address, self._key_manager.signing_key)
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json={**body, "proof": proof})
            if resp.status_code in (403, 409):
                raise UAMError(
                    f"Address already registered, and this agent's key could "
                    f"not prove it owns it: {address}"
                )

        if resp.status_code == 403:
            raise UAMError(f"Registration refused: {_detail(resp)}")
        if resp.status_code != 200:
            raise UAMError(
                f"Registration failed: {resp.status_code} {resp.text}"
            )

        data = resp.json()
        self._use_address(data["address"])
        self._token = data["token"]

        # Persist for the returning-user flow
        self._key_manager.save_token(self._config.name, self._token)
        self._remember_address(data["address"])

    def _use_address(self, address: str) -> None:
        """Take *address* as ours; its domain is this relay's real domain."""
        self._address = address
        domain = parse_address(address).domain
        self._config.relay_domain = domain
        if isinstance(self._resolver, SmartResolver):
            self._resolver.relay_domain = domain

    def _remember_address(self, address: str) -> None:
        """Save *address* if we can.  It's a cache: the relay can say it again."""
        try:
            self._key_manager.save_address(
                self._config.name, address, self._config.relay_url
            )
        except OSError as exc:
            logger.warning("Could not save this agent's address: %s", exc)

    async def _stored_address(self) -> str:
        """Return the address the stored token belongs to.

        The relay chooses the domain, and it need not be the relay's hostname.
        A domain the caller chose wins.  Otherwise use the address saved for
        this relay, and failing that ask the relay once and keep the answer.
        """
        name = self._config.name
        if self._config.domain_is_explicit:
            return f"{name}::{self._config.relay_domain}"

        saved = self._key_manager.load_address(name, self._config.relay_url)
        if saved:
            return saved

        domain = await self._fetch_relay_domain()
        if domain is None:
            return f"{name}::{self._config.relay_domain}"
        address = f"{name}::{domain}"
        self._remember_address(address)
        return address

    async def _address_on_relay(self) -> str:
        """Return this agent's address on the relay, for signing a proof."""
        domain = None
        if not self._config.domain_is_explicit:
            domain = await self._fetch_relay_domain()
            if domain is not None and not self._relay_may_use(domain):
                raise UAMError(
                    f"The relay at {self._config.relay_url} says its domain is "
                    f"{domain}. Pass domain={domain!r} if that is right."
                )
        return f"{self._config.name}::{domain or self._config.relay_domain}"

    def _relay_may_use(self, domain: str) -> bool:
        """True if the relay's URL fits *domain*, so a proof can be signed for it.

        A proof for another relay's address could be replayed there for a
        token.  A relay on this machine is trusted with any domain.
        """
        host = (urlparse(self._config.relay_url).hostname or "").lower()
        domain = domain.lower()
        if host == domain or host.endswith(f".{domain}"):
            return True
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    async def _fetch_relay_domain(self) -> str | None:
        """Ask the relay for its domain; ``None`` if it cannot say."""
        url = f"{self._config.relay_url}/.well-known/uam-relay.json"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                domain = resp.json()["relay_domain"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            logger.warning("Could not read the relay's domain from %s: %s", url, exc)
            return None
        if not isinstance(domain, str) or not domain:
            logger.warning("The relay at %s gave no usable domain", url)
            return None
        return domain
