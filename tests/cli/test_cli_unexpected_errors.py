"""QA-001: a command that fails in a way nobody planned for still ends cleanly.

`uam send` hit a websockets ConnectionClosedError, which no handler caught:
the traceback went to the person, close_sync() never ran, and the agent's
open databases kept the process from exiting.  Every command that connects
an agent now closes it whatever happens and exits 1 with one line.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from uam.cli.main import cli
from uam.sdk.key_manager import KeyManager


class _Unplanned(Exception):
    """Stands in for an error from below the SDK (a socket library, say)."""


@pytest.fixture()
def uam_home(tmp_path: Path) -> Path:
    home = tmp_path / "uam_home"
    (home / "keys").mkdir(parents=True)
    KeyManager(home / "keys").load_or_generate("testagent")
    return home


def _run(uam_home: Path, args: list[str], fail: str):
    with patch("uam.cli.main.Agent") as MockAgent:
        instance = MagicMock()
        getattr(instance, fail).side_effect = _Unplanned("sent 1011 (internal error)")
        MockAgent.return_value = instance
        result = CliRunner().invoke(cli, args, env={"UAM_HOME": str(uam_home)})
    return result, instance


def test_send_says_the_message_was_not_sent(uam_home):
    result, agent = _run(uam_home, ["send", "bob::youam.network", "hi"], "send_sync")

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    lines = result.output.strip().splitlines()
    assert lines == ["Error: the message was not sent: sent 1011 (internal error)"]
    agent.close_sync.assert_called_once()


def test_send_closes_the_agent_when_connect_fails(uam_home):
    result, agent = _run(uam_home, ["send", "bob::youam.network", "hi"], "connect_sync")

    assert result.exit_code == 1
    assert len(result.output.strip().splitlines()) == 1
    assert "not sent" in result.output
    agent.close_sync.assert_called_once()


def test_send_still_reports_when_close_fails(uam_home):
    with patch("uam.cli.main.Agent") as MockAgent:
        from uam.sdk.message import SendResult

        instance = MagicMock()
        instance.send_sync.return_value = SendResult("msg-1", "delivered")
        instance.close_sync.side_effect = _Unplanned("close failed")
        MockAgent.return_value = instance
        result = CliRunner().invoke(
            cli, ["send", "bob::youam.network", "hi"], env={"UAM_HOME": str(uam_home)}
        )

    assert result.exit_code == 0
    assert "Message to bob::youam.network: delivered (id: msg-1)" in result.output


@pytest.mark.parametrize("args, fail", [
    (["inbox"], "inbox_sync"),
    (["pending"], "pending_sync"),
    (["approve", "bob::youam.network"], "approve_sync"),
    (["deny", "bob::youam.network"], "deny_sync"),
    (["card"], "contact_card"),
    (["verify-domain", "example.com"], "verify_domain_sync"),
    (["init", "--name", "newagent"], "connect_sync"),
])
def test_other_commands_close_and_exit_with_one_line(uam_home, args, fail):
    result, agent = _run(uam_home, args, fail)

    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)
    assert result.output.strip().splitlines()[-1] == "Error: sent 1011 (internal error)"
    agent.close_sync.assert_called_once()
