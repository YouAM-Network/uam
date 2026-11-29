"""QA-001: the WebSocket transport, against a real local WebSocket server.

`uam send` chained connect_sync(), send_sync() and close_sync(), each in its
own asyncio.run().  The first run's end cancelled the reader task, which
closed the socket (1011) and left it in place, so every send after it failed
with ConnectionClosedError.  These tests drive a real socket: the server runs
in its own thread and loop, on a free port, and never leaves this machine.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from unittest.mock import AsyncMock

import pytest
import websockets
from websockets.asyncio.server import serve

from uam.protocol.errors import TransportNotConnectedError, UAMError
from uam.protocol.crypto import generate_keypair, serialize_verify_key
from uam.sdk._sync import _run_sync
from uam.sdk.agent import Agent
from uam.sdk.contact_book import ContactBook
from uam.sdk.transport import websocket as ws_module
from uam.sdk.transport.websocket import WebSocketTransport

TOKEN = "made-up-token"


class _LocalRelay:
    """A WebSocket server that acks every frame with a message_id.

    *first_frames* are pushed to each client as soon as it connects.
    """

    def __init__(self, first_frames: list[str] | None = None) -> None:
        self.first_frames = first_frames or []
        self.received: list[dict] = []
        self.close_codes: list[int | None] = []
        self.port: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Future | None = None
        self._thread: threading.Thread | None = None

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/ws"

    async def _handler(self, ws) -> None:
        try:
            for frame in self.first_frames:
                await ws.send(frame)
            async for raw in ws:
                msg = json.loads(raw)
                self.received.append(msg)
                if "message_id" in msg:
                    await ws.send(json.dumps({
                        "type": "ack",
                        "message_id": msg["message_id"],
                        "status": "delivered",
                    }))
        except websockets.exceptions.ConnectionClosed:
            pass
        finally:
            rcvd = ws.protocol.close_rcvd
            self.close_codes.append(rcvd.code if rcvd is not None else None)

    def start(self) -> None:
        ready = threading.Event()

        def run() -> None:
            loop = asyncio.new_event_loop()
            self._loop = loop

            async def main() -> None:
                self._stop = loop.create_future()
                async with serve(
                    self._handler, "127.0.0.1", 0, subprotocols=[f"bearer.{TOKEN}"]
                ) as server:
                    self.port = next(iter(server.sockets)).getsockname()[1]
                    ready.set()
                    await self._stop

            loop.run_until_complete(main())
            loop.close()

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        assert ready.wait(5), "local relay did not start"

    def stop(self) -> None:
        if self._loop is not None and self._stop is not None:
            self._loop.call_soon_threadsafe(self._stop.set_result, None)
        if self._thread is not None:
            self._thread.join(5)

    def wait_for_closes(self, count: int = 1, timeout: float = 5.0) -> list[int | None]:
        deadline = time.monotonic() + timeout
        while len(self.close_codes) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        return list(self.close_codes)


@pytest.fixture()
def relay():
    r = _LocalRelay()
    r.start()
    yield r
    r.stop()


def _relay_with(frames: list[str]):
    r = _LocalRelay(first_frames=frames)
    r.start()
    return r


# -- (a) the sync API keeps one connection across calls -----------------------


def test_sync_calls_share_one_connection(relay):
    """connect, send, send, close as separate sync calls: what `uam send` does."""
    transport = WebSocketTransport(relay.ws_url, TOKEN)
    _run_sync(transport.connect())
    try:
        first = _run_sync(transport.send({"message_id": "m1"}))
        second = _run_sync(transport.send({"message_id": "m2"}))
    finally:
        _run_sync(transport.disconnect())

    assert first == {"type": "ack", "message_id": "m1", "status": "delivered"}
    assert second["message_id"] == "m2"
    # One connection, closed normally by disconnect(), not 1011 by a dying loop.
    assert relay.wait_for_closes() == [1000]


def test_agent_sync_api_connects_sends_and_closes(relay, tmp_path, monkeypatch):
    """The public sync API end to end: connect_sync, send_sync, close_sync."""
    monkeypatch.setenv("UAM_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("UAM_RELAY_URL", raising=False)
    monkeypatch.delenv("UAM_RELAY_DOMAIN", raising=False)

    agent = Agent(
        "alice",
        relay=relay.http_url,
        domain="test.local",
        key_dir=str(tmp_path / "keys"),
        auto_register=False,
    )
    # A returning agent: a stored token, and nothing asked of a real relay.
    monkeypatch.setattr(agent._key_manager, "load_token", lambda *a, **kw: TOKEN)

    async def no_owner_link() -> None:
        return None

    monkeypatch.setattr(agent, "_read_owner_link", no_owner_link)

    # Bob is a pinned contact: no handshake, and his mail goes to our relay.
    _, bob_vk = generate_keypair()

    async def pin_bob() -> None:
        book = ContactBook(agent._config.data_dir)
        await book.open()
        try:
            await book.add_contact(
                "bob::test.local", serialize_verify_key(bob_vk), trust_state="pinned"
            )
        finally:
            await book.close()

    asyncio.run(pin_bob())

    agent.connect_sync()
    try:
        result = agent.send_sync("bob::test.local", "hello bob")
    finally:
        agent.close_sync()

    assert result.status == "delivered"
    assert [m["message_id"] for m in relay.received] == [str(result)]
    assert relay.wait_for_closes() == [1000]
    assert agent._contact_book._db is None
    assert agent._replay_cache._db is None


# -- (b) a bad frame is skipped, not fatal -------------------------------------


@pytest.mark.parametrize("frame", ["not json {", "[1, 2, 3]", '"a string"', "null"])
async def test_a_bad_frame_does_not_end_the_connection(frame, caplog):
    relay = _relay_with([frame])
    try:
        transport = WebSocketTransport(relay.ws_url, TOKEN)
        await transport.connect()
        try:
            with caplog.at_level(logging.WARNING, logger=ws_module.__name__):
                answer = await asyncio.wait_for(transport.send({"message_id": "m1"}), 5)
        finally:
            await transport.disconnect()
    finally:
        relay.stop()

    assert answer == {"type": "ack", "message_id": "m1", "status": "delivered"}
    assert any("Skipping a frame" in r.getMessage() for r in caplog.records)
    assert relay.close_codes == [1000]


async def test_a_failing_handler_does_not_end_the_connection(caplog):
    envelope = {"uam_version": "0.1", "type": "message", "message_id": "in-1"}
    relay = _relay_with([json.dumps(envelope)])

    async def broken_callback(msg: dict) -> None:
        raise ValueError("callback bug")

    try:
        transport = WebSocketTransport(relay.ws_url, TOKEN, on_message=broken_callback)
        await transport.connect()
        try:
            with caplog.at_level(logging.WARNING, logger=ws_module.__name__):
                answer = await asyncio.wait_for(transport.send({"message_id": "m1"}), 5)
        finally:
            await transport.disconnect()
    finally:
        relay.stop()

    assert answer["status"] == "delivered"
    assert any(r.exc_info and "callback bug" in str(r.exc_info[1]) for r in caplog.records)


# -- (c) a closed connection is said plainly -----------------------------------


async def test_send_after_the_reader_is_cancelled_says_not_connected(relay):
    transport = WebSocketTransport(relay.ws_url, TOKEN)
    await transport.connect()
    transport._listen_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await transport._listen_task

    assert transport._ws is None
    assert not transport._connected.is_set()
    with pytest.raises(TransportNotConnectedError, match="not connected") as err:
        await transport.send({"message_id": "m1"})
    assert isinstance(err.value, UAMError)
    await transport.disconnect()


async def test_a_send_waiting_for_its_answer_ends_when_the_reader_stops(relay):
    """The reader going takes the answers with it: a waiting send returns None."""
    transport = WebSocketTransport(relay.ws_url, TOKEN)
    await transport.connect()
    waiting = transport._waiting["held"] = asyncio.get_running_loop().create_future()

    transport._listen_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await transport._listen_task

    assert waiting.done() and waiting.result() is None
    await transport.disconnect()


async def test_an_unexpected_error_reconnects(relay, monkeypatch, caplog):
    """An error the loop doesn't expect is logged and retried, not fatal."""
    monkeypatch.setattr(ws_module, "BASE_DELAY", 0.01)
    monkeypatch.setattr(ws_module, "JITTER_RANGE", 0.0)
    real_connect = ws_module.connect
    calls = []

    def flaky_connect(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("first try fails")
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(ws_module, "connect", flaky_connect)

    transport = WebSocketTransport(relay.ws_url, TOKEN)
    with caplog.at_level(logging.WARNING, logger=ws_module.__name__):
        await asyncio.wait_for(transport.connect(), 5)
    try:
        answer = await asyncio.wait_for(transport.send({"message_id": "m1"}), 5)
    finally:
        await transport.disconnect()

    assert answer["status"] == "delivered"
    assert len(calls) == 2
    assert any("first try fails" in r.getMessage() for r in caplog.records)


async def test_a_socket_closed_before_the_reader_notices_says_not_connected():
    transport = WebSocketTransport("ws://relay.test/ws", TOKEN)
    transport._ws = AsyncMock()
    transport._ws.send.side_effect = websockets.exceptions.ConnectionClosedError(None, None)

    with pytest.raises(TransportNotConnectedError, match="lost"):
        await transport.send({"message_id": "m1"})
    assert transport._unanswered == 0
    assert transport._waiting == {}
