"""QA-001: an answer that can't be sent doesn't cost the mail that asked for it.

Mail read by inbox() has already left the relay.  When a valid handshake
request arrives and the handshake.accept can't go out (the transport is down),
the request is still taken in (its sender stored) and the failure logged;
inbox() doesn't report it as a dropped message.  Mail that fails a check
(signature, replay) is still dropped.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import AsyncMock

from uam.protocol import (
    MessageType,
    contact_card_to_dict,
    create_contact_card,
    create_envelope,
    generate_keypair,
    serialize_verify_key,
    to_wire_dict,
)
from uam.protocol.errors import TransportNotConnectedError
from uam.sdk.agent import Agent

ALICE = "alice::test.local"
BOB = "bob::test.local"


async def _bob(tmp_path) -> Agent:
    agent = Agent(
        "bob",
        relay="http://testserver",
        key_dir=str(tmp_path / "keys"),
        auto_register=False,
        transport="http",
    )
    agent._key_manager.load_or_generate("bob")
    agent._address = BOB
    agent._connected = True
    await agent._contact_book.open()
    agent._transport = AsyncMock()
    # Every reply fails: the relay connection is gone.
    agent._transport.send = AsyncMock(
        side_effect=TransportNotConnectedError("WebSocket not connected")
    )
    return agent


def _handshake_request(alice_sk, bob_vk) -> dict:
    card = create_contact_card(
        address=ALICE, display_name="alice", relay="ws://test/ws", signing_key=alice_sk
    )
    return to_wire_dict(create_envelope(
        from_address=ALICE,
        to_address=BOB,
        message_type=MessageType.HANDSHAKE_REQUEST,
        payload_plaintext=json.dumps(contact_card_to_dict(card)).encode(),
        signing_key=alice_sk,
        recipient_verify_key=bob_vk,
    ))


def _message(alice_sk, bob_vk, text: str) -> dict:
    return to_wire_dict(create_envelope(
        from_address=ALICE,
        to_address=BOB,
        message_type=MessageType.MESSAGE,
        payload_plaintext=text.encode(),
        signing_key=alice_sk,
        recipient_verify_key=bob_vk,
    ))


async def test_a_handshake_whose_accept_fails_is_still_taken_in(tmp_path, caplog):
    alice_sk, alice_vk = generate_keypair()
    bob = await _bob(tmp_path)
    try:
        bob._resolver.resolve_public_key = AsyncMock(return_value=serialize_verify_key(alice_vk))
        bob_vk = bob._key_manager.verify_key
        bob._transport.receive = AsyncMock(return_value=[
            _handshake_request(alice_sk, bob_vk),
            _message(alice_sk, bob_vk, "hello bob"),
        ])

        with caplog.at_level(logging.WARNING):
            messages = await bob.inbox()

        assert [m.content for m in messages] == ["hello bob"]
        assert messages[0].verified is True
        # The request was taken in: alice is a contact, as with a working relay.
        assert await bob._contact_book.get_trust_state(ALICE) == "provisional"
        # It tried to answer, and said so when it couldn't.
        sent_types = [c.args[0]["type"] for c in bob._transport.send.call_args_list]
        assert MessageType.HANDSHAKE_ACCEPT.value in sent_types
        text = [r.getMessage() for r in caplog.records]
        assert not any("Dropping inbound message" in t for t in text)
        assert any("handshake.accept" in t and ALICE in t for t in text)
    finally:
        await bob._contact_book.close()
        await bob._replay_cache.close()


async def test_a_replayed_message_is_still_dropped(tmp_path):
    alice_sk, alice_vk = generate_keypair()
    bob = await _bob(tmp_path)
    try:
        await bob._contact_book.add_contact(ALICE, serialize_verify_key(alice_vk))
        wire = _message(alice_sk, bob._key_manager.verify_key, "once")
        bob._transport.receive = AsyncMock(return_value=[wire, dict(wire)])

        messages = await bob.inbox()

        assert [m.content for m in messages] == ["once"]
    finally:
        await bob._contact_book.close()
        await bob._replay_cache.close()


async def test_a_message_with_a_bad_signature_is_still_dropped(tmp_path):
    alice_sk, alice_vk = generate_keypair()
    mallory_sk, _ = generate_keypair()
    bob = await _bob(tmp_path)
    try:
        await bob._contact_book.add_contact(ALICE, serialize_verify_key(alice_vk))
        forged = _message(mallory_sk, bob._key_manager.verify_key, "forged")
        bob._transport.receive = AsyncMock(return_value=[forged])

        assert await bob.inbox() == []
    finally:
        await bob._contact_book.close()
        await bob._replay_cache.close()
