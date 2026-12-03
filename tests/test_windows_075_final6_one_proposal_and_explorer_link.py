"""0.7.5 final6 (Steve at a7689b76, 3 Dec 2026) on Windows: one proposal per send in a turn, and a live explorer link.

Three proposals: one turn, "please send 0.001 SOL to Phantom Card", made pay-86bf98df (its card shown and sent), then
pay-4c649983 and pay-89b762ea, and the reply named the last one. The local model called wallet.propose again in later
tool rounds. On Windows the same send (wallet, recipient address, amount, coin, network) in one turn is proposed once:
a repeat returns the proposal still waiting on its card. A different send, a new turn, or a proposal no longer waiting
makes a new one. Off Windows nothing changes.

Dead link: the update line read "Transaction: https://solscan.io/tx/[redacted-key]". A transaction signature has the
shape of a secret key, and the transcript's redactor masked it. The settlement's own signature is now registered as
public by the wallet (core/wallet/redaction.py publish_identifier), as its other replies with a signature already do.
A key-shaped value nobody published is still masked, explorer URL or not.

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds). Custody, proposals and the chat are real.
"""
from __future__ import annotations

import os
import uuid
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from core import runtime_execution_tools as rt
from core import windows_write_gate as gate
from tests.test_windows_073_contact_ambiguity import _script, _turn
from tests.test_windows_073_item6_usdt_chat_routing import _pending
from tests.test_windows_073_usdt_explicit_address import SOLANA_MAINNET, STEVE_ROW_4, solana_chat, solana_wallet
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine

pytestmark = [pytest.mark.safety]

_FIXTURES = (solana_chat, solana_wallet, chat, machine)


@pytest.fixture(autouse=True)
def _no_turn_held():
    held = getattr(rt, "_TURN_PROPOSALS", {})
    held.clear()
    yield
    held.clear()


def _propose(turn: str, amount: str = "0.001", asset: str = "SOL"):
    asked = rt._dispatch_runtime_tool("wallet.propose", {"destination": STEVE_ROW_4, "asset": asset, "amount": amount},
                                      source_context={"session_id": "final6-one", "turn_id": turn})
    assert asked.ok and asked.status == "pending_approval", asked.response_text
    return asked


def _pid(asked) -> str:
    return asked.details["proposal"]["proposal_id"]


# --- one proposal per send in a turn --------------------------------------------------------------------------------

def test_on_windows_the_same_send_asked_again_in_one_turn_returns_the_waiting_proposal(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    first, second, third = (_propose("turn-a") for _ in range(3))

    assert _pid(first) == _pid(second) == _pid(third)
    assert [p.proposal_id for p in _pending()] == [_pid(first)]
    assert f"Proposal {_pid(first)}:" in third.response_text, "the reply names the proposal whose card is shown"


def test_on_windows_a_different_amount_or_coin_in_one_turn_is_its_own_proposal(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    pids = {_pid(_propose("turn-a")), _pid(_propose("turn-a", amount="0.002")), _pid(_propose("turn-a", "1", "USDT"))}
    assert len(pids) == 3 and len(_pending()) == 3


def test_on_windows_the_same_send_on_a_new_turn_is_a_new_proposal(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert _pid(_propose("turn-a")) != _pid(_propose("turn-b"))
    assert len(_pending()) == 2


def test_on_windows_a_proposal_no_longer_waiting_is_not_returned_again(solana_wallet, monkeypatch) -> None:
    from core.wallet import proposals

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    first = _pid(_propose("turn-a"))
    real = proposals.get_proposal
    monkeypatch.setattr(proposals, "get_proposal",
                        lambda pid: replace(real(pid), state="cancelled") if pid == first else real(pid))

    assert _pid(_propose("turn-a")) != first


def test_off_windows_each_call_proposes_as_before(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert _pid(_propose("turn-a")) != _pid(_propose("turn-a"))
    assert not getattr(rt, "_TURN_PROPOSALS", {})


def test_on_windows_steves_turn_that_proposes_three_times_leaves_one_card(solana_chat, monkeypatch) -> None:
    """Served: "please send 0.001 SOL to Phantom Card". The stand-in model's one wallet.propose runs three times inside
    the served request, as Steve's tool rounds did (13:57:50 and 13:58:04 after the first)."""
    from core.contacts import store
    from core.wallet import proposals

    model, _node = solana_chat
    store.create_contact(display_name="Phantom Card", actor=store.ACTOR_OWNER,
                         endpoints=[{"kind": "wallet", "value": STEVE_ROW_4, "network": SOLANA_MAINNET}])
    _script(model, monkeypatch, [{"destination": "Phantom Card", "asset": "SOL", "amount": "0.001"}])
    real = rt._wallet_model_tool
    rounds: list[Any] = []

    def three_rounds(intent: str, arguments: dict[str, Any], source_context: dict[str, Any] | None):
        for _ in range(3):
            rounds.append(real(intent, dict(arguments), dict(source_context or {})))
        return rounds[-1]

    monkeypatch.setattr(rt, "_wallet_model_tool", three_rounds)
    reply = _turn(model, "please send 0.001 SOL to Phantom Card")

    assert [r.status for r in rounds] == ["pending_approval"] * 3, [r.response_text for r in rounds]
    (card,) = _pending()
    assert (card.asset, int(card.amount_minor), card.destination) == ("SOL", 1_000_000, STEVE_ROW_4)
    assert [p.proposal_id for p in proposals.list_proposals()] == [card.proposal_id]
    assert {_pid(r) for r in rounds} == {card.proposal_id}, "every round names the proposal whose card is shown"
    assert "pay-" not in reply or card.proposal_id in reply, reply


# --- the explorer link keeps its signature --------------------------------------------------------------------------

def _signature() -> str:
    from core.vool_wallet import b58encode

    while True:
        sig = b58encode(os.urandom(64))
        if len(sig) == 88:
            return sig


def _confirmed_line(sig: str) -> str:
    from core.wallet import payment_reply_updates as updates

    proposal = SimpleNamespace(proposal_id="p1", network=SOLANA_MAINNET, asset="SOL", amount_minor=1_000_000,
                               destination=STEVE_ROW_4)
    return updates.update_text(proposal, "confirmed", tx_id=sig)


def test_the_update_lines_explorer_link_survives_the_transcripts_redactor() -> None:
    from core.secret_redaction import redact_secrets

    sig = _signature()
    line = redact_secrets(_confirmed_line(sig))

    assert f"https://solscan.io/tx/{sig}" in line, line
    assert "[redacted" not in line, line


def test_a_key_shaped_value_nobody_published_is_still_masked_in_an_explorer_url() -> None:
    from core.secret_redaction import redact_secrets

    _confirmed_line(_signature())  # another signature published first changes nothing for this one
    secret = _signature()
    line = redact_secrets(f"Transaction: https://solscan.io/tx/{secret} and key {uuid.uuid4().hex} {secret}")

    assert secret not in line and line.count("[redacted-key]") == 2, line


def test_the_written_line_in_the_chat_keeps_the_link(monkeypatch) -> None:
    """The real artifact writer (it redacts the text) between the update line and the chat history."""
    from core import persistent_memory
    from core.wallet import payment_reply_updates as updates
    from core.wallet import proposals

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    sig = _signature()
    proposal = SimpleNamespace(proposal_id="p1", network=SOLANA_MAINNET, asset="SOL", amount_minor=1_000_000,
                               destination=STEVE_ROW_4)
    written: list[str] = []
    real_append = persistent_memory.append_assistant_artifact_event

    def capture(**kw: Any) -> bool:
        from core.secret_redaction import redact_secrets

        written.append(redact_secrets(kw["text"]))  # what append_assistant_artifact_event stores
        return True

    assert real_append is not None
    monkeypatch.setattr(persistent_memory, "append_assistant_artifact_event", capture)
    monkeypatch.setattr(proposals, "get_proposal", lambda pid: proposal if pid == "p1" else None)
    monkeypatch.setattr(updates, "_private", lambda _sid: False)
    monkeypatch.setattr(updates, "_gone", lambda _sid: False)

    assert updates._post("p1", "chat-a", "confirmed", tx_id=sig)
    assert f"https://solscan.io/tx/{sig}" in written[0], written
