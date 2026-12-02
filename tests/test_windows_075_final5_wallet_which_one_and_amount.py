"""0.7.5 final5 (Steve at 63b29e79, 2 Dec 2026) on Windows: C21 partial address and C20 reply wording.

C21 partial: "send 0.01 SOL to Testy 7hfBug4q" with two contacts named Testy asked which one at final4 only because the
local model chose wallet.propose; at final5 it called a file tool and answered "`/Desktop` is not a full local path".
On Windows a plain send request whose recipient matches several saved contacts now asks which one before the model
(core/agent_runtime/fast_paths_wallet_which_one.py), proposes nothing, and the person's answer goes on the card next
turn as before. A piece of an address never picks a contact.

C20: the card showed 0.001 SOL but the chat said "1000000 SOL (minor units)". On Windows wallet.propose says the
amount in its coin and the chain's name.

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds). Custody, proposals and the chat are real.
"""
from __future__ import annotations

from typing import Any

import pytest

from core import runtime_execution_tools as rt
from core import windows_write_gate as gate
from tests.test_windows_073_contact_ambiguity import OTHER, _script, _turn
from tests.test_windows_073_item6_usdt_chat_routing import _pending
from tests.test_windows_073_usdt_explicit_address import SOLANA_MAINNET, STEVE_ROW_4, solana_chat
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine

pytestmark = [pytest.mark.safety]

_FIXTURES = (solana_chat, chat, machine)
QUESTION = "2 saved contacts match 'Testy'"


@pytest.fixture(autouse=True)
def _nothing_held():
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()
    yield
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()


@pytest.fixture
def steves_testys(solana_chat):
    """Steve's two contacts: "Testy" (7hfBug...CxMe) and "Testy R072"."""
    from core.contacts import store

    model, node = solana_chat
    node.fund_sol(OTHER, 5_000_000)
    store.create_contact(display_name="Testy", actor=store.ACTOR_OWNER,
                         endpoints=[{"kind": "wallet", "value": STEVE_ROW_4, "network": SOLANA_MAINNET}])
    store.create_contact(display_name="Testy R072", actor=store.ACTOR_OWNER,
                         endpoints=[{"kind": "wallet", "value": OTHER, "network": SOLANA_MAINNET}])
    return model


def _model_must_not_choose(model: Any, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []

    def refuse(**_kwargs: Any):
        calls.append(1)
        raise AssertionError("the model was asked to choose a tool for a plain send with a clashing name")

    monkeypatch.setattr(model.session.agent.memory_router, "resolve_tool_intent", refuse)
    model.rounds = []
    return calls


@pytest.mark.parametrize("message", (
    f"send 0.01 SOL to Testy {STEVE_ROW_4[:8]}",  # Steve's C21 partial, final5
    f"send 0.01 SOL to Testy ({STEVE_ROW_4[:8]})",
    "send 0.01 SOL to Testy",
    "Pay 0.01 sol to testy.",
))
def test_on_windows_a_send_to_a_clashing_name_asks_which_one_before_the_model(steves_testys, monkeypatch, message) -> None:
    calls = _model_must_not_choose(steves_testys, monkeypatch)
    reply = _turn(steves_testys, message)
    assert calls == []
    assert QUESTION.lower() in reply.lower() and "Which one?" in reply and "Nothing was proposed, signed or sent." in reply
    assert "full local path" not in reply
    assert _pending() == []


def test_on_windows_the_answer_to_that_question_goes_on_the_card_in_coins(steves_testys, monkeypatch) -> None:
    _model_must_not_choose(steves_testys, monkeypatch)
    _turn(steves_testys, f"send 0.01 SOL to Testy {STEVE_ROW_4[:8]}")
    reply = _turn(steves_testys, "Testy R072")
    (proposal,) = _pending()
    assert proposal.destination == OTHER and proposal.amount_minor == 10_000_000
    assert "0.01 SOL" in reply and "minor units" not in reply


@pytest.mark.parametrize("message", (
    "send 0.01 SOL to Testy R072",  # one contact: the model's ordinary path, as before
    f"send 0.01 SOL to Testy {STEVE_ROW_4}",  # a whole address: C21's typed-address path, as before
    "send 0.01 SOL to Zed",  # no contact
    "send 0.01 SOL to Testy and tell me the fee",  # more than the plain request
    "what happens if I send 0.01 SOL to Testy?",
))
def test_on_windows_other_messages_still_reach_the_model(steves_testys, monkeypatch, message) -> None:
    from core.agent_runtime import fast_paths_wallet_which_one as lane

    assert lane.maybe_ask_which_contact(steves_testys.session.agent, message, session_id="s", source_context={}) is None


def test_off_windows_the_lane_never_answers(steves_testys, monkeypatch) -> None:
    from core.agent_runtime import fast_paths_wallet_which_one as lane

    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert lane.maybe_ask_which_contact(steves_testys.session.agent, "send 0.01 SOL to Testy", session_id="s",
                                        source_context={}) is None


def test_on_windows_wallet_propose_says_the_amount_in_its_coin(steves_testys, monkeypatch) -> None:
    # Steve's C20: 0.001 SOL. The chat said "1000000 SOL (minor units)".
    said: list[str] = []
    seen = _script(steves_testys, monkeypatch, [{"destination": STEVE_ROW_4, "asset": "SOL", "amount": "0.001",
                                                 "chain": "solana"}])
    scripted = rt._wallet_model_tool

    def capture(intent, arguments, source_context):
        result = scripted(intent, arguments, source_context)
        said.append(result.response_text)
        return result

    monkeypatch.setattr(rt, "_wallet_model_tool", capture)
    _turn(steves_testys, f"send 0.001 SOL to {STEVE_ROW_4}")
    assert [status for _d, _t, _s, status in seen] == ["pending_approval"], seen
    assert "0.001 SOL" in said[0] and "minor units" not in said[0] and "1000000" not in said[0]
    assert " on Solana" in said[0]
