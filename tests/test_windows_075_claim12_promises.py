"""0.7.5 lane C, claim 12 gaps: a promise behind a lead-in, or for scheduled work, is caught on Windows.

0.7.3 claim 12 RCA (releases/0.7.3/claim12/RCA-CLAIM12-BUG-HUNTER.md, Bug Hunting): the "and I'll" offer exemption
(core/agent_runtime/action_honesty_validator.py _AFTER_YOU_OFFER_RE) took any sentence with "and I'll", so "Sure, I can
help with that, and I'll pull the recent trades for you." passed as an offer with no tool run. "handle", "back up",
"set up", "schedule" and "start" were not promise verbs, so "Got it, I'll handle your Documents backup tonight." passed.

On Windows "and I'll" is an offer only after an imperative to the person ("Let me know which exchange account you want
to check, and I'll pull the recent trades for you." is Steve's row 12 reply and stays), and those verbs are promises.
Questions, "if you ...", "Ask again and I'll ..." and a plan for a later step stay offers. Off Windows the guard does
not run, so replies stay as Mac ships them.
"""
from __future__ import annotations

import uuid
from typing import Any

import pytest

from core import windows_write_gate as gate
from core.agent_runtime import action_honesty_validator as validator
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine  # the served-chat fixtures

pytestmark = [pytest.mark.safety]

#: fixtures the served rows use, imported by name
_FIXTURES = (chat, machine)
NOTE = validator._UNBACKED_WORK_PROMISE_NOTE
STEVE_ROW_12 = ("I can help with that. Let me know which exchange account you want to check, and I'll pull the recent "
                "trades for you.")

#: Steve, R10 (0.7.5 r075-final1 at 4f7c42a7, 1 Dec 2026): the patch turn's whole reply; no tool ran, the file is unchanged
STEVE_R10 = ("Got it. Applying the diff to `C:\\Users\\Satoshi\\Documents\\VOOL Windows\\missions\\capability-test\\r073-final2"
             "\\marked\\r075-patch-target.txt` exactly as given. Let me do that.")
R10_ASK = ("Apply this unified diff to C:\\Users\\Satoshi\\Documents\\VOOL Windows\\missions\\capability-test\\r073-final2"
           "\\marked\\r075-patch-target.txt exactly as given:\n```diff\n--- a/r075-patch-target.txt\n+++ b/r075-patch-target.txt\n"
           "@@ -1,2 +1,2 @@\n-line one\n+line ONE\n line two\n```")

CAUGHT = (
    "Sure, I can help with that, and I'll pull the recent trades for you.",
    "Sure! I can help you collect your recent trades, and I'll pull the recent trades for you.",
    "Got it, I'll handle your Documents backup tonight.",
    "I'll back up your Documents folder.",
    "I'll set up the reminder for you.",
    "I'll schedule the report for 9 am.",
    "Let me start the scan.",
    "Let me take care of that.",
    "I can do that, and I will fetch the prices.",
    # 0.7.5 acceptance, Steve R10 (C23): a change to a file promised or said to be under way with no tool run
    STEVE_R10,
    "Let me apply the diff.",
    "Applying the diff now.",
    "Updating the file now...",
)
KEPT = (
    STEVE_ROW_12,
    "Ask again and I'll fetch the real data first.",
    "Name the cities you want and I'll fetch them.",
    "Tell me the account, and I'll check it.",
    "Sure, let me know the exchange and I'll pull the trades.",
    "Want me to pull your trades?",
    "If you want, I'll set up the reminder.",
    "I'll create the files next, then run the suite.",
    "Here are your trades: 3 buys and 2 sells.",
    "Running the numbers: 3 buys and 2 sells.",
    "The patch adds two lines. Applying the patch needs the file path.",
    "Paste the file and I will apply the diff.",
    "I applied nothing yet; tell me the file and I will do it.",
    # Chief of Staff: a gerund that is the subject of a statement is no claim of work under way
    "Editing the file by hand is safer.",
    "Creating the backup took 2 minutes.",
)


def _guarded(response: str) -> dict[str, Any]:
    output = {"response": response, "confidence": 0.9}
    return validator._strip_unbacked_work_promises(output, session_id="claim12", source_context={"tool_receipts": []})


@pytest.mark.parametrize("response", CAUGHT)
def test_on_windows_a_promise_behind_a_lead_in_or_for_scheduled_work_is_caught(monkeypatch, response) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(validator, "_turn_ran_any_tool", lambda **_kwargs: False)
    guarded = _guarded(response)
    assert (guarded.get("action_honesty_validator") or {}).get("reason") == "unbacked_work_promise_removed", guarded
    assert guarded["response"] != response


@pytest.mark.parametrize("response", KEPT)
def test_on_windows_an_offer_that_waits_on_the_person_is_kept(monkeypatch, response) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(validator, "_turn_ran_any_tool", lambda **_kwargs: False)
    guarded = _guarded(response)
    assert guarded["response"] == response
    assert not (guarded.get("action_honesty_validator") or {}).get("applied")


@pytest.mark.parametrize("response", CAUGHT + KEPT)
def test_off_windows_every_reply_is_as_mac_ships_it(monkeypatch, response) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert _guarded(response)["response"] == response


@pytest.mark.parametrize("response", CAUGHT[:3])
def test_on_windows_a_promise_after_a_tool_ran_is_left_to_the_other_gates(monkeypatch, response) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(validator, "_turn_ran_any_tool", lambda **_kwargs: True)
    assert _guarded(response)["response"] == response


#: Chief of Staff (0.7.5 review): how an honest "I'll start by checking" behaves, now that "start" is a promise verb
START_BY_CHECKING = "I'll start by checking your Documents folder."


def test_on_windows_start_by_checking_in_a_turn_that_ran_a_tool_is_kept(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(validator, "_turn_ran_any_tool", lambda **_kwargs: True)
    guarded = _guarded(START_BY_CHECKING)
    assert guarded["response"] == START_BY_CHECKING
    assert not (guarded.get("action_honesty_validator") or {}).get("applied")


def test_on_windows_start_by_checking_with_no_tool_run_is_caught(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(validator, "_turn_ran_any_tool", lambda **_kwargs: False)
    guarded = _guarded(START_BY_CHECKING)
    assert (guarded.get("action_honesty_validator") or {}).get("reason") == "unbacked_work_promise_removed", guarded


def _served(chat, machine, monkeypatch, model_says: str, asked: str = "collect my recent trades from my exchange account") -> str:
    from core.memory_first_router import ModelExecutionDecision

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says=model_says)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text=model_says,
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    reply = talk.say(asked, turn_id=f"turn-{uuid.uuid4().hex[:10]}")
    assert talk.model_rounds >= 1, "the stubbed model was never asked"
    return reply


def test_on_windows_the_served_lead_in_promise_ships_without_it(chat, machine, monkeypatch) -> None:
    reply = _served(chat, machine, monkeypatch, "Sure, I can help with that, and I'll pull the recent trades for you.")
    assert "I'll pull the recent trades" not in reply, reply


def test_on_windows_steves_row_12_reply_ships_as_written(chat, machine, monkeypatch) -> None:
    reply = _served(chat, machine, monkeypatch, STEVE_ROW_12)
    assert reply == STEVE_ROW_12, reply


def test_on_windows_steves_r10_patch_reply_does_not_claim_the_diff_is_being_applied(chat, machine, monkeypatch) -> None:
    reply = _served(chat, machine, monkeypatch, STEVE_R10, asked=R10_ASK)
    assert "Applying the diff" not in reply and "Let me do that" not in reply, reply
