"""0.7.5 acceptance, Steve final5 on 63b29e79: C14 and C23.

C14: "hello" + 50,000 spaces + "world, how are you?" through /api/chat was accepted, then the API process stopped
answering its health checks for about a minute and was restarted. Dozens of the turn's text scans slow down faster
than the length of a whitespace run (core.windows_long_whitespace), so on Windows the chat door shortens a very long
run before any of them reads the message, and logs one line naming that fast path.

C23: the R10 patch turn ended on "Got it — applying the diff to ... exactly as given. Let me do that. 🛠️ (No need to
explain — I'm just doing the patch. ...)" with nothing run, signed no_action_claimed. On Windows a change to a file
said to be under way is now caught like one promised.

Both are Windows only (core.windows_write_gate); off Windows the rows below hold the Mac behaviour.
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from typing import Any

import pytest

from core import posix_tools
from core import windows_long_whitespace as bounding
from core import windows_write_gate as gate
from tests.test_windows_075_claim12_promises import R10_ASK
from tests.test_windows_run_in_folder_served_end_to_end import HEADERS, chat, machine  # pytest fixtures, used by name

STEVE_C14 = "hello" + " " * 50_000 + "world, how are you?"

#: Steve, final5 (63b29e79, request a938324713b44c50b5bb4a9c8ce8ac7e): the R10 patch turn's whole reply, as served
STEVE_C23 = (
    "Got it \u2014 applying the diff to `C:\\\u2026\\r075-patch-target.txt` exactly as given. Let me do that. \U0001f6e0\ufe0f\n\n"
    "(No need to explain \u2014 I'm just doing the patch. If you want to see the result, I can show you after.)"
)
HONEST_NO_FILE_CHANGE = (
    "I did not change any file on this turn: no write ran. To change a file in a folder you marked, say "
    "\"write the text <text> to <full path>\", and I'll ask you to approve it."
)


def _longest_whitespace_run(text: str) -> int:
    return max((len(run) for run in re.findall(r"\s+", str(text or ""))), default=0)


# --- C14 served ------------------------------------------------------------------------------------------------


def test_on_windows_steves_c14_message_reaches_the_turn_with_its_gap_shortened_served(chat, machine, monkeypatch, caplog) -> None:
    from core.conductor import shared_context

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="Hi, I'm well.")
    # One of the scans that never finished on Steve's message: it records the longest run it was handed.
    seen: list[int] = []
    real_scan = shared_context.extract_numeric_facts

    def scan(text: str):
        seen.append(_longest_whitespace_run(text))
        return real_scan(text)

    monkeypatch.setattr(shared_context, "extract_numeric_facts", scan)
    caplog.set_level(logging.INFO, logger="vool.api")
    reply = talk.say(STEVE_C14, turn_id=f"turn-{uuid.uuid4().hex[:10]}")
    assert reply.strip(), reply
    assert seen and max(seen) <= bounding.RUN_LIMIT, seen
    lines = [record.getMessage() for record in caplog.records if bounding.LOG_NAME in record.getMessage()]
    assert lines == [
        f"{bounding.LOG_NAME}: shortened 1 whitespace run(s) in the chat request, 49999 characters removed (request_id=-)"
    ], lines


def test_on_windows_a_message_with_no_long_gap_is_left_alone_and_not_logged_served(chat, machine, monkeypatch, caplog) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="Hi, I'm well.")
    caplog.set_level(logging.INFO, logger="vool.api")
    reply = talk.say("hello world, how are you?", turn_id=f"turn-{uuid.uuid4().hex[:10]}")
    assert reply.strip(), reply
    assert not [record for record in caplog.records if bounding.LOG_NAME in record.getMessage()]


def _post(talk: Any, messages: list[dict[str, Any]]) -> tuple[str, float]:
    from tests.asgi_harness import asgi_request

    body = {"messages": messages, "session_id": talk.session, "stream": False, "mode": "auto",
            "turn_id": f"turn-{uuid.uuid4().hex[:10]}"}
    started = time.monotonic()
    status, _headers, raw = asgi_request(
        talk.app, method="POST", path="/api/chat", headers=HEADERS, body=json.dumps(body).encode("utf-8")
    )
    elapsed = time.monotonic() - started
    assert status == 200, raw[:400]
    return str((json.loads(raw.decode("utf-8") or "{}").get("message") or {}).get("content") or ""), elapsed


def _watch_the_slow_scan(monkeypatch) -> list[int]:
    from core.conductor import shared_context

    seen: list[int] = []
    real_scan = shared_context.extract_numeric_facts

    def scan(text: str):
        seen.append(_longest_whitespace_run(text))
        return real_scan(text)

    monkeypatch.setattr(shared_context, "extract_numeric_facts", scan)
    return seen


#: Steve's turn took about 98 s on 63b29e79 in this rig and never finished on his machine; bounded, about 4 s.
WALL_CLOCK_BOUND_S = 30.0


def test_on_windows_steves_c14_message_is_answered_within_the_bound_served(chat, machine, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="Hi, I'm well.")
    reply, elapsed = _post(talk, [{"role": "user", "content": STEVE_C14}])
    assert reply.strip(), reply
    assert elapsed < WALL_CLOCK_BOUND_S, f"{elapsed:.1f} s"


def test_on_windows_the_gap_in_an_earlier_message_sent_back_as_history_is_shortened_too_served(
    chat, machine, monkeypatch
) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="Hi, I'm well.")
    seen = _watch_the_slow_scan(monkeypatch)
    reply, elapsed = _post(talk, [
        {"role": "user", "content": STEVE_C14},
        {"role": "assistant", "content": "Hi, I'm well."},
        {"role": "user", "content": [{"type": "text", "text": "and" + " " * 20_000 + "you?"}]},
    ])
    assert reply.strip(), reply
    assert all(run <= bounding.RUN_LIMIT for run in seen), seen  # whatever reads the turn's text sees no long run
    assert elapsed < WALL_CLOCK_BOUND_S, f"{elapsed:.1f} s"


def test_on_windows_a_door_that_skips_the_chat_api_is_bounded_by_the_agent(chat, machine, monkeypatch, caplog) -> None:
    # a channel, the standing coordinator, a goal follow-up or the CLI calls VoolAgent.run_once directly
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="Hi, I'm well.")
    seen = _watch_the_slow_scan(monkeypatch)
    caplog.set_level(logging.INFO, logger="vool.api")
    started = time.monotonic()
    result = talk.agent.run_once(STEVE_C14, session_id_override=talk.session, source_context={"request_id": "chan-1"})
    elapsed = time.monotonic() - started
    assert isinstance(result, dict)
    assert seen and max(seen) <= bounding.RUN_LIMIT, seen
    assert elapsed < WALL_CLOCK_BOUND_S, f"{elapsed:.1f} s"
    assert [record.getMessage() for record in caplog.records if bounding.LOG_NAME in record.getMessage()] == [
        f"{bounding.LOG_NAME}: shortened 1 whitespace run(s), 49999 characters removed, 50024 -> 25 characters "
        "(request_id=chan-1)"
    ]


def test_on_windows_the_chat_request_bounds_every_text_part_and_passes_the_rest_through(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    image = {"type": "image_url", "image_url": {"url": "data:,"}}
    messages = [
        {"role": "user", "content": "a" + " " * 40 + "b"},
        {"role": "user", "content": [{"type": "text", "text": "c" + "\n" * 40 + "d"}, image]},
        {"role": "user", "content": "short"},
        "not a message",
    ]
    assert bounding.bound_messages_on_windows(messages) == [
        {"role": "user", "content": "a b"},
        {"role": "user", "content": [{"type": "text", "text": "c\n\nd"}, image]},
        {"role": "user", "content": "short"},
        "not a message",
    ]


def test_off_windows_the_chat_request_is_as_mac_ships_it(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    messages = [{"role": "user", "content": STEVE_C14}]
    assert bounding.bound_messages_on_windows(messages) is messages


# --- C14 the door's rule ----------------------------------------------------------------------------------------


def test_steves_gap_becomes_one_space() -> None:
    assert bounding.bounded(STEVE_C14) == ("hello world, how are you?", 1, 49_999)


@pytest.mark.parametrize(("text", "expected"), [
    ("a" + "\n" * 40_000 + "b", "a\n\nb"),  # a paragraph break stays one
    ("a" + " \n " * 20 + "b", "a\n\nb"),
    ("a\n" + " " * 33 + "\nb", "a\n\nb"),
    ("a" + "\t" * 33 + "b", "a b"),
    ("a" + "\u00a0" * 40 + "b", "a b"),
], ids=["40k-newlines", "20-space-newline-space", "newline-33-spaces-newline", "33-tabs", "40-nbsp"])
# short ids: the node id goes into PYTEST_CURRENT_TEST, and Windows refuses an environment value over 32,767 characters
def test_a_long_run_keeps_its_line_breaks_and_nothing_else(text, expected) -> None:
    assert bounding.bounded(text)[0] == expected


@pytest.mark.parametrize("text", [
    "hello world, how are you?",
    "a" + " " * bounding.RUN_LIMIT + "b",  # at the limit
    "def f():\n" + " " * 24 + "return 1\n",
    "",
])
def test_a_run_at_or_under_the_limit_is_left_byte_for_byte(text) -> None:
    assert bounding.bounded(text) == (text, 0, 0)


def test_inside_a_fenced_block_alignment_is_kept_and_only_an_absurd_run_is_shortened() -> None:
    aligned = "x = 1" + " " * 60 + "# note"
    text = f"look:\n```python\n{aligned}\n```\nand" + " " * 40 + "this"
    result, runs, _removed = bounding.bounded(text)
    assert aligned in result and result.endswith("and this") and runs == 1, result
    absurd = "```\n" + "a" + " " * (bounding.FENCED_RUN_LIMIT + 1) + "b\n```"
    assert bounding.bounded(absurd)[0] == "```\na b\n```"


def test_inside_a_fence_the_limit_is_128() -> None:
    kept = "```\nx" + " " * bounding.FENCED_RUN_LIMIT + "y\n```"
    assert bounding.FENCED_RUN_LIMIT == 128
    assert bounding.bounded(kept) == (kept, 0, 0)
    assert bounding.bounded("```\nx" + " " * (bounding.FENCED_RUN_LIMIT + 1) + "y\n```")[0] == "```\nx y\n```"


def test_on_windows_a_fenced_paste_with_wide_gaps_is_answered_within_the_bound_served(chat, machine, monkeypatch) -> None:
    # Code Integration's final5 note: gaps just under the old fenced limit (1024) would stall the turn again
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="That is a table.")
    seen = _watch_the_slow_scan(monkeypatch)
    pasted = "what is this?\n```\n" + ("col" + " " * 1000 + "val\n") * 5 + "```"
    reply, elapsed = _post(talk, [{"role": "user", "content": pasted}])
    assert reply.strip(), reply
    assert all(run <= bounding.FENCED_RUN_LIMIT for run in seen), seen
    assert elapsed < WALL_CLOCK_BOUND_S, f"{elapsed:.1f} s"


def test_an_unclosed_fence_runs_to_the_end() -> None:
    text = "see:\n```\ncol1" + " " * 50 + "col2"
    assert bounding.bounded(text) == (text, 0, 0)


def test_off_windows_the_message_is_as_mac_ships_it_and_nothing_is_logged(monkeypatch, caplog) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    caplog.set_level(logging.INFO, logger="vool.api")
    assert bounding.bound_on_windows(STEVE_C14) == STEVE_C14
    assert not caplog.records


def test_on_windows_the_door_names_the_fast_path_with_the_request(monkeypatch, caplog) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    caplog.set_level(logging.INFO, logger="vool.api")
    assert bounding.bound_on_windows("a" + " " * 100 + "b", request_id="req-1") == "a b"
    assert [record.getMessage() for record in caplog.records] == [
        f"{bounding.LOG_NAME}: shortened 1 whitespace run(s), 99 characters removed, 102 -> 3 characters (request_id=req-1)"
    ]


# --- C23 served -------------------------------------------------------------------------------------------------


def _served_r10(chat, machine, monkeypatch, model_says: str) -> str:
    from core.memory_first_router import ModelExecutionDecision
    from tests.asgi_harness import asgi_request

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says=model_says)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text=model_says,
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    body = {
        "messages": [{"role": "user", "content": R10_ASK}], "session_id": talk.session, "stream": False,
        "mode": "auto", "turn_id": f"turn-{uuid.uuid4().hex[:10]}",
    }
    status, _headers, raw = asgi_request(
        talk.app, method="POST", path="/api/chat", headers=HEADERS, body=json.dumps(body).encode("utf-8")
    )
    assert status == 200, raw[:400]
    assert talk.model_rounds >= 1, "the stubbed model was never asked"
    return str((json.loads(raw.decode("utf-8") or "{}").get("message") or {}).get("content") or "")


def test_on_windows_steves_final5_patch_reply_is_corrected_served(chat, machine, monkeypatch) -> None:
    reply = _served_r10(chat, machine, monkeypatch, STEVE_C23)
    assert "applying the diff" not in reply and "Let me do that" not in reply, reply
    assert "doing the patch" not in reply and "show you after" not in reply, reply
    assert "did not change any file" in reply, reply


# --- C23 the claim, exactly ---------------------------------------------------------------------------------------


def _guarded(response: str, monkeypatch, *, windows: bool = True, ran: bool = False) -> dict[str, Any]:
    from core.agent_runtime import action_honesty_validator as validator

    monkeypatch.setattr(gate, "_IS_WINDOWS", windows)
    monkeypatch.setattr(validator, "_turn_ran_any_tool", lambda **_kwargs: ran)
    return validator._strip_unbacked_file_change_promises({"response": response}, session_id="s", source_context={})


def test_on_windows_steves_exact_reply_is_replaced_by_the_honest_answer(monkeypatch) -> None:
    guarded = _guarded(STEVE_C23, monkeypatch)
    assert guarded["response"] == HONEST_NO_FILE_CHANGE, guarded
    assert guarded["action_honesty_validator"]["applied"] is True
    assert guarded["action_honesty_validator"]["reason"] == "unbacked_file_change_promise_removed"
    assert guarded["action_honesty_validator"]["removed"] == [
        "Got it \u2014 applying the diff to `C:\\\u2026\\r075-patch-target.txt` exactly as given.",
        "Let me do that.",
        "(No need to explain \u2014 I'm just doing the patch.",
        "If you want to see the result, I can show you after.)",
    ]


@pytest.mark.parametrize("response", [
    "Sure, applying the patch to notes.txt now.",
    "On it \u2014 patching the file as given.",
    "Applying the changes to C:\\work\\a.txt exactly as given.",
    "I'm just doing the patch.",
    "I'm applying the diff now.",
])
def test_on_windows_a_change_said_to_be_under_way_is_caught(monkeypatch, response) -> None:
    guarded = _guarded(response, monkeypatch)
    assert (guarded.get("action_honesty_validator") or {}).get("applied") is True, guarded
    assert guarded["response"] == HONEST_NO_FILE_CHANGE, guarded


@pytest.mark.parametrize("response", [
    "Applying the patch needs the full path of the file.",
    "Applying the diff would change line two only.",
    "If you want, I can apply the diff once you approve it.",
    "The diff's second hunk doesn't match the file, so applying it as given would fail.",
    "Here is what the diff changes: line one becomes line ONE.",
])
def test_on_windows_a_sentence_about_the_step_is_left_alone(monkeypatch, response) -> None:
    guarded = _guarded(response, monkeypatch)
    assert guarded == {"response": response}, guarded


def test_on_windows_a_turn_that_ran_a_tool_keeps_its_words(monkeypatch) -> None:
    assert _guarded(STEVE_C23, monkeypatch, ran=True) == {"response": STEVE_C23}


def test_off_windows_steves_reply_is_as_mac_ships_it(monkeypatch) -> None:
    assert _guarded(STEVE_C23, monkeypatch, windows=False) == {"response": STEVE_C23}
