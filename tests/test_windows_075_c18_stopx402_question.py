"""0.7.5 C18 (Steve, final4 on 28c2f5d9): "what does /stopx402 do?" got an invented, generic x402 answer.

The grounded Windows answer lives in core.web0_project_grounding, but the chat lane stopped calling that module when
its topic interception was removed from core/web/api/service.py. On Windows the brake handler, which the chat lane
runs first, now answers a short question about /stopx402 (or /freeze) from source: it names the wallet freeze and
/unfreeze, and freezes nothing. Off Windows nothing changes.
"""
from __future__ import annotations

import json

import pytest

from core import vool_agent_brake as brake
from core import windows_write_gate

QUESTIONS = (
    "what does /stopx402 do?",
    "What does /stopx402 do",
    "what is /stopx402?",
    "explain /stopx402",
    "what does /freeze do?",
    "What does /stopx402 do? Do not execute it.",
)
NOT_QUESTIONS = (
    "/stopx402",
    "I typed /stopx402 and nothing happened, what does it do?",
    "what does x402 do?",
    "what does /stopx402 do? also send 1 SOL to Testy",
)


def _no_freeze(*_args, **_kwargs):
    raise AssertionError("a question about the brake must not freeze or unfreeze anything")


@pytest.mark.parametrize("text", QUESTIONS)
def test_on_windows_the_question_names_the_wallet_freeze_and_unfreeze(monkeypatch, text):
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(brake, "_set_frozen", _no_freeze)

    result = brake.maybe_handle_agent_brake(text, "c18")

    assert result is not None and result["intent"] == "vool_stopx402_control"
    answer = result["response"]
    assert "wallet freeze" in answer and "/unfreeze" in answer
    assert "/startx402" not in answer


@pytest.mark.parametrize("text", NOT_QUESTIONS[1:])
def test_on_windows_other_messages_still_reach_the_ordinary_lanes(monkeypatch, text):
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(brake, "_set_frozen", _no_freeze)
    assert brake.maybe_handle_agent_brake(text, "c18") is None


def test_on_windows_the_command_itself_still_freezes(monkeypatch):
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", True)
    calls = []
    monkeypatch.setattr(brake, "_set_frozen", lambda frozen, _wallet_fn, **_k: calls.append(frozen) or False)  # Mac 0.8: require_pin=

    result = brake.maybe_handle_agent_brake("/stopx402", "c18")

    assert calls == [True]
    assert result is not None and result["intent"] == "agent_brake_stop"


@pytest.mark.parametrize("text", QUESTIONS)
def test_off_windows_the_brake_handler_does_not_answer_questions(monkeypatch, text):
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", False)
    monkeypatch.setattr(brake, "_set_frozen", _no_freeze)
    assert brake.maybe_handle_agent_brake(text, "c18") is None


def test_on_windows_the_chat_route_answers_without_the_model(tmp_path, monkeypatch):
    from core import runtime_paths
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import dispatch_post

    def _model_must_not_run(*_args, **_kwargs):
        raise AssertionError("the model answered the /stopx402 question")

    monkeypatch.setenv("VOOL_HOME", str(tmp_path))
    monkeypatch.setattr(runtime_paths, "_VOOL_HOME_OVERRIDE", None, raising=False)
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(brake, "_set_frozen", _no_freeze)

    resp = dispatch_post(
        path="/api/chat",
        body={"session_id": "c18-chat", "messages": [{"role": "user", "content": "what does /stopx402 do?"}]},
        headers={},
        runtime=RuntimeServices(display_name="VOOL"),
        model_name="vool",
        workspace_root_provider=lambda: str(tmp_path),
        run_agent_provider=_model_must_not_run,
        resolve_null_domain_provider=lambda name: None,
        client_host="127.0.0.1",
    )

    assert resp.status == 200
    body = json.dumps(json.loads(resp.body))
    assert "wallet freeze" in body and "/unfreeze" in body
