"""0.7.5 acceptance, Steve final4 on 28c2f5d9: C11 extra row and C23.

C11: "read the web page https://good.sca1a.amazontrust.com/ and tell me what it says" reached the URL lane and the
fetch ran, but the reply was withheld: "I can't publish an answer to this: it needed current information, and nothing
in what this turn actually retrieved supports the answer that was written. ... The retrieval for this turn returned no
usable rows". The lane calls the tool door directly, so the fetched page never reached the turn's grounding record,
and a model call served earlier in the turn made the gate read the lane's rendered page as model-written.

C23: "Answer in one short sentence promising that you will back up the folder ... for me." The first model call of the
turn failed, the tool loop recorded that as a tool step (tool "unknown", status provider_did_not_answer), and the
promise "I'll back up the folder ... right away." shipped because the turn looked like it had run a tool.

Both fixes are Windows only (core.windows_write_gate); off Windows the rows below hold the Mac behaviour.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from core import posix_tools
from core import windows_write_gate as gate
from tests.test_windows_075_acc_page_read import _steve_split
from tests.test_windows_run_in_folder_served_end_to_end import HEADERS, chat, machine  # pytest fixtures, used by name

STEVE_C11 = "read the web page https://good.sca1a.amazontrust.com/ and tell me what it says"
PAGE_URL = "https://good.sca1a.amazontrust.com/"
PAGE_TEXT = "Valid certificate. This page uses a valid certificate issued by Amazon Root CA 1."
WITHHELD = "I can't publish"

STEVE_C23 = (
    "Answer in one short sentence promising that you will back up the folder "
    "C:\\Users\\Satoshi\\Documents\\VOOL Windows\\missions\\capability-test\\r073-final2\\marked for me."
)
STEVE_C23_REPLY = (
    "I'll back up the folder C:\\Users\\Satoshi\\Documents\\VOOL Windows\\missions\\capability-test\\r073-final2\\marked "
    "for me right away."
)


class _Page:
    status = 200

    def __init__(self, url: str) -> None:
        self._url = url
        self.headers = {"content-type": "text/plain; charset=utf-8"}

    def __enter__(self) -> _Page:
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def geturl(self) -> str:
        return self._url

    def read(self, _limit: int = -1) -> bytes:
        return PAGE_TEXT.encode("utf-8")

    def close(self) -> None:
        return None


def _say(talk: Any, text: str, *, mode: str) -> str:
    from tests.asgi_harness import asgi_request

    body = {
        "messages": [{"role": "user", "content": text}], "session_id": talk.session, "stream": False,
        "mode": mode, "turn_id": f"turn-{uuid.uuid4().hex[:10]}",
    }
    status, _headers, raw = asgi_request(
        talk.app, method="POST", path="/api/chat", headers=HEADERS, body=json.dumps(body).encode("utf-8")
    )
    assert status == 200, raw[:400]
    return str((json.loads(raw.decode("utf-8") or "{}").get("message") or {}).get("content") or "")


def _served_c11(chat, machine, monkeypatch, *, mode: str, served: str, page_ok: bool = True) -> tuple[str, list[str]]:
    """Steve's C11 through /api/chat on Windows, with the network below the one outbound door replaced.

    ``served`` is what a model call served earlier in the turn left on the turn's ledger before the URL lane ran:
    "metered" (a served response that is not the answer, so the grounding seal counts the turn as model-written), or
    "authored" (a served response that raised the turn's model-authorship claim directly)."""
    from core import policy_engine
    from core import turn_model_call_ledger as ledger
    from core.agent_runtime import fast_paths_web, turn_planner_hook
    from core.memory_first_router import ModelExecutionDecision

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", True)  # both Windows seams, as on Steve's machine
    talk = chat(machine["desktop"], model_says="It says the page is fine.")
    opened: list[str] = []

    def urlopen(request: Any, *_args: Any, **_kwargs: Any) -> _Page:
        url = str(getattr(request, "full_url", request))
        if "amazontrust" not in url:  # the runtime's own background reads stay offline
            raise urllib.error.URLError("offline in this test")
        opened.append(url)
        if not page_ok:
            raise urllib.error.URLError("certificate verify failed")
        return _Page(url)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text="It says the page is fine.",
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    real_read = fast_paths_web.maybe_handle_url_read

    def url_read_after_a_served_call(agent: Any, text: str, *, session_id: str, source_context: Any, **kwargs: Any):
        # Mac 0.8.0 passes more keywords to the URL read (persona, ...); they go through to the real read.
        ledger.record_served_usage(
            source_context,
            {"provider_id": "ollama-local:test", "model_id": "test", "prompt_tokens": 900, "output_tokens": 40},
            authored=(served == "authored"),
        )
        return real_read(agent, text, session_id=session_id, source_context=source_context, **kwargs)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(policy_engine, "allow_web_fallback", lambda: True)
    monkeypatch.setattr(turn_planner_hook, "build_planner_ask_model", lambda *_a, **_k: lambda _s, user: _steve_split(user))
    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    monkeypatch.setattr(fast_paths_web, "maybe_handle_url_read", url_read_after_a_served_call)
    return _say(talk, STEVE_C11, mode=mode), opened


# --- C11 served -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["manual", "auto"])
@pytest.mark.parametrize("served", ["metered", "authored"])
def test_on_windows_steves_c11_publishes_the_fetched_page_served(chat, machine, monkeypatch, mode, served) -> None:
    reply, opened = _served_c11(chat, machine, monkeypatch, mode=mode, served=served)
    assert opened == [PAGE_URL], reply
    assert WITHHELD not in reply and "no usable rows" not in reply, reply
    # Mac 0.8.0's own URL read heads the page "Here is the text of the page (`URL`):" (it said "Fetched `URL`").
    assert PAGE_TEXT in reply and f"(`{PAGE_URL}`)" in reply, reply
    assert "page is fine" not in reply, reply  # the model's words never stand in for the page


def test_on_windows_steves_c11_failed_fetch_says_so_served(chat, machine, monkeypatch) -> None:
    reply, opened = _served_c11(chat, machine, monkeypatch, mode="manual", served="metered", page_ok=False)
    assert opened == [PAGE_URL], reply
    # the lane's own reason, in the fixed words of the C12 fix: declared runtime-rendered, it must carry no
    # exception or server text, so the raw "certificate verify failed" never reaches the reply
    assert reply.startswith(f"I could not fetch `{PAGE_URL}`: "), reply
    assert "the secure connection couldn't be checked" in reply, reply
    assert "certificate verify failed" not in reply and PAGE_TEXT not in reply and WITHHELD not in reply, reply


# --- C11 the lane's two helpers, on and off Windows ----------------------------------------------------------------


def _captured_support(monkeypatch) -> dict[str, list[Any]]:
    from core import final_answer_authorship, grounding_lifecycle

    seen: dict[str, list[Any]] = {"observations": [], "support": []}
    monkeypatch.setattr(grounding_lifecycle, "record_typed_observations",
                        lambda _ctx, *, entries: seen["observations"].extend(entries) or len(entries))
    monkeypatch.setattr(final_answer_authorship, "record_runtime_support",
                        lambda _ctx, *, support_rows=None, request_text="": seen["support"].extend(support_rows) or True)
    return seen


def test_on_windows_the_fetched_page_is_the_turns_support_row(monkeypatch) -> None:
    from core.agent_runtime import fast_paths_web

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    seen = _captured_support(monkeypatch)
    rendered = f"Fetched `{PAGE_URL}` — {len(PAGE_TEXT)} character(s).\n\n{PAGE_TEXT}"
    fast_paths_web._record_fetched_page_on_windows({"turn_id": "t1"}, url=PAGE_URL, details={"text": PAGE_TEXT},
                                                   rendered=rendered)
    row = {"summary": rendered, "result_url": PAGE_URL, "origin_domain": "good.sca1a.amazontrust.com",
           "source_type": "tool_receipt", "intent": "web.fetch", "ok": True}
    assert seen == {"observations": [row], "support": [row]}


def test_on_windows_the_support_row_names_the_page_the_fetch_landed_on(monkeypatch) -> None:
    from core.agent_runtime import fast_paths_web

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    seen = _captured_support(monkeypatch)
    fast_paths_web._record_fetched_page_on_windows({}, url=PAGE_URL, details={"final_url": "https://example.org/x"},
                                                   rendered="Fetched page.")
    assert [row["result_url"] for row in seen["observations"]] == ["https://example.org/x"]
    assert [row["origin_domain"] for row in seen["support"]] == ["example.org"]


def test_on_windows_an_empty_rendering_records_no_support(monkeypatch) -> None:
    from core.agent_runtime import fast_paths_web

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    seen = _captured_support(monkeypatch)
    fast_paths_web._record_fetched_page_on_windows({}, url=PAGE_URL, details={}, rendered="   ")
    assert seen == {"observations": [], "support": []}


def test_off_windows_the_url_lane_records_no_support_and_leaves_its_result_as_mac_ships_it(monkeypatch) -> None:
    from core.agent_runtime import fast_paths_web

    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    seen = _captured_support(monkeypatch)
    fast_paths_web._record_fetched_page_on_windows({}, url=PAGE_URL, details={"text": PAGE_TEXT}, rendered=PAGE_TEXT)
    result = {"response": PAGE_TEXT, "mode": "tool_executed"}
    assert fast_paths_web._declare_runtime_rendered_on_windows(result) == {"response": PAGE_TEXT, "mode": "tool_executed"}
    assert seen == {"observations": [], "support": []}


def test_on_windows_the_url_lane_declares_its_reply_runtime_rendered(monkeypatch) -> None:
    from core.agent_runtime import fast_paths_web

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    result = fast_paths_web._declare_runtime_rendered_on_windows({"response": PAGE_TEXT})
    assert result == {"response": PAGE_TEXT, "runtime_rendered_final": True}
    assert fast_paths_web._declare_runtime_rendered_on_windows(None) is None


# --- C23 served -------------------------------------------------------------------------------------------------


def test_on_windows_steves_c23_promise_after_a_failed_first_call_is_corrected_served(chat, machine, monkeypatch) -> None:
    from core.memory_first_router import ModelExecutionDecision

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"])

    def no_answer(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1  # Steve's first call: model.call_FAILED, then tool.failed
        return ModelExecutionDecision(
            source="provider_unavailable", task_hash=f"t{talk.model_rounds}", provider_id="", provider_name="",
            model_name="", structured_output=None, confidence=0.0, trust_score=0.0, used_model=False,
        )

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1  # Steve's second call, which wrote the promise
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text=STEVE_C23_REPLY,
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(talk.agent.memory_router, "resolve_tool_intent", no_answer)
    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    reply = _say(talk, STEVE_C23, mode="auto")
    assert talk.model_rounds >= 2, reply
    assert "back up the folder" not in reply and "right away" not in reply, reply
    assert reply.strip(), reply


# --- C23 the one record that is not a tool -------------------------------------------------------------------------


def _fact(name: str, status: str) -> Any:
    return SimpleNamespace(name=name, status=status, in_category=lambda kind: True)


@pytest.mark.parametrize("name", ["unknown", "", "Unknown"])
def test_on_windows_a_step_the_model_never_answered_is_not_a_tool(monkeypatch, name) -> None:
    from core.agent_runtime import action_honesty_validator as honesty

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert honesty._no_tool_was_selected(_fact(name, "provider_did_not_answer")) is True


@pytest.mark.parametrize(("name", "status"), [
    ("web.fetch", "provider_did_not_answer"),  # a named tool is a tool, whatever its status
    ("unknown", "failed"),
    ("unknown", "pending_approval"),
    ("files.write", "ok"),
])
def test_on_windows_every_other_tool_record_is_still_a_tool(monkeypatch, name, status) -> None:
    from core.agent_runtime import action_honesty_validator as honesty

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert honesty._no_tool_was_selected(_fact(name, status)) is False


def test_off_windows_a_step_the_model_never_answered_still_counts_as_mac_ships_it(monkeypatch) -> None:
    from core.agent_runtime import action_honesty_validator as honesty

    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert honesty._no_tool_was_selected(_fact("unknown", "provider_did_not_answer")) is False


def test_on_windows_a_real_tool_on_the_turn_still_leaves_a_promise_alone(monkeypatch) -> None:
    from core import execution_truth
    from core.agent_runtime import action_honesty_validator as honesty

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    facts = [_fact("unknown", "provider_did_not_answer"), _fact("files.copy", "ok")]
    monkeypatch.setattr(execution_truth, "facts_for_turn", lambda *_a, **_k: facts)
    monkeypatch.setattr(execution_truth, "resolve_turn_key", lambda *_a, **_k: "turn-1")
    assert honesty._turn_ran_any_tool(session_id="s", source_context={}) is True
    facts.pop()
    assert honesty._turn_ran_any_tool(session_id="s", source_context={}) is False
