"""0.7.5 acceptance, Steve R21 (C11): on Windows "read this web page and tell me what it says" is one request.

Steve (r075-final1 at 4f7c42a7, 1 Dec 2026): "read the web page https://example.com and tell me what it says" was
withheld. The " and " admitted the turn to the conductor's planner, the local model split off "tell me what it says" as
its own request, and the conductor took the turn: the read became an unservable node (no conductor operation fetches a
page) and the model answered "what it says" with no page, so the reply was blocked as an unfetched page claim and no
fetch ran. The same split is taken at 2bb9957c. On Windows a turn that is only one page read, with a follow-up that only
asks what that page says, is declined by the conductor, so the URL lane fetches the page. A second request in the turn
keeps the conductor as before. Off Windows the planner is as Mac ships it.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from core import windows_write_gate as gate
from core.conductor.planner import plan_conductor_turn
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine  # the served-chat fixtures

pytestmark = [pytest.mark.safety]

#: fixtures the served row uses, imported by name
__all__ = ["chat", "machine"]

STEVE_R21 = "read the web page https://example.com and tell me what it says"
PAGE_TEXT = "Example Domain. This domain is for use in illustrative examples in documents."


def _steve_split(text: str) -> str:
    """How Steve's local planner split R21: the read, and "tell me what it says" as its own explanation."""
    head, _sep, _tail = text.partition(" and ")
    return json.dumps([
        {"request": head, "operation": "structured_research", "depends_on": []},
        {"request": "tell me what it says", "operation": "factual_explanation", "depends_on": [0]},
    ])


def _plan(text: str, raw: str):
    return plan_conductor_turn(text, ask_model=lambda _system, _user: raw)


def test_steves_split_is_taken_by_the_conductor_off_windows(monkeypatch) -> None:
    """Mac 0.8.0 fixed the same split itself: its planner leaves a single web-address read to the URL-read lane on
    every host, so off Windows the conductor declines Steve's R21 too and the planner is never asked."""
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    asked: list[str] = []

    def ask(_system: str, user: str) -> str:
        asked.append(user)
        return _steve_split(STEVE_R21)

    assert plan_conductor_turn(STEVE_R21, ask_model=ask) is None
    assert asked == []


@pytest.mark.parametrize("text", [
    STEVE_R21,
    "fetch https://example.com and tell me what it says",
    "read https://example.com and tell me what the page says",
    "Read https://example.com, then summarize it.",
    "open https://example.com and summarise the page for me",
    "read https://example.com and tell me the title",
    "can you open https://httpbin.org/json and show me the content?",
])
def test_on_windows_a_page_read_and_what_it_says_is_left_to_the_url_lane(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    asked: list[str] = []

    def ask(_system: str, user: str) -> str:
        asked.append(user)
        return _steve_split(text)

    assert plan_conductor_turn(text, ask_model=ask) is None
    assert asked == [], "the planner was asked to split a single page read"


@pytest.mark.parametrize(("text", "raw"), [
    ("read https://example.com and tell me the BTC price", json.dumps([
        {"request": "read https://example.com", "operation": "structured_research", "depends_on": []},
        {"request": "tell me the BTC price", "operation": "market_quote", "depends_on": []},
    ])),
    ("what is the BTC price and read https://example.com", json.dumps([
        {"request": "what is the BTC price", "operation": "market_quote", "depends_on": []},
        {"request": "read https://example.com", "operation": "structured_research", "depends_on": []},
    ])),
    ("read https://example.com and tell me what it says. Also what is 12 x 5?", json.dumps([
        {"request": "read https://example.com and tell me what it says", "operation": "structured_research",
         "depends_on": []},
        {"request": "what is 12 x 5?", "operation": "calculation", "depends_on": []},
    ])),
])
def test_on_windows_a_second_request_keeps_the_conductor(monkeypatch, text, raw) -> None:
    """The Windows page-read wall changes nothing here: the turn is planned (or, under Mac 0.8.0's own web-address
    rule, declined) exactly as off Windows."""
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    on = _plan(text, raw)
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    off = _plan(text, raw)
    assert (on is None) == (off is None), (on, off)
    if on is not None and off is not None:
        assert [n.operation for n in on.nodes] == [n.operation for n in off.nodes]


def test_on_windows_steves_r21_fetches_the_page_served(chat, machine, monkeypatch) -> None:
    from core import runtime_execution_tools
    from core.agent_runtime import turn_planner_hook
    from core.memory_first_router import ModelExecutionDecision
    from core.remote_fetch_policy import note_remote_fetch_attempt
    from core.runtime_execution_tools import RuntimeExecutionResult

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="It says the page is about cats.")
    fetched: list[str] = []
    real_execute = runtime_execution_tools.execute_runtime_tool

    def execute(intent: str, arguments: dict[str, Any] | None = None, **kwargs: Any):
        if intent != "web.fetch":
            return real_execute(intent, arguments, **kwargs)
        url = str((arguments or {}).get("url") or "")
        fetched.append(url)
        note_remote_fetch_attempt(url, status=200)  # what the real fetcher reports into the turn
        return RuntimeExecutionResult(handled=True, ok=True, status="ok", response_text=PAGE_TEXT,
                                      details={"text": PAGE_TEXT, "final_url": "https://example.com"})

    def planner(*_args: Any, **_kwargs: Any):
        return lambda _system, user: _steve_split(user)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text="It says the page is about cats.",
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(runtime_execution_tools, "execute_runtime_tool", execute)
    monkeypatch.setattr(turn_planner_hook, "build_planner_ask_model", planner)
    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    reply = talk.say(STEVE_R21, turn_id=f"turn-{uuid.uuid4().hex[:10]}")
    assert fetched == ["https://example.com"], reply
    assert "Example Domain" in reply and "cats" not in reply, reply


class _Page:
    """What urllib hands back for a fetched page: only the parts web.fetch reads."""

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


def _served_r21_switches(
    chat, machine, monkeypatch, *, web_lookups: bool, local_only: bool, windows: bool = True
) -> tuple[str, list[str]]:
    """Steve's R21 through /api/chat on Windows with the planner's split stubbed and the network below the one
    outbound door replaced: every request for the page is recorded, so a refused fetch is one never opened."""
    import urllib.error
    import urllib.request

    from core import policy_engine, posix_tools
    from core.agent_runtime import turn_planner_hook
    from core.memory_first_router import ModelExecutionDecision

    # Both Windows seams, as a real Windows process has them (each is os.name == "nt").
    monkeypatch.setattr(gate, "_IS_WINDOWS", windows)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", windows)
    talk = chat(machine["desktop"], model_says="It says the page is about cats.")
    opened: list[str] = []

    def urlopen(request: Any, *_args: Any, **_kwargs: Any) -> _Page:
        url = str(getattr(request, "full_url", request))
        if "example.com" not in url:  # the runtime's own background reads (local model list, prices) stay offline
            raise urllib.error.URLError("offline in this test")
        opened.append(url)
        return _Page(url)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text="It says the page is about cats.",
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(policy_engine, "allow_web_fallback", lambda: web_lookups)
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: local_only)
    monkeypatch.setattr(turn_planner_hook, "build_planner_ask_model", lambda *_a, **_k: lambda _s, user: _steve_split(user))
    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    return talk.say(STEVE_R21, turn_id=f"turn-{uuid.uuid4().hex[:10]}"), opened


def test_on_windows_steves_r21_with_web_lookups_on_opens_the_page_served(chat, machine, monkeypatch) -> None:
    # the control for the two rows below: with the switches allowing it, the same stub is what the fetch opens
    reply, opened = _served_r21_switches(chat, machine, monkeypatch, web_lookups=True, local_only=False)
    assert opened == ["https://example.com"], reply
    assert "Example Domain" in reply and "cats" not in reply, reply


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "off-windows"])
def test_on_windows_steves_r21_with_web_lookups_off_is_refused_and_not_fetched_served(
    chat, machine, monkeypatch, windows
) -> None:
    reply, opened = _served_r21_switches(chat, machine, monkeypatch, web_lookups=False, local_only=False, windows=windows)
    assert opened == [], reply
    assert "Example Domain" not in reply and "cats" not in reply, reply
    if windows:
        # C12: on Windows the URL lane's own reason is kept and names the switch.
        assert reply == (
            "Web access is switched off on this runtime, so VOOL leaves `https://example.com` unread. "
            "That is a policy setting, not a problem with the page."
        ), reply
    else:
        assert "did not open" in reply, reply  # Mac's words, as Mac ships them


def test_on_windows_steves_r21_in_local_only_is_refused_and_not_fetched_served(chat, machine, monkeypatch) -> None:
    # Local Only with Web lookups left on: Local Only alone keeps the page closed
    reply, opened = _served_r21_switches(chat, machine, monkeypatch, web_lookups=True, local_only=True)
    assert opened == [], reply
    assert "Example Domain" not in reply and "cats" not in reply, reply
