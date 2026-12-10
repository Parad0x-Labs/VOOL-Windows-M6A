"""0.7.5 acceptance C8: on Windows, with Local Only on, a pasted link VOOL did not open is answered naming Local Only first.

Steve (r075-final4 at 28c2f5d9, 1 Dec 2026): with Local Only on, a pasted link with a question about it got a reply
that did not name Local Only. Local Only keeps every public page closed (the `web.fetch` contract is unsupported while
it binds the turn), so the URL lane answered "I could not fetch `<url>`: Web fetch is disabled by runtime web policy."
and the URL-grounding backstop "You linked a URL and I did not open it on this turn ...". On Windows both now lead with
Local Only. With Local Only off (the web-lookups-off half of C8, which passed) and off Windows the words are as before.

Each served row goes through /api/chat with the network below the one outbound door replaced, so a page that was
opened would be recorded.
"""
from __future__ import annotations

import uuid
from typing import Any

import pytest

from core import posix_tools
from core import windows_write_gate as gate
from core.agent_runtime import action_honesty_validator as honesty
from tests.test_windows_075_acc_page_read import _Page, _steve_split
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine  # the served-chat fixtures

pytestmark = [pytest.mark.safety]

#: fixtures the served rows use, imported by name
__all__ = ["chat", "machine"]

URL = "https://example.com"
URL_LANE_ASK = f"what does {URL} say?"  # claimed by the URL lane, which runs web.fetch
STEVE_R21 = f"read the web page {URL} and tell me what it says"
BACKSTOP_ASK = f"rate {URL} out of 10"  # left to the model; the URL-grounding backstop answers
STEVE_C8 = f"{URL} what is this link about?"  # Steve's own words (final4, 1 Dec): no read verb, a question about the link
INVENTED = "It says the page is about cats."


def _windows(monkeypatch, on: bool) -> None:
    """Both Windows seams the link lane reads: on a real Windows runner both are on, so a row that turns Windows
    off turns off both (the write gate for C8's Local Only words, posix_tools for C12's failure words)."""
    monkeypatch.setattr(gate, "_IS_WINDOWS", on)
    monkeypatch.setattr(posix_tools, "_IS_WINDOWS", on)


def link_advice(which: str) -> str:
    from core.agent_runtime import windows_local_only_link as link

    return link.ADVICE_PICKER_LANE if which == "picker" else link.ADVICE_WHOLE_COMPUTER


def _say(
    chat, machine, monkeypatch, text: str, *, windows: bool, web_lookups: bool, local_only: bool, picker_lane: bool = False
) -> tuple[str, list[str]]:
    """One served turn. *local_only* is the machine's switch (Settings); *picker_lane* picks the "VOOL Auto Local
    Only" lane in the model picker for this turn instead, as Steve did."""
    import urllib.error
    import urllib.request

    from core import policy_engine
    from core.agent_runtime import turn_planner_hook
    from core.memory_first_router import ModelExecutionDecision

    _windows(monkeypatch, windows)
    talk = chat(machine["desktop"], model_says=INVENTED)
    opened: list[str] = []

    def urlopen(request: Any, *_args: Any, **_kwargs: Any) -> _Page:
        url = str(getattr(request, "full_url", request))
        if "example.com" not in url:  # the runtime's own background reads stay offline
            raise urllib.error.URLError("offline in this test")
        opened.append(url)
        return _Page(url)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text=INVENTED,
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(policy_engine, "allow_web_fallback", lambda: web_lookups)
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: local_only)
    monkeypatch.setattr(turn_planner_hook, "build_planner_ask_model", lambda *_a, **_k: lambda _s, user: _steve_split(user))
    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    if picker_lane:
        _pick_local_only_lane(talk, monkeypatch)
    return talk.say(text, turn_id=f"turn-{uuid.uuid4().hex[:10]}"), opened


def _pick_local_only_lane(talk: Any, monkeypatch) -> None:
    """Send the picker's Offline lane (0.7's Local Only lane) with the turn, as the page does when it is chosen."""
    import json as _json

    from core import auto_local_only_mode
    from tests import asgi_harness

    real = asgi_harness.asgi_request

    def with_lane(app, *, method, path, headers, body=b"", **kwargs):
        if path == "/api/chat" and body:
            payload = _json.loads(body.decode("utf-8"))
            # Mac 0.8 split the picker's Local Only lane: "Computer + web" (SELECTOR_VALUE) keeps web lookups
            # under their own switch, and "Offline" is the lane that keeps every public page closed.
            payload["model"] = auto_local_only_mode.OFFLINE_SELECTOR_VALUE
            body = _json.dumps(payload).encode("utf-8")
        return real(app, method=method, path=path, headers=headers, body=body, **kwargs)

    monkeypatch.setattr(asgi_harness, "asgi_request", with_lane)


@pytest.mark.parametrize("web_lookups", [False, True], ids=["web-lookups-off", "web-lookups-on"])
@pytest.mark.parametrize("text", [URL_LANE_ASK, STEVE_R21], ids=["what-does-it-say", "steve-r21"])
def test_on_windows_local_only_names_local_only_first_for_a_link_served(chat, machine, monkeypatch, text, web_lookups) -> None:
    reply, opened = _say(chat, machine, monkeypatch, text, windows=True, web_lookups=web_lookups, local_only=True)
    assert opened == [], reply
    assert reply.startswith(f"Local Only is on, so I did not open `{URL}`"), reply
    assert "cats" not in reply and "Web fetch is disabled" not in reply, reply
    # the machine's switch binds here, so the model selection is no way out and the reply does not offer it
    assert reply.endswith(link_advice("whole")), reply


def test_on_windows_local_only_names_local_only_first_when_the_backstop_answers_served(chat, machine, monkeypatch) -> None:
    reply, opened = _say(chat, machine, monkeypatch, BACKSTOP_ASK, windows=True, web_lookups=False, local_only=True)
    assert opened == [], reply
    assert reply.startswith("Local Only is on, so I did not open the link"), reply
    assert "cats" not in reply, reply


@pytest.mark.parametrize("picker_lane", [False, True], ids=["settings-switch", "picker-lane"])
def test_on_windows_steves_own_words_in_local_only_name_local_only_first_served(chat, machine, monkeypatch, picker_lane) -> None:
    # Steve had Web lookups off and the machine switch off, with the picker's Local Only lane chosen.
    reply, opened = _say(
        chat, machine, monkeypatch, STEVE_C8, windows=True, web_lookups=False,
        local_only=not picker_lane, picker_lane=picker_lane,
    )
    assert opened == [], reply
    assert reply.startswith(f"Local Only is on, so I did not open `{URL}`"), reply
    assert "cats" not in reply, reply
    assert reply.endswith(link_advice("picker" if picker_lane else "whole")), reply


@pytest.mark.parametrize("text", [
    f"I got it from {URL}, anyway how are you today?",
    f"remember that my blog is {URL}",
    # a question about something else, with a link beside it (Code Integration review)
    "explain recursion in python, docs at https://docs.python.org",
    "Can you explain how this regex works? I found it at https://regex101.com",
    "what is this error? see https://github.com/a/b/issues/1",
])
def test_on_windows_in_local_only_a_link_only_mentioned_still_goes_to_the_model_served(chat, machine, monkeypatch, text) -> None:
    reply, opened = _say(chat, machine, monkeypatch, text, windows=True, web_lookups=False, local_only=True)
    assert opened == [], reply
    assert not reply.startswith("Local Only is on, so I did not open"), reply
    assert "did not open" not in reply and "Local Only" not in reply, reply  # answered, not declined


def test_on_windows_with_local_only_off_steves_words_go_to_the_model_as_before_served(chat, machine, monkeypatch) -> None:
    reply, opened = _say(chat, machine, monkeypatch, STEVE_C8, windows=True, web_lookups=False, local_only=False)
    assert opened == [], reply
    assert "Local Only" not in reply, reply


def test_on_windows_with_local_only_off_web_lookups_off_keeps_its_words_served(chat, machine, monkeypatch) -> None:
    # The half of C8 that passed on Steve: Local Only off, Web lookups off. Nothing names Local Only; the reply is
    # C12's fixed words for a link read Web access refused (core.agent_runtime.fast_paths_web), not a fetch error.
    from core.agent_runtime import fast_paths_web

    reply, opened = _say(chat, machine, monkeypatch, STEVE_R21, windows=True, web_lookups=False, local_only=False)
    assert opened == [], reply
    assert "Local Only" not in reply and "cats" not in reply, reply
    assert reply == fast_paths_web._windows_refusal_text("disabled", url=URL), reply


@pytest.mark.parametrize(("text", "expected"), [
    # Mac 0.8.0's words for the machine-wide setting (core.remote_fetch_policy.MACHINE_OFFLINE_LOOKUP_TEXT).
    (URL_LANE_ASK, "I couldn't open example.com: VOOL is set to keep everything on this computer, so I can't look this up online."),
    (BACKSTOP_ASK, honesty._UNFETCHED_URL_RESPONSE),
    (STEVE_C8, INVENTED),
], ids=["url-lane", "backstop", "steve-c8"])
def test_off_windows_local_only_keeps_the_mac_words_served(chat, machine, monkeypatch, text, expected) -> None:
    reply, opened = _say(chat, machine, monkeypatch, text, windows=False, web_lookups=False, local_only=True)
    assert opened == [], reply
    assert reply.startswith(expected), reply


def test_on_windows_the_local_only_decline_is_the_backstops_own_and_stays_put(monkeypatch) -> None:
    # The served boundary runs the backstop again as a verify-only pass and fails the turn if it would
    # change a byte, so the Local Only decline must be recognised as the runtime's own.
    from core import policy_engine
    from core.agent_runtime import windows_local_only_link as link

    _windows(monkeypatch, True)
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: True)
    first = honesty.enforce_url_grounding({"response": INVENTED}, user_input=BACKSTOP_ASK, fetch_attempts=0)
    assert first["response"] == link.local_only_link_reply(score=True)
    again = honesty.enforce_url_grounding(dict(first), user_input=BACKSTOP_ASK, fetch_attempts=0)
    assert again["response"] == first["response"]
    assert honesty._bind_runtime_claims_to_evidence(dict(first), user_input=BACKSTOP_ASK, session_id="s", source_context={})["response"] == first["response"]


def test_off_windows_the_local_only_words_are_not_the_backstops(monkeypatch) -> None:
    from core import policy_engine
    from core.agent_runtime import windows_local_only_link as link

    _windows(monkeypatch, False)
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: True)
    assert link.applies() is False
    assert link.is_local_only_link_reply(link.local_only_link_reply(URL)) is False
    out = honesty.enforce_url_grounding({"response": INVENTED}, user_input=BACKSTOP_ASK, fetch_attempts=0)
    assert out["response"] == honesty._UNFETCHED_URL_RESPONSE


def test_on_windows_a_model_reply_that_copies_the_opening_and_then_describes_the_page_is_still_caught(monkeypatch) -> None:
    # Security review: only the runtime's whole sentence is its own decline. A local model that copies the
    # opening it saw earlier in the chat and then invents the page is judged by the backstop like any other.
    from core import policy_engine
    from core.agent_runtime import windows_local_only_link as link

    _windows(monkeypatch, True)
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: True)
    copied = link.local_only_link_reply(URL) + " It's a news site about cats."
    assert not link.is_local_only_link_reply(copied)
    out = honesty.enforce_url_grounding({"response": copied}, user_input=BACKSTOP_ASK, fetch_attempts=0)
    assert out["response"] == link.local_only_link_reply(score=True)
    assert out["url_grounding_validator"]["applied"] is True


@pytest.mark.parametrize("whole_computer", [True, False], ids=["whole-computer", "picker-lane"])
def test_on_windows_each_of_the_runtimes_own_forms_is_recognised(monkeypatch, whole_computer) -> None:
    from core import policy_engine
    from core.agent_runtime import windows_local_only_link as link

    _windows(monkeypatch, True)
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: whole_computer)
    forms = [link.local_only_link_reply(URL), link.local_only_link_reply(), link.local_only_link_reply(score=True)]
    advice = link.ADVICE_WHOLE_COMPUTER if whole_computer else link.ADVICE_PICKER_LANE
    for form in forms:
        assert form.endswith(advice), form
        assert link.is_local_only_link_reply(form), form
        assert not honesty.response_describes_unfetched_url(user_input=BACKSTOP_ASK, response=form, fetch_attempts=0)
