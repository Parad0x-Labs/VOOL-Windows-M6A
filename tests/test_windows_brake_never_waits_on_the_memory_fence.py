"""Windows: the brake answers at once while the memory fence is held by the chat list reads.

Steve, 0.7.5 final5 C17 (63b29e79): /freeze took 17.9 s and /unfreeze 15.7 s on the server, with 432
chats, while the page's chat list reads ran at 2.5 to 5.7 s each. The brake's answer is finalized like
every answer, and finalization asked the memory revocation authority whether the turn's retrieval
withheld any speaker. That read takes the memory fence (core.memory.revocation.serialized), which the
list reads hold for their whole run, so the brake queued behind them. A turn whose retrieval withheld
no speaker has nothing to ask, so on Windows it no longer waits. Other hosts keep the read.
"""
from __future__ import annotations

import json
import threading
import time

import pytest

SESSION = "openclaw:" + "d" * 20


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("VOOL_HOME", str(tmp_path))
    from core import runtime_paths
    from core.os_consent_gate import set_consent_override_for_tests
    from core.wallet_spend_policy_store import set_frozen_mirrored

    monkeypatch.setattr(runtime_paths, "_VOOL_HOME_OVERRIDE", None, raising=False)
    # /unfreeze and /startx402 ask the owner's OS consent; a real Windows runner would open a dialog.
    set_consent_override_for_tests(lambda _reason: False)
    set_frozen_mirrored(False)
    try:
        yield tmp_path
    finally:
        set_consent_override_for_tests(None)
        set_frozen_mirrored(False)


def _host(monkeypatch, windows: bool) -> None:
    from core import generated_files

    monkeypatch.setattr(generated_files, "host_is_windows", lambda: windows)


def _post(home, text: str):
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import dispatch_post

    def _model_must_not_run(*_args, **_kwargs):
        raise AssertionError("the model ran for a brake command")

    return dispatch_post(
        path="/api/chat",
        body={"messages": [{"role": "user", "content": text}], "session_id": SESSION},
        headers={},
        client_host="127.0.0.1",   # the owner's own page, as the window sends it
        runtime=RuntimeServices(display_name="VOOL"),
        model_name="vool",
        workspace_root_provider=lambda: str(home),
        run_agent_provider=_model_must_not_run,
        resolve_null_domain_provider=lambda name: None,
    )


def test_on_windows_every_brake_answers_while_the_memory_fence_is_held(isolated_home, monkeypatch) -> None:
    from core.memory import files, revocation
    from core.wallet import limits

    _host(monkeypatch, True)
    assert _post(isolated_home, "/unfreeze").status == 200   # first request: stores created, off the clock
    held, release = threading.Event(), threading.Event()

    def _chat_list_reads() -> None:
        # Stands in for the page's chat list and history reads, which hold both for seconds on Steve.
        with revocation.serialized(), files._JSONL_LOCK:
            held.set()
            release.wait(20)

    reader = threading.Thread(target=_chat_list_reads, daemon=True)
    reader.start()
    assert held.wait(5)
    try:
        for text in ("/freeze", "/unfreeze", "/stopx402", "/startx402"):
            started = time.perf_counter()
            response = _post(isolated_home, text)
            elapsed = time.perf_counter() - started
            assert response.status == 200, text
            assert json.loads(response.body)["message"]["content"].strip(), text
            assert elapsed < 3.0, f"{text} waited {elapsed:.1f} s behind the memory fence"
            if text in ("/freeze", "/stopx402"):
                assert limits.is_frozen() is True, text   # the stop itself happened
    finally:
        release.set()
        reader.join(5)


@pytest.mark.parametrize("text", ["/freeze", "/unfreeze", "/stopx402", "/startx402"])
def test_on_windows_a_brake_opens_no_memory_store_and_takes_no_memory_fence(isolated_home, monkeypatch, text) -> None:
    """Each memory store open runs its migration (seconds on a large store, Steve final5), and the
    fence is what the chat list reads hold. A brake needs neither, so on Windows it uses neither."""
    import contextlib

    from core import vool_memory
    from core.memory import revocation

    _host(monkeypatch, True)
    assert _post(isolated_home, "/unfreeze").status == 200   # first request: stores created, off the count
    counts = {"opens": 0, "fences": 0}
    real_init = vool_memory.VoolMemory.__init__
    real_serialized = revocation.serialized

    def _counted_init(self, *args, **kwargs):
        counts["opens"] += 1
        return real_init(self, *args, **kwargs)

    @contextlib.contextmanager
    def _counted_serialized(*args, **kwargs):
        counts["fences"] += 1
        with real_serialized(*args, **kwargs):
            yield

    monkeypatch.setattr(vool_memory.VoolMemory, "__init__", _counted_init)
    monkeypatch.setattr(revocation, "serialized", _counted_serialized)
    assert _post(isolated_home, text).status == 200
    assert counts == {"opens": 0, "fences": 0}


def test_off_windows_the_brake_still_asks_the_revocation_authority(isolated_home, monkeypatch) -> None:
    from core import context_retrieval
    from core.wallet import limits

    _host(monkeypatch, False)
    asked: list[int] = []
    real = context_retrieval.get_last_retrieval_telemetry
    monkeypatch.setattr(context_retrieval, "get_last_retrieval_telemetry", lambda: asked.append(1) or real())
    assert _post(isolated_home, "/freeze").status == 200
    assert limits.is_frozen() is True
    assert asked, "off Windows the finalization read is unchanged"


def test_on_windows_a_withheld_speaker_is_still_read_through_the_authority(isolated_home, monkeypatch) -> None:
    from core import context_retrieval
    from core.memory_grounding import publish_memory_records_for_turn

    _host(monkeypatch, True)
    asked: list[int] = []
    monkeypatch.setattr(
        context_retrieval,
        "get_last_retrieval_telemetry",
        lambda: asked.append(1) or {"absence_gate_withheld_speakers": []},   # the authority withheld it
    )
    token = context_retrieval._CAPSULE_TELEMETRY.set({"absence_gate_withheld_speakers": ["Mara"]})
    try:
        publish_memory_records_for_turn({})
    finally:
        context_retrieval._CAPSULE_TELEMETRY.reset(token)
    assert asked == [1]


def test_on_windows_a_turn_that_withheld_no_speaker_does_not_ask(isolated_home, monkeypatch) -> None:
    from core import context_retrieval
    from core.memory_grounding import publish_memory_records_for_turn

    _host(monkeypatch, True)
    asked: list[int] = []
    monkeypatch.setattr(context_retrieval, "get_last_retrieval_telemetry", lambda: asked.append(1) or {})
    for telemetry in (None, {}, {"absence_gate_withheld_speakers": []}):
        token = context_retrieval._CAPSULE_TELEMETRY.set(telemetry)
        try:
            assert publish_memory_records_for_turn({}) == 0
        finally:
            context_retrieval._CAPSULE_TELEMETRY.reset(token)
    assert asked == []


def test_the_withheld_check_answers_yes_or_no_and_never_a_name() -> None:
    from core import context_retrieval

    token = context_retrieval._CAPSULE_TELEMETRY.set({"absence_gate_withheld_speakers": ["Mara"]})
    try:
        assert context_retrieval._last_retrieval_withheld_any_speaker() is True
    finally:
        context_retrieval._CAPSULE_TELEMETRY.reset(token)
    token = context_retrieval._CAPSULE_TELEMETRY.set(None)
    try:
        assert context_retrieval._last_retrieval_withheld_any_speaker() is False
    finally:
        context_retrieval._CAPSULE_TELEMETRY.reset(token)
