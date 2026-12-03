"""Windows: /freeze and /unfreeze answer at once, however many chat history reads are queued.

Steve, 0.7.5 C17 (1 Dec, final4 28c2f5d9): after 29 chat switches, /freeze took 21.9 s on the
server (11.7 s just after a restart). Before the brake was answered, the chat handler read the
chat's recent transcript, which parses the whole conversation log under the one lock every chat
history read also takes, so the brake waited behind all of them. The brake is answered from the
command alone, so on Windows it no longer reads the transcript. Other hosts keep the read.
"""
from __future__ import annotations

import threading
import time

import pytest

SESSION = "openclaw:" + "c" * 20


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("VOOL_HOME", str(tmp_path))
    from core import runtime_paths
    from core.os_consent_gate import set_consent_override_for_tests
    from core.wallet import limits

    monkeypatch.setattr(runtime_paths, "_VOOL_HOME_OVERRIDE", None, raising=False)
    # /unfreeze and /startx402 ask the owner's OS consent. On a real Windows runner that opens the
    # CredUI dialog and waits forever (shard 3 hang, cd99d1d0), so every row here has consent refused.
    set_consent_override_for_tests(lambda _reason: False)
    limits.set_frozen(False)
    try:
        yield tmp_path
    finally:
        set_consent_override_for_tests(None)
        limits.set_frozen(False)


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


def _host(monkeypatch, windows: bool) -> None:
    from core import generated_files

    monkeypatch.setattr(generated_files, "host_is_windows", lambda: windows)


def test_on_windows_the_brake_answers_while_the_transcript_lock_is_held(isolated_home, monkeypatch) -> None:
    from core.memory import files
    from core.wallet import limits

    _host(monkeypatch, True)
    assert _post(isolated_home, "/unfreeze").status == 200   # first request: stores created, off the clock
    held, release = threading.Event(), threading.Event()

    def _queued_history_reads() -> None:
        # Stands in for the chat history reads a run of chat switches leaves queued on the lock.
        with files._JSONL_LOCK:
            held.set()
            release.wait(10)

    reader = threading.Thread(target=_queued_history_reads, daemon=True)
    reader.start()
    assert held.wait(5)
    try:
        for text in ("/freeze", "/unfreeze"):
            started = time.perf_counter()
            response = _post(isolated_home, text)
            elapsed = time.perf_counter() - started
            assert response.status == 200, text
            assert elapsed < 3.0, f"{text} waited {elapsed:.1f} s behind the transcript lock"
            if text == "/freeze":
                assert limits.is_frozen() is True   # /unfreeze needs the owner's OS consent, which this file refuses
    finally:
        release.set()
        reader.join(5)


@pytest.mark.parametrize("text", ["/freeze", "/unfreeze", "/stopx402", "/startx402", "/stopall"])
def test_on_windows_no_brake_command_reads_the_transcript(isolated_home, monkeypatch, text) -> None:
    from core.web.api import service

    _host(monkeypatch, True)
    reads: list[str] = []
    real = service._augment_history_from_session_log
    monkeypatch.setattr(service, "_augment_history_from_session_log",
                        lambda history, **kwargs: reads.append(kwargs["user_text"]) or real(history, **kwargs))
    assert _post(isolated_home, text).status == 200
    assert reads == []


def test_off_windows_the_brake_still_reads_the_transcript(isolated_home, monkeypatch) -> None:
    from core.wallet import limits
    from core.web.api import service

    _host(monkeypatch, False)
    reads: list[str] = []
    real = service._augment_history_from_session_log
    monkeypatch.setattr(service, "_augment_history_from_session_log",
                        lambda history, **kwargs: reads.append(kwargs["user_text"]) or real(history, **kwargs))
    assert _post(isolated_home, "/freeze").status == 200
    assert limits.is_frozen() is True
    assert reads == ["/freeze"]


def test_on_windows_an_ordinary_message_still_reads_the_transcript(isolated_home, monkeypatch) -> None:
    from core.web.api import service

    _host(monkeypatch, True)
    reads: list[str] = []

    class _Stop(Exception):
        pass

    def _spy(history, **kwargs):
        reads.append(kwargs["user_text"])
        raise _Stop

    monkeypatch.setattr(service, "_augment_history_from_session_log", _spy)
    with pytest.raises(_Stop):
        _post(isolated_home, "freeze the wallet please")   # a sentence, not the exact command
    assert reads == ["freeze the wallet please"]


def test_on_windows_the_brake_answer_and_stop_do_not_depend_on_history(isolated_home, monkeypatch) -> None:
    """Chief of Staff (1 Dec): with no transcript read, the brake must still answer and stop exactly
    as it does from the command alone, whatever history the page sends with it."""
    import json

    from core.wallet import limits
    from core.wallet_spend_policy_store import set_frozen_mirrored
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import dispatch_post

    _host(monkeypatch, True)

    def _answer(messages) -> str:
        set_frozen_mirrored(False)   # both freeze stores, so each answer starts from the same unfrozen state
        assert limits.is_frozen() is False
        response = dispatch_post(
            path="/api/chat",
            body={"messages": messages, "session_id": SESSION},
            headers={},
            client_host="127.0.0.1",
            runtime=RuntimeServices(display_name="VOOL"),
            model_name="vool",
            workspace_root_provider=lambda: str(isolated_home),
            run_agent_provider=lambda *a, **k: (_ for _ in ()).throw(AssertionError("the model ran")),
            resolve_null_domain_provider=lambda name: None,
        )
        assert response.status == 200
        assert limits.is_frozen() is True   # the stop itself happened
        return json.loads(response.body)["message"]["content"]

    alone = _answer([{"role": "user", "content": "/freeze"}])
    earlier = [
        {"role": "user", "content": "/unfreeze"},
        {"role": "assistant", "content": "The wallet freeze is lifted."},
        {"role": "user", "content": "send 5 SOL to Testy"},
        {"role": "assistant", "content": "Which Testy?"},
    ]
    assert _answer([*earlier, {"role": "user", "content": "/freeze"}]) == alone
