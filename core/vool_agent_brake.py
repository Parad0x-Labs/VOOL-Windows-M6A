"""
core/vool_agent_brake.py
=========================
In-chat emergency brake for the x402 agent -- stop it from spending without killing
the assistant.

The "x402 agent" is not a separate process; its money-touching action is an x402
payment, and every payment is gated by the wallet SpendPolicy's ``frozen`` flag
(see core/wallet_spend_policy.check_spend_allowed). So the brake is a FREEZE: it flips
that persisted, HMAC-authenticated flag, which blocks every subsequent x402 spend and
.null registration instantly. The API, chat, and local model keep running -- only
spending stops -- so the user can still talk to VOOL and resume with one command.

This is deliberately NOT a process kill: a full shutdown of every VOOL process is a
separate, heavier brake. Freezing is the money-safety stop and is fully reversible.

Matching is full-string anchored, like the register command surface: only a clean,
unambiguous brake command fires. "should I stop the agent?" carries extra words and
falls through to the normal responder rather than freezing the wallet.
"""
from __future__ import annotations

import os
import re
import threading
import time
from collections.abc import Callable
from typing import Any

# Full-string anchored so only an explicit brake command fires (never a question that
# merely mentions stopping). Slash forms plus a few natural phrasings for the same intent.
_STOP_RE = re.compile(
    r"^\s*(?:please\s+)?(?:"
    r"/?stop[\s_-]?x402(?:[\s_-]?agent)?"
    r"|/?freeze(?:\s+(?:the\s+)?(?:wallet|spending|spend|agent|x402))?"
    r"|stop\s+(?:the\s+)?(?:x402\s+)?(?:agent|spending|spend)"
    r"|pause\s+(?:the\s+)?(?:x402\s+)?agent"
    r"|emergency\s+stop|panic(?:\s+stop)?"
    r")\s*(?:[.!]+\s*)?$",
    re.IGNORECASE,
)
_START_RE = re.compile(
    r"^\s*(?:please\s+)?(?:"
    r"/?start[\s_-]?x402(?:[\s_-]?agent)?"
    r"|/?resume[\s_-]?x402(?:[\s_-]?agent)?"
    r"|/?unfreeze(?:\s+(?:the\s+)?(?:wallet|spending|spend|agent|x402))?"
    r"|resume\s+(?:the\s+)?(?:x402\s+)?(?:agent|spending|spend)"
    r"|start\s+(?:the\s+)?x402\s+agent"
    r")\s*(?:[.!]+\s*)?$",
    re.IGNORECASE,
)

# Full shutdown: stops EVERY VOOL process and disables auto-restart until the next manual launch.
# Distinct from the freeze brake -- checked first so "/stopall" is never read as "/stop ...".
_STOPALL_RE = re.compile(
    r"^\s*(?:please\s+)?(?:"
    r"/?stop[\s_-]?all(?:\s+vool)?"
    r"|/?kill[\s_-]?all"
    r"|stop\s+everything"
    r"|kill\s+everything"
    r"|(?:shut\s*down|shutdown|kill|stop)\s+(?:all\s+of\s+)?vool"
    r"|shut\s+everything\s+down"
    r")\s*(?:[.!]+\s*)?$",
    re.IGNORECASE,
)

# The second step of the full shutdown. A /stopall phrase only arms a per-session pending flag;
# this confirm, sent from the same session within the window, is what runs the shutdown -- once.
_STOPALL_CONFIRM_RE = re.compile(
    r"^\s*(?:"
    r"/?stop[\s_-]?all\s+confirm"
    r"|yes[\s,]+(?:please\s+)?(?:shut\s*down|shutdown|kill|stop)\s+(?:all\s+of\s+)?vool"
    r")\s*(?:[.!]+\s*)?$",
    re.IGNORECASE,
)
_STOPALL_CONFIRM_SECONDS = 60.0
_pending_stopall: dict[str, float] = {}
_pending_lock = threading.Lock()


def _now() -> float:
    return time.monotonic()


def _arm_stopall(session_id: str) -> None:
    now = _now()
    with _pending_lock:
        for key, deadline in list(_pending_stopall.items()):
            if deadline < now:
                del _pending_stopall[key]
        _pending_stopall[session_id] = now + _STOPALL_CONFIRM_SECONDS


def _take_stopall(session_id: str) -> bool:
    """Consume this session's pending shutdown. True only if it was armed and has not expired."""
    with _pending_lock:
        deadline = _pending_stopall.pop(session_id, None)
    return deadline is not None and _now() <= deadline


def is_brake_command(user_text: str) -> bool:
    """True when this text is one of the brake commands -- WITHOUT applying anything.

    ``maybe_handle_agent_brake`` both matches and acts (it freezes/unfreezes/shuts down at
    match time), so a caller that must exempt brake commands from an earlier gate cannot call
    it there without firing the brake twice or prematurely. This predicate reads the SAME
    compiled patterns the handler does, so the exemption can never drift from the handling.
    """
    text = str(user_text or "")
    return bool(_STOPALL_RE.match(text) or _STOP_RE.match(text) or _START_RE.match(text))


# Windows (0.7.5 C18): a short question about what the brake command does ("what does /stopx402 do?") is answered
# from source here, beside the command it asks about. The grounded answer in core.web0_project_grounding is no longer
# reached by the chat lane (its topic interception was removed from core/web/api/service.py on 2026-09-16), so the model
# answered with a generic x402 definition. Only a definitional lead naming /stopx402 or /freeze, in a short message,
# matches: a longer message that mentions the command reaches the ordinary lanes as before.
_BRAKE_QUESTION_RE = re.compile(
    r"^\s*(?:what\s+(?:does|do|is|will|would)|what's|whats|explain|describe|tell\s+me\s+(?:about|what)|how\s+does)\s+"
    r"(?:the\s+)?(?P<command>/stop[\s_-]?x402|stop[\s_-]?x402|/unfreeze|/start[\s_-]?x402|start[\s_-]?x402|/freeze)"
    r"(?:\s+(?:command|do|does|mean|work|actually\s+do))*"
    r"\s*[?.!]*(?:\s*(?:please\s+)?(?:do\s+not|don't|dont)\s+(?:execute|run|do)\s+it\s*[.!]*)?\s*$",
    re.IGNORECASE,
)
_BRAKE_QUESTION_MAX_CHARS = 80
#: Windows (0.7.5 C17(b), Steve final5): "what does /unfreeze do?" got an invented answer about locked files after
#: 3.6 min. The lifting commands are answered from source the same way; the words follow the /startx402 branch below.
_UNFREEZE_ANSWER_WINDOWS = (
    "`/unfreeze` (or `/startx402`) lifts the wallet freeze, so payments can go through again. It works only in VOOL "
    "on this PC, and only after you approve the Windows prompt it opens; if you decline, payments stay frozen. Your "
    "per-payment and daily/weekly caps still apply, and each payment still needs your OK at an approval prompt."
)


def brake_question_command(user_text: str) -> str:
    """"freeze" or "unfreeze" for a short question asking what a brake command does (/stopx402, /freeze; /unfreeze,
    /startx402); "" otherwise. Never anything for the command itself."""
    text = str(user_text or "")
    if len(text) > _BRAKE_QUESTION_MAX_CHARS or is_brake_command(text):
        return ""
    match = _BRAKE_QUESTION_RE.match(text)
    if match is None:
        return ""
    command = match.group("command").lower()
    return "unfreeze" if ("unfreeze" in command or "start" in command) else "freeze"


def is_brake_question(user_text: str) -> bool:
    """True for a short question asking what a brake command does. Never true for the command itself."""
    return bool(brake_question_command(user_text))


def _on_windows() -> bool:
    """Whether the Windows wording applies (patched by tests through windows_write_gate._IS_WINDOWS)."""
    try:
        from core import windows_write_gate
    except Exception:
        return False
    return windows_write_gate.active()


def _say(mac: str, windows: str) -> str:
    """On Windows the brake is the wallet freeze /unfreeze lifts; off Windows the Mac text, unchanged."""
    return windows if _on_windows() else mac


def _response(text: str, *, intent: str, success: bool = True) -> dict[str, Any]:
    return {
        "response": text,
        "confidence": 1.0,
        "source": "vool_agent_brake",
        "deterministic": True,
        "intent": intent,
        "success": success,
    }


def _set_frozen(frozen: bool, wallet_fn: Callable[[], Any] | None, *, require_pin: bool = False) -> bool:
    """Flip and persist the panic-freeze flag. Returns the PRIOR frozen state.

    Raises on any failure to load/persist so the caller never reports a freeze that
    did not actually take effect.
    """
    # ONE mirrored flip: the legacy file is written first and the canonical freeze
    # (core.wallet.limits) last, with rollback -- a failed persist never leaves the two stores
    # disagreeing with what this brake reports. No wallet is loaded.
    from core.wallet_spend_policy_store import set_frozen_mirrored

    wallet = wallet_fn() if wallet_fn is not None else None
    return set_frozen_mirrored(bool(frozen), wallet=wallet, require_pin=require_pin)


def _is_windows() -> bool:
    return os.name == "nt"


def _under_bundle_supervisor(vool_home: Any) -> bool:
    """True when this API runs under a live bundle supervisor of ``vool_home``: the supervisor
    sets VOOL_BUNDLE_ROOT for its children and keeps its state file while it runs."""
    if not os.environ.get("VOOL_BUNDLE_ROOT") or vool_home is None:
        return False
    try:
        return (vool_home / "run" / "bundle-supervisor.json").is_file()
    except OSError:
        return False


def _default_stopall() -> bool:
    """Start the full shutdown. Returns True only if something that stops VOOL was started.

    The detached hard-stop is launched first. Under the installed bundle the API lives in the
    supervisor's kill-on-close job, so the supervisor's own stop signal -- the file the Quit VOOL
    button writes -- is also written here, in-process: it stops the window, the API and Ollama
    whether or not a child of this API can leave the job. Without a supervisor nothing would
    read that file, so it is not written and does not count.
    """
    from pathlib import Path

    from core.runtime_paths import active_vool_home
    from installer import vool_stop

    project_root = Path(__file__).resolve().parents[1]
    vool_home = active_vool_home()
    launched = vool_stop.spawn_detached_stop(project_root=project_root, vool_home=vool_home)
    signaled = _under_bundle_supervisor(vool_home) and vool_stop.signal_bundle_supervisor(vool_home)
    return bool(launched or signaled)


def _default_unfreeze_consent(reason: str) -> bool:
    """Live OS-consent prompt for resuming spending (Windows Hello / credential prompt)."""
    from core.os_consent_gate import require_os_user_consent

    return require_os_user_consent(reason)


def maybe_handle_agent_brake(
    user_text: str,
    session_id: str,
    *,
    wallet_fn: Callable[[], Any] | None = None,
    stopall_fn: Callable[[], bool] | None = None,
    consent_fn: Callable[[str], bool] | None = None,
    owner_local: bool = True,
) -> dict[str, Any] | None:
    """Handle /stopall (full shutdown), /stopx402 (freeze) and /startx402 (unfreeze); else None.

    ``session_id`` keys the two-step ``/stopall`` confirm: a /stopall phrase only arms that
    session's pending shutdown, and ``/stopall confirm`` from the same session within
    ``_STOPALL_CONFIRM_SECONDS`` runs it, once. The freeze is global to the wallet, not per
    session, so /stopx402 and /startx402 do not use it and stay one step.

    ``owner_local`` marks a request from the machine owner's own local session (see
    :mod:`core.request_trust`). The two risk-increasing directions are gated on it:
    ``/stopall`` and its confirm (a full daemon shutdown — a remote DoS otherwise) and ``/startx402``
    (unfreeze — re-enabling spend). Freezing (``/stopx402``) is the safe direction and stays
    reachable from anywhere, so an emergency stop is never blocked. Defaults to True for
    trusted in-process callers (CLI); the HTTP dispatcher passes the loopback-derived value.
    """
    text = str(user_text or "")
    stopall_key = str(session_id or "")
    asked = bool(_STOPALL_RE.match(text))
    confirmed = not asked and bool(_STOPALL_CONFIRM_RE.match(text))

    if asked or confirmed:
        if not owner_local:
            return _response(
                "A full VOOL shutdown can only be triggered from your own local session, "
                "not a remote channel or a non-local caller.",
                intent="agent_brake_stopall",
                success=False,
            )
        if asked:
            # Step one runs nothing: it arms this session's confirm and says what would stop.
            _arm_stopall(stopall_key)
            return _response(
                "This stops all of VOOL (the window, the API and the local model runner). "
                f"Type `/stopall confirm` within {int(_STOPALL_CONFIRM_SECONDS)} seconds to go ahead.",
                intent="agent_brake_stopall",
            )
        if not _take_stopall(stopall_key):
            return _response(
                "There is no VOOL shutdown waiting to be confirmed in this chat, so nothing was "
                "stopped. Type `/stopall` first, then `/stopall confirm` within "
                f"{int(_STOPALL_CONFIRM_SECONDS)} seconds.",
                intent="agent_brake_stopall",
                success=False,
            )
        launched = (stopall_fn or _default_stopall)()
        windows = _is_windows()
        if not launched:
            # Windows installs no "Stop VOOL" shortcut (installer/bundle/vool.iss [Icons]); the
            # Quit VOOL button in the sidebar writes the supervisor's stop signal itself.
            fallback = (
                "Use the Quit VOOL button at the bottom of the sidebar to stop everything."
                if windows
                else "Use the 'Stop VOOL' desktop shortcut, or close the VOOL window, to stop everything."
            )
            return _response(
                f"I could not start the shutdown just now. {fallback}",
                intent="agent_brake_stopall",
                success=False,
            )
        if windows:
            # The bundle supervisor's stop signal stops the window, the API and Ollama. Windows
            # has no OpenClaw gateway and no auto-restart task, so neither is named.
            return _response(
                "Shutting down VOOL now: the window, the API and the local model runner (Ollama). "
                "VOOL stays off until you start it again from the Start menu.",
                intent="agent_brake_stopall",
            )
        return _response(
            "Shutting down all of VOOL now -- the API, the agent, and the "
            "auto-restart task. The dashboard will go offline in a few seconds and stay down until "
            "you launch VOOL again from the desktop shortcut.",
            intent="agent_brake_stopall",
        )

    if _STOP_RE.match(text):
        try:
            # A freeze typed from a phone, relay or bot keeps the wallet PIN needed to undo it,
            # like the phone's Freeze button.
            was_frozen = _set_frozen(True, wallet_fn, require_pin=not owner_local)
        except Exception as exc:
            return _response(
                "I could not freeze the wallet just now, so spending is NOT stopped: "
                f"{exc}. Your spend policy is unchanged. Try again, or run `vool spend-freeze` "
                "from a terminal.",
                intent="agent_brake_stop",
                success=False,
            )
        if not owner_local:
            return _response(
                "Spending is frozen. No payment can go through. Unfreeze it in VOOL Settings on "
                "your computer with your wallet PIN.",
                intent="agent_brake_stop",
            )
        if was_frozen:
            return _response(
                _say(
                    "x402 spending was already frozen. No payment or .null registration can go "
                    "through until you resume. Say /startx402 to resume.",
                    "Payments were already frozen: the wallet freeze is on. No payment or .null "
                    "registration can go through until you lift it. Type /unfreeze to lift it.",
                ),
                intent="agent_brake_stop",
            )
        return _response(
            _say(
                "x402 agent stopped. Spending is now frozen -- no x402 payment or .null "
                "registration can go through until you resume. Your assistant and local model keep "
                "running. Say /startx402 to resume.",
                "The wallet freeze is on. No payment or .null registration can go through until you "
                "lift it. Your assistant and local model keep running. Type /unfreeze to lift it.",
            ),
            intent="agent_brake_stop",
        )

    if _START_RE.match(text):
        # Resuming spending is the risk-increasing direction. It requires BOTH the owner's
        # own local session AND a live OS consent (matching the CLI), while freezing stays
        # open. Fail closed: a non-owner caller, or any decline/unavailable/exception, leaves
        # spending frozen.
        if not owner_local:
            return _response(
                _say(
                    "Resuming spending can only be done from your own local session. Spending "
                    "stays frozen. Say /startx402 from your local VOOL session to resume.",
                    "The wallet freeze can only be lifted from your own local session, so payments "
                    "stay frozen. Type /unfreeze in VOOL on this PC to lift it.",
                ),
                intent="agent_brake_start",
                success=False,
            )
        consent = consent_fn or _default_unfreeze_consent
        try:
            granted = bool(consent("Unfreeze the VOOL wallet spend policy (re-enable spending)"))
        except Exception as exc:
            return _response(
                "I did not get OS confirmation to resume spending, so it stays frozen: "
                f"{exc}. Approve the Windows Hello prompt, or run `vool spend-unfreeze` from a "
                "terminal, to resume.",
                intent="agent_brake_start",
                success=False,
            )
        if not granted:
            return _response(
                _say(
                    "Resume was declined at the OS prompt, so spending stays frozen. Say /startx402 "
                    "and approve the prompt when you want to resume.",
                    "Lifting the wallet freeze was declined at the Windows prompt, so payments stay "
                    "frozen. Type /unfreeze and approve the prompt when you want to lift it.",
                ),
                intent="agent_brake_start",
                success=False,
            )
        from core.wallet.errors import WalletFault

        try:
            was_frozen = _set_frozen(False, wallet_fn)
        except WalletFault as exc:
            if (exc.context or {}).get("reason") != "freeze_requires_wallet_pin":
                return _response(
                    "I could not change the freeze state just now. Your payment setting is unchanged. "
                    "Check the wallet in Settings on this computer.",
                    intent="agent_brake_start", success=False,
                )
            return _response(
                "Spending was frozen from your phone or Settings, so it stays frozen. Unfreeze it "
                "in VOOL Settings on this computer with your wallet PIN.",
                intent="agent_brake_start",
                success=False,
            )
        except Exception as exc:
            return _response(
                "I could not change the freeze state just now: "
                f"{exc}. Your spend policy is unchanged. Run `vool spend-unfreeze` from a "
                "terminal if this persists.",
                intent="agent_brake_start",
                success=False,
            )
        if not was_frozen:
            return _response(
                _say(
                    "x402 spending was already active. Per-tx and daily/weekly caps still apply.",
                    "The wallet freeze was already off, so payments are already active. Per-payment "
                    "and daily/weekly caps still apply.",
                ),
                intent="agent_brake_start",
            )
        return _response(
            _say(
                "x402 agent resumed. Spending is unfrozen; your per-tx and daily/weekly caps still "
                "apply, and each spend is still gated by an OS approval prompt.",
                "Wallet freeze lifted. Payments can go through again; your per-payment and "
                "daily/weekly caps still apply, and each payment still needs your OK at an approval "
                "prompt.",
            ),
            intent="agent_brake_start",
        )

    asked = brake_question_command(text) if _on_windows() else ""
    if asked == "freeze":
        # Answers only; nothing is frozen or lifted. The wording is the grounded Windows answer, kept in one place.
        from core.web0_project_grounding import _stopx402_control_answer

        return _response(_stopx402_control_answer(), intent="vool_stopx402_control")
    if asked == "unfreeze":
        # Answers only: no consent prompt opens and nothing is lifted.
        return _response(_UNFREEZE_ANSWER_WINDOWS, intent="vool_unfreeze_control")

    return None
