"""Windows: the chat that proposed a payment hears how it ended on the network.

0.7.3 row 4 (7e06b894) made a chat send that waits on its approval card say "The payment is waiting for your approval
... Nothing has been signed or sent yet." Once the card was approved and the transfer confirmed, the chat still ended on
that line while the card showed the confirmation (releases/0.7.4/CARRY-FROM-0.7.3.md, "Payment reply after approval").

When wallet.propose in a chat leaves a proposal waiting on its approval card, :func:`remember` keeps which chat it came
from. When the transfer settles (core/wallet/settlement.py apply_transition, the only way into confirmed and
failed_on_chain), :func:`settled` adds one line to that chat, the same way a reminder is delivered
(core/persistent_memory.py append_assistant_artifact_event): that the payment went through, or that it failed on the
network. The waiting line itself is never rewritten: its verified mark is bound to its own bytes. A private chat is
never linked and never written to, nor is a chat deleted or forgotten since. Each proposal gets at most one line. Off Windows nothing is kept or written.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
import time
from collections.abc import Iterator
from typing import Any

#: the transcript artifact kind the chat page's idle refresh pulls in (core/vool_chat_page.py refreshReminderArtifacts)
ARTIFACT_KIND = "wallet_payment_update"
#: links kept at most; the oldest are dropped first, so a proposal nobody settles can't grow the file
MAX_LINKS = 200
_FILE = "wallet_payment_reply_links.json"
_LOCK = threading.Lock()


def _windows() -> bool:
    try:
        from core import windows_write_gate

        return windows_write_gate.active()
    except Exception:
        return False


def _private(session_id: str) -> bool:
    try:
        from core.private_chat import is_private

        return bool(is_private(session_id))
    except Exception:  # an unreadable private-chat store is treated as private: nothing is written
        return True


def _gone(session_id: str) -> bool:
    """True when the chat was deleted or its transcript forgotten since the proposal: its tombstone says deleted, or
    no line of it is left (a live chat still holds at least the reply that proposed the payment). Unreadable: gone."""
    try:
        from core.context_namespace import load_chat_namespace
        from core.persistent_memory import recent_conversation_events

        namespace = load_chat_namespace(session_id)
        if namespace is not None and namespace.lifecycle_state == "deleted":
            return True
        return not recent_conversation_events(session_id, limit=1, include_artifacts=True)
    except Exception:
        return True


def _path():
    from core.runtime_paths import data_path

    return data_path(_FILE)


@contextlib.contextmanager
def _locked() -> Iterator[None]:
    """This process's threads, then every process (the API and the daemon may both write the links), one at a time.
    Held only to read and save the links; the chat line is written after it is released."""
    from core import os_file_lock

    with _LOCK:
        lock_path = _path().with_suffix(".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+b") as handle:
            os_file_lock.lock_exclusive(handle.fileno())
            try:
                yield
            finally:
                os_file_lock.unlock(handle.fileno())


def _load() -> dict[str, dict[str, Any]] | None:
    """The links, {} when there are none yet, or None when the file exists but can't be read (then nothing is saved, so
    the other links are never dropped by a save over an empty read)."""
    try:
        text = _path().read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    try:
        raw = json.loads(text)
    except ValueError:
        return None
    if not isinstance(raw, dict):
        return None
    return {str(k): v for k, v in raw.items() if isinstance(v, dict)}


def _save(links: dict[str, dict[str, Any]]) -> None:
    if len(links) > MAX_LINKS:
        for key, _value in sorted(links.items(), key=lambda kv: float(kv[1].get("at") or 0))[: len(links) - MAX_LINKS]:
            links.pop(key, None)
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")  # never another writer's tmp
    tmp.write_text(json.dumps(links, indent=1, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def remember_proposed(proposal_id: str, source_context: Any) -> bool:
    """On Windows, keep the chat a tool call's `source_context` names as the one `proposal_id` was proposed in; True
    when it was kept. Never raises: a proposal stands whatever happens here."""
    try:
        if not _windows() or not isinstance(source_context, dict):
            return False
        from core.persistent_memory import _current_request_lineage

        return remember(proposal_id, str(source_context.get("runtime_session_id") or source_context.get("session_id") or ""),
                        request_id=_current_request_lineage())
    except Exception:
        return False


def remember(proposal_id: str, session_id: str, *, request_id: str = "") -> bool:
    """On Windows, keep that `proposal_id` was proposed in chat `session_id`, by the turn of `request_id` when one is
    bound; True when it was kept."""
    pid, sid = str(proposal_id or "").strip(), str(session_id or "").strip()
    if not _windows() or not pid or not sid or _private(sid):
        return False
    with _locked():
        links = _load()
        if links is None:
            return False
        if pid in links:  # the same proposal asked about again keeps its first chat and any line already written
            return False
        links[pid] = {"session_id": sid, "at": time.time(), "posted": "", "request_id": str(request_id or ""),
                      "turn_written": False}
        _save(links)
    return True


def update_text(proposal: Any, state: str, *, tx_id: str = "") -> str:
    """The line the chat gets when the transfer of `proposal` reached `state`; "" for any other state."""
    from core.wallet import chains, payment_review, transfers

    amount, place = transfers.payment_words(proposal)
    if state == transfers.STATE_CONFIRMED:
        link = ""
        try:
            link = transfers.explorer_url(chains.resolve_network(proposal.network), tx_id)
        except Exception:
            link = ""
        if link:
            # Steve, 0.7.5 final6 (a7689b76): the link read "solscan.io/tx/[redacted-key]". A transaction signature has
            # the shape of a secret key, so the transcript's redactor masked it. The settlement's own signature is
            # public: the wallet says so (redaction.publish_identifier), as its other replies with a signature do.
            from core.wallet import redaction

            redaction.publish_identifier(tx_id)
        return (f"Update: the payment went through. {amount} to {payment_review.short_address(proposal.destination)} on "
                f"{place} is confirmed by the network." + (f" Transaction: {link}" if link else ""))
    if state == transfers.STATE_FAILED_ON_CHAIN:
        return (f"Update: the payment did not go through. The network ran it and it failed, so the {amount} did not "
                "move; only the network fee was charged.")
    return ""


def settled(proposal_id: str, state: str, *, tx_id: str = "") -> bool:
    """On Windows, add the one line about how the payment ended to the chat that proposed it; True when it was added.
    Never raises: a settlement is never changed by this."""
    try:
        return _settled(str(proposal_id or "").strip(), str(state or ""), tx_id=str(tx_id or ""))
    except Exception:
        return False


def _settled(pid: str, state: str, *, tx_id: str) -> bool:
    from core.wallet import transfers

    if not _windows() or not pid or state not in (transfers.STATE_CONFIRMED, transfers.STATE_FAILED_ON_CHAIN):
        return False
    with _locked():
        links = _load()
        link = (links or {}).get(pid)
        if links is None or link is None or link.get("posted"):
            return False
        sid = str(link.get("session_id") or "")
        if link.get("request_id") and not link.get("turn_written"):
            # Steve, 0.7.5 C22 (final5): approved and confirmed while the proposing turn was still running, the chat
            # held no line yet, so it read as gone and the update was never written. The line waits for that turn's
            # reply (turn_written) and lands after it.
            link["settled"] = {"state": state, "tx_id": tx_id}
            _save(links)
            return False
        link["posted"] = state  # marked before the write: a line is written at most once, never twice
        _save(links)
    return _post(pid, sid, state, tx_id=tx_id)


def turn_written(session_id: str, request_id: str) -> int:
    """On Windows, after a turn's row is written: the proposals that turn made are past their reply, and an update that
    settled meanwhile is written now, once. Returns how many lines were written. Never raises."""
    try:
        return _turn_written(str(session_id or "").strip(), str(request_id or "").strip())
    except Exception:
        return 0


def _turn_written(sid: str, rid: str) -> int:
    if not _windows() or not sid or not rid or not _path().exists():
        return 0
    due: list[tuple[str, str, str]] = []
    with _locked():
        links = _load()
        if not links:
            return 0
        changed = False
        for pid, link in links.items():
            if str(link.get("session_id") or "") != sid:
                continue
            if link.get("request_id") == rid and not link.get("turn_written"):
                link["turn_written"] = True
                changed = True
            elif not link.get("turn_written") and not isinstance(link.get("settled"), dict):
                continue
            # A later turn's row in the same chat also releases a line held for a turn that never wrote one (a turn
            # that failed or was stopped): the chat is there, and the payment's outcome is still owed to it.
            settled_meanwhile = link.get("settled") if isinstance(link.get("settled"), dict) else None
            if settled_meanwhile and not link.get("posted"):
                changed = True
                link["posted"] = str(settled_meanwhile.get("state") or "")
                due.append((pid, link["posted"], str(settled_meanwhile.get("tx_id") or "")))
        if changed:
            _save(links)
    return sum(1 for pid, state, tx_id in due if _post(pid, sid, state, tx_id=tx_id))


def _post(pid: str, sid: str, state: str, *, tx_id: str) -> bool:
    from core.wallet import proposals

    proposal = proposals.get_proposal(pid)
    if proposal is None or not sid or _private(sid) or _gone(sid):
        return False
    text = update_text(proposal, state, tx_id=tx_id)
    if not text:
        return False
    from core.persistent_memory import append_assistant_artifact_event

    return bool(append_assistant_artifact_event(session_id=sid, text=text, artifact_kind=ARTIFACT_KIND,
                                                artifact={"proposal_id": pid, "state": state}))


__all__ = ["ARTIFACT_KIND", "MAX_LINKS", "remember", "remember_proposed", "settled", "turn_written", "update_text"]
