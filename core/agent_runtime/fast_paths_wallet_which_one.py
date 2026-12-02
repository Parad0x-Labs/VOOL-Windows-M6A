"""Windows: a plain send request whose recipient matches several saved contacts asks which one, before the model.

Steve, 0.7.5 C21 partial (final5 at 63b29e79, 2 Dec 2026): "send 0.01 SOL to Testy 7hfBug4q", with two saved contacts
named Testy, ran about 3 minutes and answered "`/Desktop` is not a full local path...": the local model called a file
tool instead of wallet.propose, so the which-one question it gave at final4 never came. Asking which one never depended
on code; it depended on the model choosing wallet.propose, so it came and went with the model.

On Windows a message that is only "send|pay|transfer <amount> <coin> to <recipient>" is checked against Contacts here.
When the recipient, or the recipient with a trailing piece of an address taken off ("Testy 7hfBug4q" -> "Testy"),
matches more than one saved contact, wallet.propose runs with that name and answers the which-one question itself, and
remembers it so the person's answer is picked up next turn (core/agent_runtime/fast_paths_contact_pick.py). Nothing is
proposed, signed or sent here: a piece of an address never picks a contact. Every other message, a recipient that
resolves to one contact or to no contact, a whole address, or anything more than the plain request, goes on to the model
exactly as before. Off Windows this lane never answers.
"""

from __future__ import annotations

import re
from typing import Any

_SEND_RE = re.compile(
    r"^\s*(?:please\s+)?(?:send|pay|transfer)\s+(?P<amount>\d+(?:\.\d+)?)\s*(?P<asset>[A-Za-z]{2,10})\s+to\s+"
    r"(?P<recipient>[^\n?!]{1,80}?)\s*\.?\s*$",
    re.IGNORECASE,
)
#: A whole address anywhere in the recipient: left to the model and the typed-address path (C21 full).
_WHOLE_ADDRESS_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x[0-9a-fA-F]{40}|[1-9A-HJ-NP-Za-km-z]{32,44})(?![0-9A-Za-z])")
#: A trailing piece of an address: 4-39 base58 characters holding a digit (base58 has no 0), or "0x" and 2-39 hex digits.
_PARTIAL_TAIL_RE = re.compile(r"^(?P<name>.*\S)\s+\(?(?P<tail>0x[0-9a-fA-F]{2,39}|[1-9A-HJ-NP-Za-km-z]*[1-9][1-9A-HJ-NP-Za-km-z]*)\)?$")


def _ambiguous_name(recipient: str, asset: str) -> str:
    """The recipient text that matches several saved contacts (the recipient itself, or it without a trailing piece of
    an address), or "" when neither does."""
    from core.contacts.consumers import resolve_wallet_recipient
    from core.wallet import environment

    env = environment.active_environment().environment
    candidates = [recipient]
    tail = _PARTIAL_TAIL_RE.match(recipient)
    if tail and 4 <= len(tail.group("tail")) <= 39:
        candidates.append(tail.group("name"))
    for candidate in candidates:
        outcome = resolve_wallet_recipient(candidate, asset=asset, environment=env)
        if outcome.ok:
            return ""  # one recipient: the model's ordinary path proposes it, exactly as before
        if outcome.status == "recipient_ambiguous":
            return candidate
    return ""


def maybe_ask_which_contact(
    agent: Any,
    user_input: str,
    *,
    session_id: str,
    source_context: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """On Windows, the which-one question for a plain send request whose recipient matches several saved contacts."""
    from core import windows_write_gate

    if not windows_write_gate.active():
        return None
    match = _SEND_RE.match(str(user_input or ""))
    if match is None:
        return None
    recipient = " ".join(match.group("recipient").split())
    if not recipient or _WHOLE_ADDRESS_RE.search(recipient):
        return None
    asset = match.group("asset").upper()
    try:
        name = _ambiguous_name(recipient, asset)
    except Exception:
        return None  # Contacts could not be read here: the ordinary path answers, as before
    if not name:
        return None
    from core import runtime_execution_tools as tools

    context = dict(source_context or {})
    context.setdefault("session_id", session_id)
    arguments = {"destination": name, "amount": match.group("amount"), "asset": asset}
    execution = tools.execute_runtime_tool("wallet.propose", arguments, source_context=context)
    if execution is None:
        return None
    response = str(execution.response_text or "").strip()
    proposal_id = str(dict(dict(execution.details or {}).get("proposal") or {}).get("proposal_id") or "")
    if execution.ok and proposal_id:
        # Contacts changed between the check and the call, and one recipient was proposed: say what waits on the card.
        from core.wallet import transfers

        response = transfers.pending_approval_reply(proposal_id) or response
    return agent._fast_path_result(
        session_id=session_id,
        user_input=user_input,
        response=response or "Nothing was proposed, signed or sent.",
        confidence=0.9,
        source_context=source_context,
        reason="windows_wallet_which_one",
        runtime_event_details={"tool": "wallet.propose", "status": str(execution.status or ""),
                               "proposal_id": proposal_id},
    )


__all__ = ["maybe_ask_which_contact"]
