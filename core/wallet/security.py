"""Every wallet refusal is filed once, typed, in the runtime's fault plane, then raised."""
from __future__ import annotations

import contextlib
import uuid
from typing import Any

from core.faults.recorder import identity_from_context, record_fault
from core.faults.records import FaultRecord
from core.wallet.errors import WalletFault
from core.wallet.redaction import redact_wallet_record


def wallet_fault(code: str, *, authority: str, context: dict[str, Any] | None = None, source_context: dict[str, Any] | None = None, dedupe: str = "") -> WalletFault:
    """Record a typed fault (security observation included when the catalog says so) and return the exception to raise.

    Inside a wallet transaction the record is filed as soon as that transaction ends, before the refusal reaches its
    caller (:func:`core.wallet.store.after_connections_close`): filed on another connection while the transaction held
    the write lock, it waited out the busy timeout and was lost."""
    clean_context = redact_wallet_record(dict(context or {}))
    turn_key, session_id = identity_from_context(source_context)
    try:
        record = FaultRecord.for_code(
            code,
            authority=authority,
            turn_key=turn_key,
            session_id=session_id,
            dedupe=dedupe or f"wallet-{uuid.uuid4().hex}",
            context={k: str(v) for k, v in clean_context.items()},
        )
    except Exception:
        return WalletFault(code, context=clean_context, fault_id="", message=_shown(code, clean_context, ""))
    fault = WalletFault(code, context=clean_context, fault_id="", message=_shown(code, clean_context, record.user_message))

    def filing() -> None:
        fault.fault_id = record_fault(record)

    from core.wallet import store

    if not store.after_connections_close(filing):
        with contextlib.suppress(Exception):
            filing()
    return fault


FROZEN_MESSAGE = "Payments are frozen (panic freeze is on), so it was not sent. Type /unfreeze to lift it."


def _shown(code: str, clean_context: dict[str, Any], message: str) -> str:
    """The refusal's sentence; off Windows always ``message``, exactly as Mac files it."""
    if code == "wallet_limit_exceeded" and str(clean_context.get("limit") or "") == "frozen" and _windows():
        # The panic freeze refuses through the limit fault (limits.LIMIT_FROZEN), whose catalog sentence says the payment
        # is above a spending limit. Steve row 38 (0.7.3 at 8987cac7): "send Testy 1 USDT" with the freeze on was told
        # exactly that, with every limit far above 1 USDT. On Windows the person is told the freeze is why.
        return FROZEN_MESSAGE
    return message


def _windows() -> bool:
    try:
        from core import windows_write_gate

        return windows_write_gate.active()
    except Exception:
        return False
