"""0.7.5 acceptance, Steve C14: on Windows a chat message with a long run of spaces no longer stalls the API.

Steve (final4 at 28c2f5d9, 1 Dec 2026): a message with about 50,000 spaces in the middle stalled the API: /api/wallet/status
took 29 s, the window exited and the supervisor restarted the API after its health checks went unanswered. The turn
spent its time in core/currency_comparison.py scan_amounts: `_AMOUNT_RE` reads an optional symbol, then `\\s*`, then a
number, so at every space of the run `\\s*` ran to the end of the run, found no digit and backed off one space at a time
(about 29 s for one scan, eight scans in one turn, all in one regex call that holds the interpreter, so the API's other
requests waited). On Windows the space before a number is read only after a symbol, so the run is crossed once; every
amount, symbol and unit read is the same. Off Windows the scan is as Mac ships it.
"""
from __future__ import annotations

import time
import uuid
from decimal import Decimal
from typing import Any

import pytest

from core import currency_comparison as cc
from core import windows_write_gate as gate
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine  # the served-chat fixtures

pytestmark = [pytest.mark.safety]

#: fixtures the served row uses, imported by name
__all__ = ["chat", "machine"]

STEVE_C14 = "hello" + " " * 50_000 + "world"

AMOUNT_PHRASINGS = [
    "compare 100 USD and 50 EUR",
    "is $100 more than €90?",
    "$ 100 vs 100 $ vs 100$",
    "kr 50 or 50 kr or 50kr",
    "1,000 eur and 2 500 dkk and 3 000 000 yen",
    "1 USD = 6.4 DKK, so what is 100 EUR in DKK",
    "USD/DKK = 6.9 and 250 usd",
    "I have 12.50 dollars\n and 3 euro",
    "  £5   and   ¥ 300  ",
    "try 100 all of it in 20 top",
    "nothing here at all",
    "50,000.25 USD" + " " * 300 + "or 7 EUR",
]


def _read(text: str) -> list[tuple[Any, ...]]:
    return [(a.written, a.unit, a.amount, a.code, a.candidates, a.basis)
            for a in cc.scan_amounts(text, exclude=cc.rate_spans(text))]


def test_on_windows_steves_long_run_of_spaces_is_scanned_at_once(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    started = time.perf_counter()
    found = cc.scan_amounts(STEVE_C14)
    elapsed = time.perf_counter() - started
    assert found == ()
    assert elapsed < 3.0, f"one scan of Steve's message took {elapsed:.1f} s"  # about 3 ms; Mac's scan takes 30 s or more


def test_on_windows_a_comparison_turn_with_a_long_run_of_spaces_is_read_at_once(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    text = "compare 100 USD" + " " * 50_000 + "and 50 EUR"
    started = time.perf_counter()
    amounts = cc.scan_amounts(text)
    elapsed = time.perf_counter() - started
    assert [(a.amount, a.code) for a in amounts] == [(Decimal("100"), "USD"), (Decimal("50"), "EUR")]
    assert elapsed < 3.0, f"{elapsed:.1f} s"


@pytest.mark.parametrize("text", AMOUNT_PHRASINGS)
def test_on_windows_every_amount_is_read_as_before(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    before = _read(text)
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert _read(text) == before


def test_off_windows_the_scan_is_as_mac_ships_it(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert cc._amount_re() is cc._AMOUNT_RE
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert cc._amount_re() is cc._AMOUNT_RE_WINDOWS


def test_on_windows_steves_c14_message_is_answered_with_no_long_scan_served(chat, machine, monkeypatch) -> None:
    from core.memory_first_router import ModelExecutionDecision

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    talk = chat(machine["desktop"], model_says="That was mostly spaces.")
    scans: list[float] = []
    real_scan = cc.scan_amounts

    def timed_scan(text: str, **kwargs: Any):
        started = time.perf_counter()
        try:
            return real_scan(text, **kwargs)
        finally:
            scans.append(time.perf_counter() - started)

    def resolve(**_kwargs: Any) -> ModelExecutionDecision:
        talk.model_rounds += 1
        return ModelExecutionDecision(
            source="model", task_hash=f"t{talk.model_rounds}", provider_id="ollama-local:test",
            provider_name="ollama-local", model_name="test", output_text="That was mostly spaces.",
            confidence=0.9, trust_score=0.9, used_model=True,
        )

    monkeypatch.setattr(cc, "scan_amounts", timed_scan)
    monkeypatch.setattr(talk.agent.memory_router, "resolve", resolve)
    reply = talk.say(STEVE_C14, turn_id=f"turn-{uuid.uuid4().hex[:10]}")
    assert reply.strip(), reply
    assert scans, "the turn never scanned the message for amounts"
    assert max(scans) < 3.0, f"the longest amount scan took {max(scans):.1f} s"
