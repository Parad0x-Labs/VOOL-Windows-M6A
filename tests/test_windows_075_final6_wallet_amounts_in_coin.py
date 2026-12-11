"""0.7.5 final6 (Steve at a7689b76, 3 Dec 2026) on Windows: C20 every wallet amount in its coin's units.

C20 again: after a send proposal the chat ended on "pay-...: state=pending_approval, tx_signature=-,
network=solana:5eykt4..., amount=1000000 SOL to 7hfBug4q...". That is wallet.payment_status's line: lamports under the
coin's name, while the card said 0.001 SOL. The proposal line was fixed at 9eac069c; this one was not. On Windows the
payment-status line, the simulation's fee and the wallet status's caps now say their amounts in the coin ("0.001 SOL",
"1 USDT", "0.000005 SOL") and name the chain. Off Windows every line is as Mac ships it.

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds). Custody and proposals are real.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from core import runtime_execution_tools as rt
from core import windows_write_gate as gate
from tests.test_windows_073_usdt_explicit_address import STEVE_ROW_4, solana_wallet

pytestmark = [pytest.mark.safety]

_FIXTURES = (solana_wallet,)


def _tool(intent: str, **args: Any):
    return rt._dispatch_runtime_tool(intent, dict(args), source_context={"session_id": "final6-c20"})


def _proposed(asset: str, amount: str) -> str:
    asked = _tool("wallet.propose", destination=STEVE_ROW_4, asset=asset, amount=amount)
    assert asked.ok and asked.status == "pending_approval", asked.response_text
    return asked.details["proposal"]["proposal_id"]


@pytest.mark.parametrize(("asset", "amount", "said"), [("SOL", "0.001", "0.001 SOL"), ("USDT", "1", "1 USDT")])
def test_on_windows_a_waiting_payments_status_reads_as_the_proposal_reply(solana_wallet, monkeypatch, asset, amount,
                                                                          said) -> None:
    """Steve's C20 turn ended on wallet.payment_status: "amount=1000000 SOL" for a 0.001 SOL send to a contact."""
    from core.wallet import transfers

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    pid = _proposed(asset, amount)

    line = _tool("wallet.payment_status", proposal_id=pid).response_text

    assert line == transfers.pending_approval_reply(pid), line
    assert line.startswith(f"The payment is waiting for your approval: {said} to ") and " on Solana." in line, line
    assert "1000000" not in line and "minor units" not in line and "state=" not in line, line


@pytest.mark.parametrize(("asset", "amount", "said", "minor"), [("SOL", "0.001", "0.001 SOL", "1000000"),
                                                                 ("USDT", "1", "1 USDT", "1000000")])
def test_on_windows_a_settled_payments_status_says_the_amount_in_its_coin(solana_wallet, monkeypatch, asset, amount,
                                                                          said, minor) -> None:
    from core.wallet import proposals

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    pid = _proposed(asset, amount)
    waiting = proposals.get_proposal(pid)
    monkeypatch.setattr(proposals, "get_proposal", lambda _pid: replace(waiting, state="cancelled"))

    line = _tool("wallet.payment_status", proposal_id=pid).response_text

    assert "state=cancelled," in line and f"amount={said} to {STEVE_ROW_4}" in line, line
    assert "network=Solana," in line and "solana:" not in line, line
    assert minor not in line.replace(pid, ""), line


def test_off_windows_the_payment_status_line_is_left_as_it_was(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    pid = _proposed("SOL", "0.001")

    line = _tool("wallet.payment_status", proposal_id=pid).response_text

    assert f"amount=1000000 SOL to {STEVE_ROW_4}" in line and "network=solana:" in line, line


def test_on_windows_a_simulation_says_its_fee_in_the_chains_coin(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    pid = _proposed("SOL", "0.001")

    line = _tool("wallet.simulate", proposal_id=pid).response_text

    assert "minor units" not in line and " SOL)" in line, line


@pytest.mark.parametrize(("caps", "said"), [
    ({"per_tx_minor": 500_000_000, "daily_minor": 2_000_000_000, "per_destination_daily_minor": 1_000_000_000},
     "per payment 0.5 SOL, daily 2 SOL, per recipient daily 1 SOL"),
    ({}, "none set"),
])
def test_on_windows_the_wallet_caps_are_said_in_sol(caps, said) -> None:
    assert rt._windows_sol_limits(caps) == said


def test_on_windows_the_wallet_status_never_says_minor_units(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    text = _tool("wallet.status").response_text
    assert "minor units" not in text and "Limits: " in text, text


def test_off_windows_the_wallet_status_is_left_as_it_was(solana_wallet, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    result = _tool("wallet.status")
    # Mac 0.8.0's own status head (it no longer says "Limits (SOL minor units)").
    assert result.response_text.startswith(rt._wallet_status_head(result.details["status"])), result.response_text
