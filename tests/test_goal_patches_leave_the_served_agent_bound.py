"""The goal tests' run_agent patch never stays bound in the served app after the test (0.7.5 shard 14).

apps.vool_api_server binds core.web.api.runtime.run_agent as _run_agent_impl when it is first imported. The goal tests
patch core.web.api.runtime.run_agent; when a goal test was the first in its process to import the server, that import
happened inside the patch, so the server kept the fake for every later served /api/chat in the process. In Windows shard
14 at 33930b63, test_goal_review_served_guards ran before test_windows_program_refused_before_approval, and five served
run requests were answered "[synthetic] ordinary reply" by the goal test's fake (Bug Hunting,
ci-236/lane-33930b63/RUN-REQUEST-RCA.md). Each row runs in a fresh process, because the first import is the whole
point.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

#: one row from each goal test file that patches core.web.api.runtime.run_agent
PATCHING_GOAL_ROWS = [
    "tests/test_goal_review_served_guards.py::test_a_goal_on_a_paid_model_is_refused_before_anything_runs",
    "tests/test_goal_served_workflow.py::test_goal_start_plans_executes_and_completes_with_real_effects",
    "tests/test_goal_followup_repairs.py::test_card_resume_and_retry_spawn_workers_with_the_real_runtime",
    "tests/test_goal_plan_mode.py::test_planning_turn_carries_the_authority_deny_and_plan_mode_holds",
    "tests/test_goal_final_audit.py::GoalFinalAuditTests::test_cancelled_step_without_verification_does_not_complete",
    "tests/test_goal_never_spends_alone.py::test_stop_mid_step_dispatches_no_further_step",
]

_BOUND_AFTER = """
import sys
import pytest
code = pytest.main([sys.argv[1], "-q", "-p", "no:cacheprovider"])
server = sys.modules.get("apps.vool_api_server")
import core.web.api.runtime as runtime
print("BOUND", "not-imported" if server is None else server._run_agent_impl is runtime.run_agent)
sys.exit(int(code))
"""


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=600, check=False)


@pytest.mark.parametrize("row", PATCHING_GOAL_ROWS)
def test_a_goal_row_leaves_the_served_app_on_the_real_run_agent(row: str) -> None:
    done = _run([sys.executable, "-c", _BOUND_AFTER, row])
    tail = (done.stdout + done.stderr)[-2000:]
    assert done.returncode == 0, tail
    bound = [line for line in done.stdout.splitlines() if line.startswith("BOUND ")]
    assert bound and bound[-1] in {"BOUND True", "BOUND not-imported"}, tail


def test_shard_14_order_a_served_run_request_after_the_goal_review_row_gets_the_run_answer() -> None:
    done = _run([
        sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
        "tests/test_goal_review_served_guards.py::test_a_goal_on_a_paid_model_is_refused_before_anything_runs",
        "tests/test_windows_program_refused_before_approval.py::test_a_served_run_request_is_answered_before_any_model_lane_or_approval",
    ])
    tail = (done.stdout + done.stderr)[-3000:]
    assert done.returncode == 0, tail
    assert "[synthetic] ordinary reply" not in done.stdout, tail
    assert "6 passed" in done.stdout, tail
