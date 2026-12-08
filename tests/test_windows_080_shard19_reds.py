"""0.8 train, Windows shard 19 at 854cad2e: two Windows-only causes behind four Mac 0.7.7 rows.

A) tests/test_file_size_no_disk_served.py seeds a user home and hands it to the served daemon as HOME. On Windows
   Path.home() reads USERPROFILE, which the rig points at its own empty machine_home, so the size lane looked there
   ("couldn't find report.pdf"). The rig now gives a caller's HOME to USERPROFILE too, on Windows, unless the caller
   names USERPROFILE itself.

B) tests/updater/test_v07_contracts.py::test_a_scheduled_check_never_writes_over_a_status_set_while_it_ran. A
   scheduled check puts the failure back on screen only if nothing wrote the status meanwhile, judged by the
   timestamp. Python 3.12's time.time() on Windows ticks every ~15.6 ms, so a RESTARTING written in the same tick as
   the failure looked unchanged and was overwritten. On Windows the whole status is compared.
"""

from __future__ import annotations

import pytest

import tests._reader_served_rig as rig
from core import windows_write_gate as gate
from core.updater.service import UpdateCheckService
from core.updater.status import UpdateFault, UpdatePhase, UpdateStatus
from core.updater.trust import TrustedPublishers
from tests.updater.test_v07_contracts import (
    _failed_update_service,
    build_manifest,
    generate_publisher_keypair,
    manifest_bytes,
)


def _daemon_env(tmp_path, env_extra):
    provider = type("P", (), {"base_url": "http://127.0.0.1:9"})()
    return rig.ServedDaemon(tmp_path / "daemon-home", provider=provider, env_extra=env_extra).env()


@pytest.mark.parametrize("redirect", [True, False], ids=["windows", "off-windows"])
def test_a_seeded_home_reaches_the_daemon_as_its_user_profile(tmp_path, monkeypatch, redirect) -> None:
    monkeypatch.setattr(rig, "_REDIRECT_MACHINE_HOME", redirect)
    monkeypatch.setenv("USERPROFILE", "runner-profile")
    seeded = str(tmp_path / "seeded")
    env = _daemon_env(tmp_path, {"HOME": seeded})
    assert env["HOME"] == seeded
    assert env["USERPROFILE"] == (seeded if redirect else "runner-profile")


def test_a_named_user_profile_is_kept_on_windows(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(rig, "_REDIRECT_MACHINE_HOME", True)
    env = _daemon_env(tmp_path, {"HOME": "a", "USERPROFILE": "b"})
    assert (env["HOME"], env["USERPROFILE"]) == ("a", "b")


def test_without_a_home_the_daemon_keeps_the_rig_profile_on_windows(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(rig, "_REDIRECT_MACHINE_HOME", True)
    daemon = rig.ServedDaemon(tmp_path / "daemon-home", provider=type("P", (), {"base_url": "x"})(), env_extra={})
    env = daemon.env()
    assert env["USERPROFILE"] == env["HOME"] == str(daemon.machine_home)


def _status_set_during_the_check(tmp_path):
    """A RESTARTING written during the check, in the same clock tick as the failure: the same timestamp."""
    private, public = generate_publisher_keypair()
    failed, _ = build_manifest(private_hex=private, version="0.7.1", channel="beta")
    feed = {"keys": (private, public), "fetch": lambda: manifest_bytes(failed)}
    service = _failed_update_service(tmp_path, feed)
    failure = service.status.load()

    def restarting_in_the_same_tick():
        service.status.save(UpdateStatus(phase=UpdatePhase.RESTARTING, message="Restarting", updated_at=failure.updated_at))
        return manifest_bytes(failed)

    feed["fetch"] = restarting_in_the_same_tick
    return service


def test_on_windows_a_status_written_in_the_same_clock_tick_is_not_overwritten(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    service = _status_set_during_the_check(tmp_path)
    service.check_once(preserve_failure=True)
    assert service.status.load().phase is UpdatePhase.RESTARTING


def test_off_windows_the_status_check_still_compares_timestamps(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    service = _status_set_during_the_check(tmp_path)
    service.check_once(preserve_failure=True)
    assert service.status.load().phase is UpdatePhase.FAILED  # as Mac ships it: equal timestamps read as unchanged


def test_on_windows_an_untouched_failure_is_still_put_back_after_a_scheduled_check(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    private, public = generate_publisher_keypair()
    failed, _ = build_manifest(private_hex=private, version="0.7.1", channel="beta")
    service = _failed_update_service(tmp_path, {"keys": (private, public), "fetch": lambda: manifest_bytes(failed)})
    before = service.status.load()
    assert not service.check_once(preserve_failure=True).ok
    assert service.status.load() == before and before.fault_code == "install_failed"


def test_on_windows_a_refused_feed_keeps_a_rollback_failure_untouched(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    private, public = generate_publisher_keypair()
    document, _ = build_manifest(private_hex=private, version="0.7.1", channel="beta")
    service = UpdateCheckService(manifest_url="fixture", trust=TrustedPublishers({"release-2026-01": public}),
                                 installed_version="0.7.0", channel="beta", platform="macos-arm64", data_dir=tmp_path,
                                 fetch=lambda _: manifest_bytes(document))
    service.status.publish(UpdatePhase.FAILED, detail="injected", fault=UpdateFault("rollback_failed"))
    assert not service.check_once(preserve_failure=True).ok
    assert service.status.load().fault_code == "rollback_failed"
