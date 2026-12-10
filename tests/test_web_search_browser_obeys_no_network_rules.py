"""The headless browser behind web search obeys the per-turn veto and the permission gateway, and
stays available under Local Only.

Finding Edge on Windows turns a new process with network access on for every Windows web search.
The browser is not an HTTP request, so it never passes `core.remote_fetch_policy.open_remote`, and
its doors asked only the explicit per-turn veto: a turn the permission gateway denies the network
still started it. Each row here forces the Windows seam with Edge in Program Files, spies on process
creation, and runs a real `web_research` call. Nothing opens a socket: every name lookup fails, and
the spy starts nothing.

Local Only is a product decision (11 Nov 2026): it keeps the turn on the local model, and web search
through the local browser stays available in it. The Local Only rows pin that the browser IS started.

Private chat is not a row: it keeps a chat out of every store, and it does not refuse web search.

The new checks are Windows-only, behind `core.windows_write_gate.active`. The off-Windows rows at the
end show macOS and Linux keep the old veto-only behaviour unchanged.
"""
from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

import pytest

from core import auto_local_only_mode, effect_gateway, policy_engine, windows_known_folders, windows_write_gate
from core import remote_fetch_policy as rfp
from tools.browser import browser_render as br
from tools.web import web_research

_EDGE = ("Microsoft", "Edge", "Application", "msedge.exe")
_QUERY = "latest news about jupiter"


@pytest.fixture()
def windows_edge(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, object]:
    for name in ("VOOL_BROWSER_BINARY", "VOOL_BROWSER_ENGINE", "WEB_SEARCH_PROVIDER_ORDER", "PLAYWRIGHT_ENABLED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALLOW_BROWSER_FALLBACK", "1")
    # Settings > Web lookups on, as the launchers set it (VOOL_ENABLE_WEB): since Mac 0.8.0 web search
    # runs nothing while it is off (the row that turns it off below says so).
    monkeypatch.setattr(policy_engine, "allow_web_fallback", lambda: True)
    monkeypatch.setattr(br.sys, "platform", "win32")
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", True)
    program_files = tmp_path / "Program Files (x86)"
    exe = program_files.joinpath(*_EDGE)
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    exe.chmod(0o755)
    monkeypatch.setattr(windows_known_folders, "program_files_folders", lambda: [str(program_files)])
    br.reset_browser_binary_cache_for_test()

    # Offline: no name resolves, so nothing can leave even if a check were missing.
    def _no_dns(*_args, **_kwargs):
        raise socket.gaierror("offline test")

    monkeypatch.setattr(socket, "getaddrinfo", _no_dns)

    launches: list[list[str]] = []

    def _spy(argv, *_args, **_kwargs):
        launches.append(list(argv))
        raise OSError("spy: no process is started in this test")

    monkeypatch.setattr(subprocess, "Popen", _spy)
    # Only the browser provider is in the chain, so the row is about the browser alone.
    monkeypatch.setattr(web_research, "_configured_provider_order", lambda: ["browser_search"])
    monkeypatch.setattr(web_research, "_prefer_specialized_live_research", lambda _q: False)
    yield {"edge": str(exe), "launches": launches}
    br.reset_browser_binary_cache_for_test()


def _search(context: dict) -> tuple[web_research.ResearchResult, dict]:
    with rfp.remote_fetch_policy_scope(context):
        result = web_research.web_research(_QUERY, total_budget_s=60.0)
    return result, context


def _denied_hosts(context: dict) -> list[str]:
    receipts = context.get(effect_gateway.EFFECT_RECEIPTS_CONTEXT_KEY) or []
    return [str(row.get("host")) for row in receipts if row.get("decision") == "denied"]


def test_control_with_nothing_refused_the_spy_sees_edge_launched(windows_edge: dict) -> None:
    # Proves the spy and the seam: the same setup does reach Edge when no rule refuses it.
    _search({})
    launches = windows_edge["launches"]
    assert launches, "the control row never reached the browser, so the other rows prove nothing"
    assert all(argv[0] == windows_edge["edge"] for argv in launches)


def _launched_edge(windows_edge: dict) -> bool:
    launches = windows_edge["launches"]
    return bool(launches) and all(argv[0] == windows_edge["edge"] for argv in launches)


def test_local_only_policy_still_searches_through_the_browser(windows_edge: dict) -> None:
    result, _context = _search({"local_only_mode": True})
    assert _launched_edge(windows_edge), result.notes


def test_local_only_selected_for_the_turn_still_searches_through_the_browser(windows_edge: dict) -> None:
    _search({auto_local_only_mode.CONTEXT_KEY: True})
    assert _launched_edge(windows_edge)


def test_the_auto_local_only_ambient_scope_still_searches_through_the_browser(windows_edge: dict) -> None:
    with auto_local_only_mode.local_only_egress_scope():
        _search({})
    assert _launched_edge(windows_edge)


def test_a_machine_set_to_local_only_still_searches_through_the_browser(windows_edge: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy_engine, "local_only_mode", lambda: True)
    _search({})
    assert _launched_edge(windows_edge)


def test_the_explicit_per_turn_veto_starts_no_browser(windows_edge: dict) -> None:
    result, _context = _search({"allow_remote_fetch": False})
    assert windows_edge["launches"] == []
    assert "remote_fetch_disabled" in result.notes


def test_a_permission_gateway_denial_starts_no_browser(windows_edge: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        effect_gateway, "decide_network_fetch", lambda _ctx=None: (effect_gateway.DECISION_DENIED, "test mode denies the web")
    )
    _result, context = _search({})
    assert windows_edge["launches"] == []
    assert _denied_hosts(context), "a gateway denial left no receipt"


def test_browser_search_switched_off_by_policy_starts_no_browser(windows_edge: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_BROWSER_FALLBACK", raising=False)
    monkeypatch.setattr(policy_engine, "allow_browser_fallback", lambda: False)
    result, _context = _search({})
    assert windows_edge["launches"] == []
    assert "browser_search_skipped:disabled_by_policy" in result.notes


def test_web_fallback_off_in_policy_starts_no_browser(windows_edge: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # The shipped default: system.allow_web_fallback is false, and web.allow_browser_fallback
    # needs it, so a launcher that does not set ALLOW_BROWSER_FALLBACK gets no browser. Since Mac 0.8.0
    # web research stops before any provider while Web lookups is off, and says so.
    monkeypatch.delenv("ALLOW_BROWSER_FALLBACK", raising=False)
    monkeypatch.setattr(policy_engine, "allow_web_fallback", lambda: False)
    result, _context = _search({})
    assert windows_edge["launches"] == []
    assert web_research.WEB_LOOKUPS_OFF_REFUSAL in result.notes


def test_the_page_render_door_obeys_a_gateway_denial_too(windows_edge: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    # browser_render is the door "summarize this URL" uses when web.playwright_enabled is on.
    monkeypatch.setenv("PLAYWRIGHT_ENABLED", "1")
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    monkeypatch.setattr(
        effect_gateway, "decide_network_fetch", lambda _ctx=None: (effect_gateway.DECISION_DENIED, "test mode denies the web")
    )
    with rfp.remote_fetch_policy_scope({}):
        rendered = br.browser_render("https://example.com/article")
    assert rendered["status"] == "egress_refused"
    assert windows_edge["launches"] == []


def test_windows_edge_argv_asks_for_no_component_update_or_sync(windows_edge: dict) -> None:
    argv, profile = br._chrome_argv(
        windows_edge["edge"], "https://example.com", user_agent="ua", virtual_time_ms=1000, screenshot_path=None
    )
    br._cleanup_isolated_profile(profile)
    assert "--disable-component-update" in argv
    assert "--disable-sync" in argv
    assert "--no-sandbox" not in argv


def _gateway_denies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        effect_gateway, "decide_network_fetch", lambda _ctx=None: (effect_gateway.DECISION_DENIED, "test mode denies the web")
    )


def test_off_windows_the_new_check_answers_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", False)
    _gateway_denies(monkeypatch)
    with rfp.remote_fetch_policy_scope({}):
        assert rfp.browser_navigation_refusal("https://duckduckgo.com/?q=x") is None


def test_off_windows_the_render_doors_behave_as_before_under_a_gateway_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    # The old behaviour, kept: only the explicit veto stops the browser off Windows.
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", False)
    _gateway_denies(monkeypatch)
    monkeypatch.setenv("PLAYWRIGHT_ENABLED", "1")
    # No Playwright, as on an installed VOOL: browser_render then drives the same chrome engine.
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    rendered_with: list[str] = []
    monkeypatch.setattr(br, "_chrome_render_unchecked", lambda url, **_kw: rendered_with.append(url) or {"status": "ok", "final_url": url})
    with rfp.remote_fetch_policy_scope({}):
        assert br.chrome_render("https://example.com/a")["status"] == "ok"
        assert br.browser_render("https://example.com/b")["status"] == "ok"
    assert rendered_with == ["https://example.com/a", "https://example.com/b"]


def test_off_windows_the_explicit_veto_still_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows_write_gate, "_IS_WINDOWS", False)
    monkeypatch.setattr(br, "_chrome_render_unchecked", lambda url, **_kw: pytest.fail("the veto was bypassed"))
    with rfp.remote_fetch_policy_scope({"allow_remote_fetch": False}):
        assert br.chrome_render("https://example.com/a")["status"] == "remote_fetch_disabled"


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_mac_and_linux_argv_is_unchanged(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    # Since Mac 0.8.0 its own QUIET_FLAGS carry both flags on every platform: off Windows the argv is
    # Mac's, with each flag once and nothing added by the Windows branch.
    monkeypatch.setattr(br.sys, "platform", platform)
    argv, profile = br._chrome_argv("/fake/chrome", "https://example.com", user_agent="ua", virtual_time_ms=1000, screenshot_path=None)
    br._cleanup_isolated_profile(profile)
    assert argv.count("--disable-component-update") == 1
    assert argv.count("--disable-sync") == 1
