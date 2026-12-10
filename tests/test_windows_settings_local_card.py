"""Settings > Models & Providers names the local models after the machine they run on.

The overview's local-models button was titled "This Mac" on every host, so a Windows operator was
told about a Mac they do not have. Mac 0.8.0 dropped the overview's provider cards (UsePod went with
them) and names the machine in the page itself (thisComputerName(): "This Mac" only on a Mac, "This
computer" everywhere else), so the server no longer fills in a name and the served page carries no
template marker. These rows run the served page's own overview under each platform and read back
the button the operator sees.
"""
from __future__ import annotations

import json
import re
import sys
from urllib.parse import unquote

import pytest

from core.web.api.runtime import RuntimeServices
from core.web.api.service import dispatch_get
from tests._windows_served_words import as_the_mac_page
from tests.chat_page_js_harness import DOM, run_node, slice_source


def _get_settings(ui_locale: str) -> str:
    res = dispatch_get(
        path="/settings", query={"ui_locale": [ui_locale]}, runtime=RuntimeServices(display_name="VOOL"),
        model_name="vool", client_host="127.0.0.1",
    )
    assert res.status == 200
    return res.body.decode("utf-8") if isinstance(res.body, bytes) else res.body


def _served_settings(monkeypatch, host_platform: str, ui_locale: str = "en") -> str:
    """GET /settings as a runtime on ``host_platform`` serves it.

    The route is served once on the real platform first, so every module it imports lazily is
    imported under the real host and nothing platform-dependent is cached from the simulation.
    The simulated platform is restored as soon as the page is rendered.
    """
    _get_settings(ui_locale)
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", host_platform)
        return _get_settings(ui_locale)


@pytest.mark.parametrize(
    ("host_platform", "ui_locale"),
    [("win32", "en"), ("win32", "de"), ("linux", "en"), ("cygwin", "en")],
)
def test_a_host_that_is_not_a_mac_gets_the_mac_page_but_for_its_own_words(monkeypatch, host_platform, ui_locale) -> None:
    mac_page = _served_settings(monkeypatch, "darwin", ui_locale)
    page = _served_settings(monkeypatch, host_platform, ui_locale)

    # Apart from a host's own Windows words the page is the Mac page: the name is chosen in the page.
    assert as_the_mac_page(page, host_platform) == mac_page
    # The page never ships the old template marker.
    assert "__LOCAL_MACHINE_NAME__" not in page
    assert "__LOCAL_MACHINE_NAME__" not in mac_page


def _overview_local_button(page: str, platform: str, ua_platform: str | None = None) -> dict:
    """Run the served page's own Models & Providers overview on a browser reporting ``platform``.

    ``platform`` is navigator.platform; ``ua_platform``, when given, is navigator.userAgentData.platform
    (WebView2 and Chromium report it; it is read first). Returns the overview's first button text.
    """
    scripts = "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", page, re.DOTALL))
    source = "\n".join([
        slice_source(scripts, "const el = (tag, cls, text) =>", "\n"),
        slice_source(scripts, "function thisComputerName() {", "/* A local model's own tag"),
    ])
    nav = {"platform": platform}
    if ua_platform is not None:
        nav["userAgentData"] = {"platform": ua_platform}
    result = run_node(DOM + r"""
const T = (key, fallback) => fallback;
const state = { onlyRow: '' };
Object.defineProperty(globalThis, 'navigator', { value: """ + json.dumps(nav) + r""", configurable: true });
""" + source + r"""
const stack = el('div', 'stack');
widgetModelsOverview(stack);
const all = (n) => [n, ...(n.children || []).flatMap(all)];
const buttons = all(stack).filter((n) => n.tagName === 'BUTTON');
out({ first: encodeURIComponent(buttons.length ? buttons[0].textContent : '') });
""")
    assert result["errors"] == [], result["errors"]
    return {"first": unquote(result["first"])}


@pytest.mark.parametrize(
    ("platform", "ua_platform"),
    [("Win32", None), ("Win32", "Windows"), ("Linux x86_64", None), ("", None)],
)
def test_the_local_button_says_this_computer_off_a_mac(monkeypatch, platform, ua_platform) -> None:
    page = _served_settings(monkeypatch, "win32")
    assert _overview_local_button(page, platform, ua_platform)["first"] == "This computer"


def test_the_local_button_says_this_mac_only_on_a_mac(monkeypatch) -> None:
    page = _served_settings(monkeypatch, "darwin")
    assert _overview_local_button(page, "MacIntel")["first"] == "This Mac"
    assert _overview_local_button(page, "MacIntel", "macOS")["first"] == "This Mac"
