"""Windows: VOOL never reads a pywebview window's handle before pywebview has made it.

Steve, 0.7.5 final5 (63b29e79): on the desktop after the C14 restart and on the VM's normal start,
the window host logged "runtime ready" and then never "main window shown", until the supervisor
started it again 91 s later. The title-bar thread (windows_chrome.style_native_window ->
pet_native_windows.hwnd_for) polled ``window.native.Handle``. pywebview sets ``native`` before the
form's own thread first reads its handle, and a read from another thread in that gap makes WinForms
create the window on that thread, with no message loop, so it never shows. hwnd_for now waits for
pywebview's ``events.before_show`` (set after the form made its handle) before any read.
"""
from __future__ import annotations

import threading
import time

from installer.bundle import windows_chrome
from installer.bundle.pet_native_windows import hwnd_for

HWND = 4242


class _Handle:
    def ToInt64(self) -> int:   # the .NET name
        return HWND


class _RacyForm:
    """A WinForms form whose handle may only be read once pywebview has made it on its own thread."""

    def __init__(self, before_show: threading.Event) -> None:
        self._before_show = before_show
        self.reads_before_show = 0
        self.reads = 0

    @property
    def Handle(self) -> _Handle:   # the .NET name
        self.reads += 1
        if not self._before_show.is_set():
            self.reads_before_show += 1   # on WinForms this read would make the window on the caller's thread
        return _Handle()


class _Events:
    def __init__(self) -> None:
        self.before_show = threading.Event()


class _Window:
    def __init__(self) -> None:
        self.events = _Events()
        self.native = _RacyForm(self.events.before_show)


def test_the_handle_is_never_read_before_pywebview_sets_before_show() -> None:
    window = _Window()   # native is already set, as pywebview sets it before the form's own handle read
    found: list[int | None] = []
    reader = threading.Thread(target=lambda: found.append(hwnd_for(window, 5.0)), daemon=True)
    reader.start()
    time.sleep(0.3)   # the old code read the handle every 20 ms through this whole gap
    assert window.native.reads == 0
    window.events.before_show.set()
    reader.join(5)
    assert found == [HWND]
    assert window.native.reads_before_show == 0


def test_the_title_bar_thread_never_reads_the_handle_before_before_show() -> None:
    window = _Window()
    started = set(threading.enumerate())
    assert windows_chrome.style_native_window(window, platform="win32", wait=5.0) is True
    chrome = [t for t in threading.enumerate() if t not in started and t.name == "vool-window-chrome"]
    assert len(chrome) == 1
    time.sleep(0.3)
    assert window.native.reads == 0
    window.events.before_show.set()
    chrome[0].join(5)
    assert not chrome[0].is_alive()
    assert window.native.reads_before_show == 0


def test_when_before_show_never_comes_the_title_bar_thread_gives_up_quietly() -> None:
    window = _Window()
    started = time.monotonic()
    assert hwnd_for(window, 0.3) is None
    assert time.monotonic() - started < 3.0
    assert window.native.reads == 0

    before = set(threading.enumerate())
    assert windows_chrome.style_native_window(window, platform="win32", wait=0.3) is True   # never raises
    chrome = [t for t in threading.enumerate() if t not in before and t.name == "vool-window-chrome"]
    for thread in chrome:
        thread.join(5)
        assert not thread.is_alive()
    assert window.native.reads == 0   # the form is left to pywebview's own thread, which still shows it


def test_a_zero_wait_asks_without_reading_until_the_form_is_made() -> None:
    window = _Window()
    assert hwnd_for(window, 0.0) is None   # the pet's `available` check before the form exists
    assert window.native.reads == 0
    window.events.before_show.set()
    assert hwnd_for(window, 0.0) == HWND
    assert window.native.reads_before_show == 0
