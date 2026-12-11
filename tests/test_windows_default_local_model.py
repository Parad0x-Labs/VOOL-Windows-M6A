"""The Windows edition's default local model is qwen3.5:4b, Mac 0.8's base tier and last-resort default.

Windows 0.8 follows Mac's qwen3.5 tiers (Jesse, 9 Dec): Mac 0.8's installer falls back to
LAST_RESORT_LOCAL_MODEL=qwen3.5:4b (core.install_recommendations), so the Windows fixed fallbacks do too.

qwen2.5:7b fails the local-model certification (degraded, docs/APPLE_CAPABILITY_MATRIX.md; on a
clean Windows VM the result_continuation stage reported missing_tool_calls), so a Windows install that defaulted to it launched but refused
to write any answer. The bundle manifest written by build_bundle.ps1 is the model source for the
installed app (core/bundle_manifest.py), and the script installer and launchers fall back to a
fixed tag when nothing else names one. Every one of those Windows defaults must be the certified
author, and must agree with the macOS/Linux installer's own fallback.
"""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CERTIFIED_AUTHOR = "qwen3.5:4b"


def _read(relative: str) -> str:
    return (PROJECT_ROOT / relative).read_text(encoding="utf-8")


def test_bundle_build_defaults_the_manifest_model_to_the_certified_author() -> None:
    script = _read("installer/bundle/build_bundle.ps1")
    defaults = re.findall(r'\[string\]\$Model\s*=\s*"([^"]+)"', script)
    assert defaults == [CERTIFIED_AUTHOR]
    # The manifest's selected_model is the parameter, so the default reaches the installed app.
    assert re.search(r"^\s*selected_model\s*=\s*\$Model\s*$", script, re.MULTILINE)


def test_windows_script_installer_falls_back_to_the_certified_author() -> None:
    script = _read("installer/install_vool.bat")
    fallbacks = re.findall(r'if "%MODEL_TAG%"=="" set "MODEL_TAG=([^"]+)"', script)
    assert fallbacks == [CERTIFIED_AUTHOR]


def test_windows_launchers_fall_back_to_the_certified_author() -> None:
    for launcher in ("Start_VOOL.bat", "Talk_To_VOOL.bat"):
        script = _read(launcher)
        fallbacks = re.findall(r'if "%VOOL_OLLAMA_MODEL%"=="" set "VOOL_OLLAMA_MODEL=([^"!%]+)"', script)
        assert fallbacks == [CERTIFIED_AUTHOR], launcher


def test_windows_fallback_matches_the_posix_installer_fallback() -> None:
    from core.install_recommendations import LAST_RESORT_LOCAL_MODEL

    script = _read("installer/install_vool.sh")
    assert f'LAST_RESORT_LOCAL_MODEL="{CERTIFIED_AUTHOR}"' in script
    assert '") 2>/dev/null || echo "${LAST_RESORT_LOCAL_MODEL}"' in script
    assert LAST_RESORT_LOCAL_MODEL == CERTIFIED_AUTHOR
