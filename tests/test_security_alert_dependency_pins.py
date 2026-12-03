"""Keep patched dependency floors in frozen installs and bootstrap paths."""

from __future__ import annotations

from importlib import metadata
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("package", "patched"), [("pypdf", "6.21.2"), ("setuptools", "84.1.0")])
def test_frozen_dependencies_meet_the_advisory_patch_floor(package, patched):
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    versions = [entry["version"] for entry in lock["package"] if entry["name"] == package]
    assert versions, f"{package} is missing from the frozen dependency graph"
    assert all(Version(version) >= Version(patched) for version in versions)


def test_pdf_decoder_installed_for_the_reader_is_patched():
    assert Version(metadata.version("pypdf")) >= Version("6.21.2")


def test_build_and_bootstrap_paths_cannot_select_vulnerable_setuptools():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    declarations = [
        Requirement(value)
        for values in (project["build-system"]["requires"], project["tool"]["uv"]["constraint-dependencies"])
        for value in values
        if Requirement(value).name == "setuptools"
    ]
    assert len(declarations) == 2
    for requirement in declarations:
        assert "84.1.0" in requirement.specifier
        assert "84.0.0" not in requirement.specifier
    for filename in (
        "installer/install_vool.sh",
        "installer/install_vool.bat",
    ):
        source = (ROOT / filename).read_text()
        assert '"setuptools>=84.1.0"' in source, filename
    # Windows: the bundle build bootstraps setuptools from its hash-pinned build requirements file, and that
    # pin may not fall below the patched release.
    build = (ROOT / "installer/bundle/build_bundle.ps1").read_text()
    assert '"setuptools>=84.1.0"' in build or (
        'Join-Path $PSScriptRoot "requirements-windows-build.txt"' in build
        and "--require-hashes --only-binary=:all: --no-deps `\n    -r $BuildRequirements" in build
    ), "installer/bundle/build_bundle.ps1"
    pins = [
        Requirement(line.split("\\")[0].strip())
        for line in (ROOT / "installer/bundle/requirements-windows-build.txt").read_text().splitlines()
        if line.strip() and not line.lstrip().startswith(("#", "--hash"))
    ]
    setuptools_pins = [pin for pin in pins if pin.name == "setuptools"]
    assert len(setuptools_pins) == 1, setuptools_pins
    (pin,) = setuptools_pins
    assert [spec.operator for spec in pin.specifier] == ["=="], pin
    assert Version(next(iter(pin.specifier)).version) >= Version("84.1.0"), pin
