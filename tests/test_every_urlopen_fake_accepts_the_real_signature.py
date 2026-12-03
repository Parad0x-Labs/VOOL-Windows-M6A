"""Every test fake that stands in for `urllib.request.urlopen` accepts what the real one accepts.

On Windows the outbound door (`core/remote_fetch_policy.py` `_open_enforced`) hands `urlopen` a
``context=`` (the system roots plus the shipped CA bundle; R21). The real `urlopen` takes it. Fakes
written as ``def fake(request, timeout=None)`` did not, so 0.7.5's Windows suite raised
``TypeError: fake_urlopen() got an unexpected keyword argument 'context'`` in rows that never
touched TLS. Changing the product to call fakes differently would also drop the CA bundle for any
real wrapper of `urlopen` (this suite's own `guarded_urlopen` in conftest is one), so the fakes
take the real signature instead.

This reads every test file and checks each ``setattr(<module>, "urlopen", <fake>)``, each
``mock.patch.object(<module>, "urlopen", ...)`` and each ``mock.patch("<path>.urlopen", ...)`` that
passes a fake or a ``side_effect`` function (a ``return_value`` or an exception answers any call): a lambda or a
function defined in the same file (or imported from another test module) must accept ``context`` or
``**kwargs``; a factory is checked through the function it returns; a `unittest.mock` object accepts anything. A fake
this check cannot read fails, so it is looked at rather than skipped.
"""
from __future__ import annotations

import ast
import functools
from pathlib import Path

_TESTS = Path(__file__).resolve().parent
_MOCK_FACTORIES = {"Mock", "MagicMock", "AsyncMock", "NonCallableMock", "create_autospec", "PropertyMock"}


def _accepts_context(args: ast.arguments) -> bool:
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    return args.kwarg is not None or "context" in names


def _call_name(node: ast.AST) -> str:
    func = node.func if isinstance(node, ast.Call) else node
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _returned_functions(factory: ast.FunctionDef) -> list[ast.AST]:
    local = {n.name: n for n in ast.walk(factory) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not factory}
    found: list[ast.AST] = []
    for node in ast.walk(factory):
        if isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Lambda):
                found.append(node.value)
            elif isinstance(node.value, ast.Name) and node.value.id in local:
                found.append(local[node.value.id])
    return found


def _verdict(fake: ast.AST, defs: dict[str, list[ast.AST]], assigned: dict[str, list[ast.AST]]) -> str | None:
    """None when the fake accepts ``context``; otherwise why not."""
    if isinstance(fake, ast.Lambda):
        return None if _accepts_context(fake.args) else "lambda without context/**kwargs"
    if isinstance(fake, ast.Call):
        name = _call_name(fake)
        if name in _MOCK_FACTORIES:
            return None
        factories = [d for d in defs.get(name, []) if isinstance(d, ast.FunctionDef)]
        returned = [r for d in factories for r in _returned_functions(d)]
        if not returned:
            return f"cannot read factory {name!r}"
        bad = [r for r in returned if not _accepts_context(r.args)]
        return None if not bad else f"factory {name!r} returns a function without context/**kwargs"
    if isinstance(fake, ast.Name):
        if fake.id in defs:
            bad = [d for d in defs[fake.id] if not _accepts_context(d.args)]
            return None if not bad else f"{fake.id}() has no context/**kwargs"
        values = assigned.get(fake.id, [])
        if values and all(isinstance(v, ast.Call) and _call_name(v) in _MOCK_FACTORIES for v in values):
            return None
        return f"cannot read {fake.id!r}"
    return f"cannot read {ast.unparse(fake)[:60]!r}"


def _is_urlopen(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "urlopen"


def _is_plain_value(node: ast.AST) -> bool:
    """An exception or exception instance given as side_effect is raised for any call shape."""
    if isinstance(node, ast.Call) and _call_name(node).endswith(("Error", "Exception")):
        return True
    return isinstance(node, (ast.Name, ast.Attribute)) and _call_name(node).endswith(("Error", "Exception"))


@functools.lru_cache(maxsize=1)
def _urlopen_fakes() -> tuple[tuple[str, str | None], ...]:
    rows: list[tuple[str, str | None]] = []
    for path in sorted(_TESTS.rglob("test*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        defs: dict[str, list[ast.AST]] = {}
        assigned: dict[str, list[ast.AST]] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("tests."):
                # A helper imported from another test module is read there.
                source = _TESTS.parent.joinpath(*node.module.split(".")).with_suffix(".py")
                if source.is_file():
                    imported = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
                    wanted = {alias.name: alias.asname or alias.name for alias in node.names}
                    for helper in imported.body:
                        if isinstance(helper, (ast.FunctionDef, ast.AsyncFunctionDef)) and helper.name in wanted:
                            defs.setdefault(wanted[helper.name], []).append(helper)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, []).append(node.value)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            where = f"{path.relative_to(_TESTS.parent).as_posix()}:{node.lineno}"
            name = _call_name(node)
            side_effect = next((k.value for k in node.keywords if k.arg == "side_effect"), None)
            if name in {"setattr", "object"} and len(node.args) >= 2 and _is_urlopen(node.args[1]):
                # setattr(module, "urlopen", fake) and mock.patch.object(module, "urlopen", fake | side_effect=fake)
                fake = node.args[2] if len(node.args) >= 3 else side_effect
                if fake is not None and not _is_plain_value(fake):
                    rows.append((where, _verdict(fake, defs, assigned)))
            elif name == "patch" and node.args and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).endswith(".urlopen"):
                # mock.patch("pkg.urlopen", fake | side_effect=fake); return_value= replies to any call shape
                fake = node.args[1] if len(node.args) >= 2 else side_effect
                if fake is not None and not _is_plain_value(fake):
                    rows.append((where, _verdict(fake, defs, assigned)))
    return tuple(rows)


def test_the_scan_finds_the_fakes_it_is_about() -> None:
    # A scan that silently found nothing would pass the check below for the wrong reason.
    places = {where.split(":", 1)[0] for where, _ in _urlopen_fakes()}
    assert "tests/test_every_remote_fetch_names_its_address.py" in places
    assert "tests/test_media_tools.py" in places
    assert len(places) >= 20


def test_every_urlopen_fake_accepts_the_context_the_door_passes() -> None:
    bad = [f"{where}: {why}" for where, why in _urlopen_fakes() if why]
    assert not bad, "urlopen fakes that reject `context=` (give them **_kwargs):\n" + "\n".join(bad)
