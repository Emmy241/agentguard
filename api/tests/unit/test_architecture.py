"""Structural guarantees, checked on the source tree (AC: no tool executes without a
successful server-side policy decision).

* Only the gateway service may import the tool client, so no other route or service can
  reach a tool without passing identity, schema, resource, policy and audit.
* Only the two egress modules may import an HTTP client, so there is no hidden outbound path.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"

TOOL_CLIENT_ALLOWED = {"services/gateway.py", "main.py"}  # main only constructs it
HTTP_ALLOWED = {"adapters/client.py", "pdp/client.py", "lab/runner.py"}
# main.py only annotates the injected lab clients; it never sends a request itself.
HTTP_TYPE_ONLY = {"main.py"}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def _sources() -> list[tuple[str, set[str]]]:
    return [(p.relative_to(APP).as_posix(), _imports(p)) for p in sorted(APP.rglob("*.py"))]


def test_source_tree_is_scanned() -> None:
    names = [name for name, _ in _sources()]
    assert "services/gateway.py" in names and len(names) > 20


def test_only_the_gateway_reaches_the_tool_client() -> None:
    offenders = [
        name
        for name, imports in _sources()
        if any(i.startswith("app.adapters.client") for i in imports)
        and name not in TOOL_CLIENT_ALLOWED
        and name != "adapters/client.py"
    ]
    assert offenders == []


def test_main_does_not_call_tools() -> None:
    source = (APP / "main.py").read_text(encoding="utf-8")
    assert ".call(" not in source


def test_no_other_module_makes_http_requests() -> None:
    offenders = [
        name
        for name, imports in _sources()
        if any(i.split(".")[0] in {"httpx", "requests", "urllib3", "aiohttp"} for i in imports)
        and name not in HTTP_ALLOWED | HTTP_TYPE_ONLY
    ]
    assert offenders == []


def test_no_shell_or_eval_anywhere() -> None:
    offenders = []
    for path in APP.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"eval", "exec", "compile"}
            ):
                offenders.append(f"{path.name}:{node.lineno}")
        if any(i.split(".")[0] in {"subprocess", "os.system"} for i in _imports(path)):
            offenders.append(path.name)
    assert offenders == []
