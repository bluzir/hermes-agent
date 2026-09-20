"""Regression tests for credential policy wiring in all sandbox callers."""

import ast
from pathlib import Path


POLICY_KEYS = {
    "credential_mount_policy",
    "credential_mount_allowlist",
    "cache_mount_policy",
}


def _dict_literal_keys(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            yield {
                key.value
                for key in node.keys
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            }


def test_terminal_env_config_propagates_credential_policy():
    """The terminal env config dict carries the credential/cache boundary."""
    root = Path(__file__).resolve().parents[2]
    tree = ast.parse((root / "tools/terminal_tool.py").read_text(encoding="utf-8"))
    configs = [
        keys for keys in _dict_literal_keys(tree)
        if {"container_cpu", "docker_volumes"} <= keys
    ]
    assert configs, "no container config builder found in tools/terminal_tool.py"
    for keys in configs:
        assert POLICY_KEYS <= keys


def test_shared_container_shapers_propagate_credential_policy():
    """file_tools/execute_code build their container config through the shared
    shaper tables in tools/terminal_tool_backends.py, so the security boundary
    must be declared there."""
    root = Path(__file__).resolve().parents[2]
    tree = ast.parse((root / "tools/terminal_tool_backends.py").read_text(encoding="utf-8"))
    tuple_keys = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Tuple) and node.elts:
            first = node.elts[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                tuple_keys.add(first.value)
    assert POLICY_KEYS <= tuple_keys, (
        "shared container shapers must carry credential/cache mount policy: "
        f"missing {sorted(POLICY_KEYS - tuple_keys)}"
    )
