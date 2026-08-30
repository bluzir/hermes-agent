"""Regression tests for credential policy wiring in all sandbox callers."""

import ast
from pathlib import Path

import pytest


POLICY_KEYS = {
    "credential_mount_policy",
    "credential_mount_allowlist",
    "cache_mount_policy",
}


@pytest.mark.parametrize(
    "relative_path",
    [
        "tools/terminal_tool.py",
        "tools/file_tools.py",
        "tools/code_execution_tool.py",
    ],
)
def test_every_container_config_builder_propagates_credential_policy(relative_path):
    """Every tool-owned container config carries the same security boundary."""
    root = Path(__file__).resolve().parents[2]
    tree = ast.parse((root / relative_path).read_text(encoding="utf-8"))
    container_configs = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        keys = {
            key.value
            for key in node.keys
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }
        if {"container_cpu", "docker_volumes"}.issubset(keys):
            container_configs.append(keys)

    assert container_configs, f"no container config builder found in {relative_path}"
    for keys in container_configs:
        assert POLICY_KEYS <= keys
