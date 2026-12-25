"""Дублирующий pytest-страж уникальных структурных правил (без дублей ruff/ast-grep)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def test_structure_rules_clean() -> None:
    root = Path(__file__).resolve().parents[1]
    script = root / "scripts/check_structure.py"
    spec = importlib.util.spec_from_file_location("check_structure", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    limits = mod.load_limits(root / "config/structure.yaml")
    assert mod.check_tree(root / "src", limits) == []
    assert mod.check_tree(root / "scripts", limits) == []
