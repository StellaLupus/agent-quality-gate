# /// script
# requires-python = ">=3.11"
# dependencies = ["omegaconf>=2.3", "fire>=0.7"]
# ///
"""Уникальные структурные метрики (SLOC, папки, докстринги, Data Clumps, дубли, константы)."""

from __future__ import annotations

import ast
import sys
import tokenize
from collections import Counter
from dataclasses import dataclass
from io import StringIO
from itertools import combinations
from pathlib import Path
from typing import cast

import fire  # type: ignore[import-untyped]
from omegaconf import OmegaConf


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_sloc: int = 200
    max_file_imports: int = 15
    max_files_per_dir: int = 7
    max_dir_depth: int = 3
    max_docstring_lines: int = 3
    max_comment_ratio: float = 0.20
    max_class_attrs: int = 9
    max_repeated_param_pair: int = 2
    min_duplicate_stmts: int = 3
    ban_single_use_constants: bool = True
    ignore_constants: tuple[str, ...] = ("SCHEMA", "VERSION")


def load_limits(path: Path) -> Limits:
    merged = OmegaConf.merge(OmegaConf.structured(Limits), OmegaConf.load(path))
    return cast(Limits, OmegaConf.to_object(merged))


def is_named(expr: ast.expr, name: str) -> bool:
    return (isinstance(expr, ast.Name) and expr.id == name) or (
        isinstance(expr, ast.Attribute) and expr.attr == name
    )


def file_metrics(path: Path, text: str, tree: ast.AST, lim: Limits) -> list[str]:
    skip = {tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER}
    toks = list(tokenize.generate_tokens(StringIO(text).readline))
    sloc = len({t.start[0] for t in toks if t.type not in skip and t.type != tokenize.COMMENT})
    comm = len({t.start[0] for t in toks if t.type == tokenize.COMMENT})
    mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module or "." for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    issues: list[str] = []
    if lim.max_file_sloc > 0 and sloc > lim.max_file_sloc:
        issues.append(f"{path}: {sloc} SLOC > {lim.max_file_sloc}")
    if lim.max_file_imports > 0 and len(mods) > lim.max_file_imports:
        issues.append(f"{path}: {len(mods)} импортов > {lim.max_file_imports}")
    ratio = comm / max(sloc + comm, 1)
    if lim.max_comment_ratio > 0 and sloc >= 20 and ratio > lim.max_comment_ratio:
        issues.append(f"{path}: комменты {ratio:.0%} > {lim.max_comment_ratio:.0%}")
    return issues


def check_docstrings(path: Path, tree: ast.AST, max_lines: int) -> list[str]:
    if max_lines <= 0:
        return []
    targets = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    issues: list[str] = []
    for node in (n for n in ast.walk(tree) if isinstance(n, targets)):
        doc = ast.get_docstring(node, clean=False)
        count = 0 if doc is None else sum(bool(line.strip()) for line in doc.splitlines())
        if count > max_lines:
            issues.append(f"{path}:{getattr(node, 'lineno', 1)}: docstring ({count} > {max_lines})")
    return issues


def class_attrs(node: ast.ClassDef) -> int:
    decs = (d.func if isinstance(d, ast.Call) else d for d in node.decorator_list)
    if any(is_named(d, "dataclass") for d in decs):
        return 0
    total = sum(len(i.targets) for i in node.body if isinstance(i, ast.Assign))
    for item in (i for i in node.body if isinstance(i, ast.AnnAssign)):
        ann = item.annotation
        ann = ann.value if isinstance(ann, ast.Subscript) else ann
        total += 0 if is_named(ann, "ClassVar") else 1
    return total


def check_classes(path: Path, tree: ast.AST, lim: Limits) -> list[str]:
    issues: list[str] = []
    for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
        if lim.max_class_attrs > 0 and (n_attrs := class_attrs(cls)) > lim.max_class_attrs:
            issues.append(f"{path}:{cls.lineno}: {cls.name}: {n_attrs} > {lim.max_class_attrs}")
        pairs: Counter[tuple[str, str]] = Counter()
        for fn in (f for f in cls.body if isinstance(f, ast.FunctionDef) and f.name != "__init__"):
            names = sorted({a.arg for a in fn.args.args[1:] + fn.args.kwonlyargs})
            pairs.update(combinations(names, 2))
        if lim.max_repeated_param_pair > 0:
            issues.extend(
                f"{path}:{cls.lineno}: {cls.name}: пара {p} в {c} методах"
                for p, c in pairs.items()
                if c > lim.max_repeated_param_pair
            )
    return issues


def check_duplicates(path: Path, tree: ast.AST, size: int) -> list[str]:
    if size <= 0:
        return []
    seen: dict[tuple[str, ...], int] = {}
    reported: set[tuple[str, ...]] = set()
    issues: list[str] = []
    for node in ast.walk(tree):
        body = None if isinstance(node, (ast.ClassDef, ast.Module)) else getattr(node, "body", None)
        if not isinstance(body, list) or len(body) < size:
            continue
        dumps = [ast.dump(s, include_attributes=False) for s in body]
        for i in range(len(body) - size + 1):
            win, line = tuple(dumps[i : i + size]), getattr(body[i], "lineno", 1)
            if win in seen and win not in reported:
                reported.add(win)
                issues.append(f"{path}:{line}: дубль {size} операторов (строка {seen[win]})")
            seen.setdefault(win, line)
    return issues


def check_constants(path: Path, tree: ast.AST, lim: Limits, imported: set[str]) -> list[str]:
    if not lim.ban_single_use_constants or not isinstance(tree, ast.Module):
        return []
    skipped = set(lim.ignore_constants) | imported | {"__all__"}
    for n in tree.body:
        if (
            isinstance(n, ast.Assign)
            and isinstance(n.value, (ast.List, ast.Tuple))
            and any(is_named(t, "__all__") for t in n.targets)
        ):
            skipped |= {
                e.value
                for e in n.value.elts
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
            }
    loads = Counter(
        n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    )
    return [
        f"{path}:{n.lineno}: одноразовая константа {n.targets[0].id} в корне"
        for n in tree.body
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id.isupper()
        and n.targets[0].id not in skipped
        and isinstance(n.value, (ast.Constant, ast.Tuple, ast.List))
        and loads[n.targets[0].id] <= 1
    ]


def collect_imported(root: Path) -> set[str]:
    base = root.parent if root.is_file() else root
    names: set[str] = set()
    for p in (f for f in base.rglob("*.py") if "__pycache__" not in f.parts):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        names |= {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
        attrs = {
            n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr.isupper()
        }
        names |= attrs
    return names


def check_file(path: Path, lim: Limits, imported: set[str]) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return []
    tree = ast.parse(text, filename=str(path))
    return [
        *file_metrics(path, text, tree, lim),
        *check_docstrings(path, tree, lim.max_docstring_lines),
        *check_classes(path, tree, lim),
        *check_duplicates(path, tree, lim.min_duplicate_stmts),
        *check_constants(path, tree, lim, imported),
    ]


def check_tree(root: Path, lim: Limits) -> list[str]:
    imported = collect_imported(root)
    if root.is_file():
        return check_file(root, lim, imported)
    issues: list[str] = []
    dirs = sorted(d for d in [root, *root.rglob("*")] if d.is_dir() and d.name != "__pycache__")
    for d in dirs:
        depth = len(d.relative_to(root).parts)
        if lim.max_dir_depth > 0 and depth > lim.max_dir_depth:
            issues.append(f"{d}: глубина {depth} > {lim.max_dir_depth}")
        files = sorted(f for f in d.iterdir() if f.suffix == ".py" and f.name != "__init__.py")
        if lim.max_files_per_dir > 0 and len(files) > lim.max_files_per_dir:
            issues.append(f"{d}: {len(files)} файлов > {lim.max_files_per_dir}")
        issues.extend(i for f in files for i in check_file(f, lim, imported))
    return issues


def check(target: str | Path, config: str | Path = "config/structure.yaml") -> None:
    issues = check_tree(Path(target), load_limits(Path(config)))
    for issue in issues:
        sys.stdout.write(issue + "\n")
    if issues:
        raise SystemExit(1)


if __name__ == "__main__":
    fire.Fire(check)
