"""Whole-project analysis: follow a helper into the file that defines it.

Per-file taint stops at the import. Real projects put `run_command` in
`utils.py` and call it from `views.py`, so a per-file analysis misses the
flow that matters. This runs two passes: summarise every function in every
file, then re-analyse each file knowing what the functions it imports do.

Resolution is deliberately literal. `from .utils import run` in `pkg/views.py`
is `pkg/utils.py`; `from pkg.utils import run` is the same file if `pkg` is in
the tree. Anything that cannot be resolved to a file in the project is left
alone rather than guessed at, so a third-party `run` is never confused with a
local one.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .extract import Extractor
from .taint import Flow, _functions, _returns_taint, _sink_params, taint


@dataclass
class ModuleSummary:
    """What the functions in one module do with their arguments."""

    module: str
    file: Path
    sinks: dict[str, dict[int, str]] = field(default_factory=dict)
    returns: dict[str, str] = field(default_factory=dict)
    #: (local name, level, module, original name) for each from-import
    imports: list[tuple[str, int, str, str]] = field(default_factory=list)


def module_name(root: Path, file: Path) -> str:
    """`pkg/sub/mod.py` under `root` -> `pkg.sub.mod`; `__init__.py` -> `pkg.sub`."""
    relative = file.relative_to(root).with_suffix("")
    parts = list(relative.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def resolve(importer: str, level: int, module: str, available: set[str]) -> str | None:
    """Which module does this from-import name, if it is one of ours?

    `level` is the number of leading dots. Level 0 is absolute, so it only
    resolves if the project actually contains that module.
    """
    if level == 0:
        return module if module in available else None
    # A relative import counts dots up from the importing module's package.
    package = importer.split(".")
    # Inside `pkg.views`, `from . import x` means `pkg`; the module's own name
    # is not part of the package, so drop it first.
    package = package[:-1] if package else []
    if level > 1:
        package = package[: -(level - 1)] if level - 1 <= len(package) else []
    target = ".".join([*package, module]) if module else ".".join(package)
    return target if target in available else None


def summarize(root: Path, files: list[Path]) -> dict[str, ModuleSummary]:
    """First pass: what does every function in every file do with its arguments?"""
    summaries: dict[str, ModuleSummary] = {}
    for file in files:
        try:
            source = file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(file))
        except (OSError, UnicodeDecodeError, SyntaxError, RecursionError):
            continue
        extractor = Extractor(str(file), source)
        extractor.visit(tree)
        name = module_name(root, file)
        summary = ModuleSummary(module=name, file=file, imports=list(extractor.local_imports))
        for function_name, node in _functions(tree).items():
            if params := _sink_params(node, str(file), source, extractor.modules, extractor.from_imports):
                summary.sinks[function_name] = params
            if label := _returns_taint(node, str(file), source, extractor.modules, extractor.from_imports):
                summary.returns[function_name] = label
        summaries[name] = summary
    return summaries


def analyze(root: Path, files: list[Path]) -> list[Flow]:
    """Both passes. Returns every flow, including ones that cross a file."""
    summaries = summarize(root, files)
    available = set(summaries)
    flows: list[Flow] = []
    for summary in summaries.values():
        imported_sinks: dict[str, dict[int, str]] = {}
        imported_returns: dict[str, str] = {}
        for local, level, module, original in summary.imports:
            target = resolve(summary.module, level, module, available)
            if target is None or target == summary.module:
                continue
            other = summaries[target]
            if original in other.sinks:
                imported_sinks[local] = other.sinks[original]
            if original in other.returns:
                imported_returns[local] = other.returns[original]
        try:
            source = summary.file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        try:
            flows.extend(taint(str(summary.file), source, imported_sinks, imported_returns))
        except (SyntaxError, RecursionError):
            continue
    return flows
