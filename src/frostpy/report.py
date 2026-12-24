"""Output formats: text for people, json for tooling, sarif for code scanning,
github for annotations in a pull request.

A finding is one denial or one taint flow. SARIF fingerprints are stable
across line shifts so a moved finding is not a new one.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO
from urllib.parse import quote

from . import __version__
from .capabilities import FAMILY_SUMMARY, TRIGGERS

DOCS = "https://github.com/keithadler/frostpy/blob/main/docs/CAPABILITIES.md"


@dataclass(frozen=True)
class Finding:
    """A denial or a taint flow, ready to be printed in any format."""

    kind: str  # "denied" | "taint"
    code: str  # capability code, or "taint"
    file: str
    line: int
    column: int
    message: str
    expression: str
    #: The path relative to the policy, so a fingerprint is the same on every
    #: machine and from every directory.
    identity: str = ""
    end_line: int = 0
    #: Set when `expression` was shortened: identifies all of it.
    digest: str = ""
    path: Path | None = None

    @property
    def rule_id(self) -> str:
        return f"frostpy/{self.code}"

    @property
    def fingerprint(self) -> str:
        """Stable across line moves: file + rule + the expression itself."""
        raw = f"{self.identity or self.file}\0{self.code}\0{self.expression}{self.digest}"
        return hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _summary(findings: list[Finding], files: int) -> str:
    denied = sum(1 for f in findings if f.kind == "denied")
    flows = len(findings) - denied
    return f"{files} files, {denied} denied" + (f", {flows} taint flows" if flows else "")


def text(findings: list[Finding], files: int, out: TextIO, errors: Sequence[str] = ()) -> None:
    for f in findings:
        print(f"{f.file}:{f.line}:{f.column}: {f.message}: {f.expression}", file=out)
    print(f"\n{_summary(findings, files)}", file=out)


def as_json(findings: list[Finding], files: int, out: TextIO, errors: Sequence[str] = ()) -> None:
    payload = {
        "version": __version__,
        "files": files,
        "errors": list(errors),
        "findings": [
            {
                "kind": f.kind,
                "rule": f.rule_id,
                "file": f.file,
                "line": f.line,
                "column": f.column,
                "message": f.message,
                "expression": f.expression,
                "fingerprint": f.fingerprint,
            }
            for f in findings
        ],
    }
    json.dump(payload, out, indent=2)
    print("", file=out)


def _uri(file: str) -> str:
    """A SARIF location: relative with forward slashes, or a file: URI."""
    path = Path(file)
    return path.as_uri() if path.is_absolute() else quote(path.as_posix())


def _describe(f: Finding) -> str:
    if f.kind == "taint":
        return "Untrusted input reaches a call that will execute, load or trust it."
    family = FAMILY_SUMMARY[f.code.partition(".")[0]]
    return f"The policy does not grant {f.code}. This family {family}. Fires on: {TRIGGERS[f.code]}."


def sarif(findings: list[Finding], files: int, out: TextIO, errors: Sequence[str] = ()) -> None:
    rules: dict[str, dict[str, object]] = {}
    results = []
    for f in findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "shortDescription": {"text": f.code},
                "fullDescription": {"text": _describe(f)},
                "helpUri": DOCS,
                "defaultConfiguration": {"level": "error" if f.kind == "taint" else "warning"},
            },
        )
        results.append(
            {
                "ruleId": f.rule_id,
                "level": "error" if f.kind == "taint" else "warning",
                "message": {"text": f"{f.message}: {f.expression}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _uri(f.file)},
                            "region": {
                                "startLine": max(f.line, 1),
                                "startColumn": max(f.column + 1, 1),
                                "endLine": max(f.end_line, f.line, 1),
                            },
                        }
                    }
                ],
                "partialFingerprints": {"frostpy/v1": f.fingerprint},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "frostpy",
                        "version": __version__,
                        "informationUri": "https://github.com/keithadler/frostpy",
                        "rules": list(rules.values()),
                    }
                },
                # An analysis that could not read a file is not a clean one.
                "invocations": [
                    {
                        "executionSuccessful": not errors,
                        "toolExecutionNotifications": [
                            {"level": "error", "message": {"text": message}} for message in errors
                        ],
                    }
                ],
                "columnKind": "unicodeCodePoints",
                "results": results,
            }
        ],
    }
    json.dump(doc, out, indent=2)
    print("", file=out)


def _escape(text: str, value: bool = False) -> str:
    """Workflow-command escaping, so a file name cannot add a command."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if value else text


def github(findings: list[Finding], files: int, out: TextIO, errors: Sequence[str] = ()) -> None:
    """Workflow commands: annotations on the pull request diff."""
    for f in findings:
        level = "error" if f.kind == "taint" else "warning"
        print(
            f"::{level} file={_escape(f.file, value=True)},line={max(f.line, 1)},col={max(f.column + 1, 1)},"
            f"title={_escape(f'frostpy {f.code}', value=True)}::{_escape(f'{f.message}: {f.expression}')}",
            file=out,
        )
    for message in errors:
        print(f"::error title=frostpy::{_escape(message)}", file=out)
    print(_summary(findings, files), file=out)


FORMATS: dict[str, Callable[[list[Finding], int, TextIO, Sequence[str]], None]] = {
    "text": text,
    "json": as_json,
    "sarif": sarif,
    "github": github,
}


def emit(fmt: str, findings: list[Finding], files: int, out: TextIO, errors: Sequence[str] = ()) -> None:
    FORMATS[fmt](findings, files, out, errors)
