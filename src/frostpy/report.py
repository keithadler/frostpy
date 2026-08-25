"""Output formats: text for people, json for tooling, sarif for code scanning,
github for annotations in a pull request.

A finding is one denial or one taint flow. SARIF fingerprints are stable
across line shifts so a moved finding is not a new one.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from . import __version__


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

    @property
    def rule_id(self) -> str:
        return f"frostpy/{self.code}"

    @property
    def fingerprint(self) -> str:
        """Stable across line moves: file + rule + the expression itself."""
        raw = f"{self.file}\0{self.code}\0{self.expression}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def key(self) -> str:
        """Baseline key: what makes this finding 'the same finding' later."""
        return self.fingerprint


def text(findings: list[Finding], files: int, out) -> None:
    for f in findings:
        print(f"{f.file}:{f.line}:{f.column}: {f.message}: {f.expression}", file=out)
    denied = sum(1 for f in findings if f.kind == "denied")
    flows = sum(1 for f in findings if f.kind == "taint")
    tail = f"\n{files} files, {denied} denied"
    if flows:
        tail += f", {flows} taint flows"
    print(tail, file=out)


def as_json(findings: list[Finding], files: int, out) -> None:
    payload = {
        "version": __version__,
        "files": files,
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


def sarif(findings: list[Finding], files: int, out) -> None:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "shortDescription": {"text": f.code},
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
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(f.line, 1), "startColumn": max(f.column + 1, 1)},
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
                "results": results,
            }
        ],
    }
    json.dump(doc, out, indent=2)
    print("", file=out)


def github(findings: list[Finding], files: int, out) -> None:
    """Workflow commands: annotations on the pull request diff."""
    for f in findings:
        level = "error" if f.kind == "taint" else "warning"
        message = f"{f.message}: {f.expression}".replace("\n", " ")
        print(
            f"::{level} file={f.file},line={max(f.line, 1)},col={max(f.column + 1, 1)},"
            f"title=frostpy {f.code}::{message}",
            file=out,
        )


FORMATS = {"text": text, "json": as_json, "sarif": sarif, "github": github}


def emit(fmt: str, findings: list[Finding], files: int, out) -> None:
    FORMATS[fmt](findings, files, out)
