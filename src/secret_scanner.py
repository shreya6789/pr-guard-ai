"""Regex + Shannon entropy secret detection and redaction."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from pydantic import BaseModel

from .diff_parser import FileDiff

PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"),
    "anthropic_api_key": re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    "openai_api_key": re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}"),
    "slack_token": re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
    "stripe_live_key": re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    # Only the named group "secret" is redacted in the two patterns below.
    "url_password": re.compile(r"[a-z][a-z0-9+.\-]*://[^/\s:@'\"]*:(?P<secret>[^/\s@'\"]{3,})@"),
    "hardcoded_credential": re.compile(
        r"(?i)(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key)"
        r"[\w\-]*[\"']?\s*(?::\s*str\s*)?(?::=|=>|[:=])\s*[rbu]?([\"'])(?P<secret>(?:(?!\1).){6,})\1"
    ),
}
# Unquoted KEY=value / key: value, used for config files only (too noisy in code).
CONFIG_PATTERN = re.compile(
    r"(?i)^\s*(?:export\s+|ENV\s+|-\s+)?[\w.\-]*(?:password|passwd|secret|token|api[_\-]?key|"
    r"access[_\-]?key)[\w.\-]*\s*[:=]\s*(?P<secret>[^\s\"'#]{6,})\s*(?:#.*)?$"
)
CONFIG_FILE = re.compile(r"(?i)(?:\.env[\w.\-]*|\.ya?ml|\.ini|\.cfg|\.conf|\.properties|\.toml|Dockerfile)$")
PLACEHOLDER = re.compile(
    r"(?i)^(?:<.*>|\$\{.*|\{[A-Za-z_][\w.]*\}|\$[A-Z_]+|\*+|x{4,}|\.{3,}|change[_\-]?me|replace[_\-]?me|"
    r"your[_\-].*|example[_\-].*|none|null|true|false|\[REDACTED.*)$"
)
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
LOCKFILE = re.compile(
    r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Cargo\.lock|go\.sum)$"
)
ENTROPY_THRESHOLD = 4.0


class SecretFinding(BaseModel):
    """Safe to publish: never contains the secret itself."""
    type: str
    file: str
    line: int | None
    change: str  # "added", "removed" or "context"


@dataclass
class ScanResult:
    files: list[FileDiff]  # redacted copies
    findings: list[SecretFinding]  # secrets introduced by this change (gate the merge)
    values: set[str]  # raw secrets, kept in memory only, for scrubbing

    def scrub(self, text: str) -> str:
        for value in sorted(self.values, key=len, reverse=True):
            text = text.replace(value, "[REDACTED]")
        return text


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    total = len(value)
    return -sum(c / total * math.log2(c / total) for c in Counter(value).values())


def _looks_random(token: str) -> bool:
    if not (re.search(r"\d", token) and re.search(r"[A-Za-z]", token)):
        return False
    # Paths and slugs: many short word-like segments.
    parts = re.split(r"[/_\-]", token)
    if len(parts) >= 3 and all(len(p) < 12 for p in parts):
        return False
    return shannon_entropy(token) >= ENTROPY_THRESHOLD


def find_secrets(text: str, path: str = "") -> list[tuple[str, str]]:
    """Return (type, raw_value) pairs found in one line."""
    found: list[tuple[str, str]] = []

    def add(kind: str, value: str) -> None:
        # Skip values already covered by a more specific match.
        if not any(value in seen or seen in value for _, seen in found):
            found.append((kind, value))

    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.groupdict().get("secret") or match.group(0)
            if not PLACEHOLDER.match(value):
                add(kind, value)
    if CONFIG_FILE.search(path):
        match = CONFIG_PATTERN.match(text)
        if match and not PLACEHOLDER.match(match["secret"]):
            add("hardcoded_credential", match["secret"])
    if not LOCKFILE.search(path):
        for match in TOKEN.finditer(text):
            if _looks_random(match.group(0)):
                add("high_entropy_string", match.group(0))
    return found


def scan(files: list[FileDiff]) -> ScanResult:
    findings: list[SecretFinding] = []
    values: set[str] = set()
    labels = {"+": "added", "-": "removed", " ": "context"}

    def record(kind: str, path: str, number: int | None, change: str) -> None:
        findings.append(SecretFinding(type=kind, file=path, line=number, change=change))

    # Pass 1: detect. Every line is inspected, including removed and context lines.
    pem_lines: set[int] = set()
    for file in files:
        for hunk in file.hunks:
            values.update(v for _, v in find_secrets(hunk.header, file.path))
            # Old and new sides are tracked apart so a removed END cannot close an added block.
            in_pem = {"+": False, "-": False}
            reported = False  # one finding per key block
            for line in hunk.lines:
                sides = ("+", "-") if line.kind == " " else (line.kind,)
                begins = bool(PEM_BEGIN.search(line.text))
                if begins or any(in_pem[s] for s in sides):
                    pem_lines.add(id(line))
                    if begins:
                        reported = False
                    # Gate even when the BEGIN line is unchanged and only the body is new.
                    if line.kind == "+" and not reported:
                        record("private_key", file.path, line.number, "added")
                        reported = True
                    for side in sides:
                        in_pem[side] = not PEM_END.search(line.text)
                    continue
                for kind, value in find_secrets(line.text, file.path):
                    values.add(value)
                    if line.kind == "+":
                        record(kind, file.path, line.number, labels[line.kind])
        for kind, value in find_secrets(file.path):
            values.add(value)
            record(kind, "[file name]", None, "added")

    result = ScanResult([], findings, values)

    # Pass 2: redact every occurrence, even where the context alone would not match.
    for file in files:
        clean = FileDiff(result.scrub(file.path))
        for hunk in file.hunks:
            clean_hunk = type(hunk)(result.scrub(hunk.header))
            for line in hunk.lines:
                text = "[REDACTED:private_key]" if id(line) in pem_lines else result.scrub(line.text)
                clean_hunk.lines.append(type(line)(line.kind, line.number, text))
            clean.hunks.append(clean_hunk)
        result.files.append(clean)
    for finding in findings:
        finding.file = result.scrub(finding.file)
    return result
