"""Turn a local `git diff` or a GitHub PR into FileDiff objects."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

import requests

HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class Line:
    kind: str  # "+", "-" or " "
    number: int | None  # line number in the new file (None for removed lines)
    text: str


@dataclass
class Hunk:
    header: str
    lines: list[Line] = field(default_factory=list)


@dataclass
class FileDiff:
    path: str
    hunks: list[Hunk] = field(default_factory=list)


@dataclass
class ParsedDiff:
    files: list[FileDiff] = field(default_factory=list)
    unscanned: list[str] = field(default_factory=list)  # text changes we could not see
    no_patch: list[str] = field(default_factory=list)  # binary or diff-suppressed


def parse_hunks(lines: list[str]) -> list[Hunk]:
    """Parse hunks. The @@ line counts tell us where each hunk ends, so an added
    line such as '+++ x' is never mistaken for a file header."""
    hunks: list[Hunk] = []
    old_left = new_left = 0
    number = 0
    for raw in lines:
        if old_left <= 0 and new_left <= 0:
            match = HUNK_RE.match(raw)
            if match:
                old_left = int(match[1] or 1)
                number = int(match[2])
                new_left = int(match[3] or 1)
                hunks.append(Hunk(header=raw))
            continue
        kind, text = raw[:1] or " ", raw[1:]
        if kind == "+":
            hunks[-1].lines.append(Line("+", number, text))
            number += 1
            new_left -= 1
        elif kind == "-":
            hunks[-1].lines.append(Line("-", None, text))
            old_left -= 1
        elif kind == " ":
            hunks[-1].lines.append(Line(" ", number, text))
            number += 1
            old_left -= 1
            new_left -= 1
        # "\ No newline at end of file" is ignored
    return hunks


def parse_git_diff(diff_text: str) -> ParsedDiff:
    parsed = ParsedDiff()
    # Split on "\n" only: str.splitlines() also splits on form feeds and U+2028.
    blocks = re.split(r"(?m)^diff --git ", diff_text)[1:]
    for block in blocks:
        lines = block.split("\n")
        path = lines[0].rsplit(" b/", 1)[-1].strip('"')
        for line in lines[1:]:
            if line.startswith("@@"):
                break
            if line.startswith("+++ b/"):
                path = line[6:].rstrip("\t")
        parsed.files.append(FileDiff(path, parse_hunks(lines[1:])))
    return parsed


def local_diff(base: str | None = None, repo_dir: str = ".") -> ParsedDiff:
    """Diff the working tree against HEAD, or `base...HEAD` when base is given."""
    target = f"{base}...HEAD" if base else "HEAD"
    cmd = [
        "git", "-C", repo_dir, "-c", "core.quotePath=false", "diff",
        "--no-color", "--no-ext-diff", "--no-textconv",
        "--src-prefix=a/", "--dst-prefix=b/", "--end-of-options", target, "--",
    ]
    out = subprocess.run(cmd, capture_output=True, check=True).stdout
    return parse_git_diff(out.decode("utf-8", errors="replace"))


def github_diff(session: requests.Session, api_url: str, repo: str, pr: int) -> ParsedDiff:
    """Fetch changed files through the REST API (no checkout of PR code needed)."""
    pr_url = f"{api_url}/repos/{repo}/pulls/{pr}"
    info = session.get(pr_url, timeout=30)
    info.raise_for_status()

    parsed = ParsedDiff()
    seen = 0
    url: str | None = f"{pr_url}/files?per_page=100"
    while url:
        response = session.get(url, timeout=30)
        response.raise_for_status()
        for item in response.json():
            seen += 1
            path, patch = item["filename"], item.get("patch")
            if patch:
                parsed.files.append(FileDiff(path, parse_hunks(patch.split("\n"))))
            else:
                parsed.files.append(FileDiff(path))
                # GitHub omits patches for large files. Binary files report 0 additions.
                if item.get("additions", 0) > 0:
                    parsed.unscanned.append(path)
                elif item.get("status") in ("added", "modified"):
                    parsed.no_patch.append(path)
        url = response.links.get("next", {}).get("url")

    missing = info.json().get("changed_files", seen) - seen
    if missing > 0:  # the files endpoint stops at 3000 files
        parsed.unscanned.append(f"{missing} file(s) beyond the GitHub API limit")
    return parsed
