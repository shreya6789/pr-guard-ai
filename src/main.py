"""CLI entry point. Exit codes: 0 pass, 1 blocked by gate, 2 could not audit."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

import requests

from .ai_reviewer import LLMClient, ReviewError, build_payload
from .commenter import GATE, render, upsert_comment
from .diff_parser import ParsedDiff, github_diff, local_diff
from .secret_scanner import scan


def audit(parsed: ParsedDiff, client: LLMClient | None) -> dict:
    """Scan, redact, review and apply the gate rules."""
    result = scan(parsed.files)  # always runs on the full diff, before any LLM call
    notes: list[str] = []
    review = None
    error = False

    if client:
        payload, truncated = build_payload(result.files)
        if truncated:
            notes.append("Diff was truncated for the AI review. Secret scanning covered all visible hunks.")
        if payload:
            try:
                review = client.review(payload)
            except ReviewError as exc:
                error = True
                notes.append(f"AI review failed: {exc}")
    else:
        notes.append("AI review skipped: only the secret scanner ran.")

    unscanned = [result.scrub(p) for p in parsed.unscanned]
    if unscanned:
        notes.append("Not scanned (too large for the API), review by hand: " + ", ".join(unscanned[:10]))

    if parsed.no_patch:  # visible to reviewers, but does not block (images etc.)
        names = ", ".join(result.scrub(p) for p in parsed.no_patch[:10])
        notes.append("No text diff, so not scanned: " + names)

    data = review.model_dump() if review else {
        "risk_score": 1, "security_issues": [], "logic_risks": [], "suggested_tests": []}
    # Model output is untrusted and could echo something sensitive.
    data = _scrub_tree(data, result.scrub)
    secrets = [f.model_dump() for f in result.findings]
    if secrets:  # deterministic: the model can raise risk, never lower this
        data["risk_score"] = max(data["risk_score"], 9)

    return {
        **data,
        "secrets_found": secrets,
        "ai_reviewed": review is not None,
        "notes": notes,
        "blocked": bool(secrets or unscanned or data["risk_score"] >= GATE),
        "error": error,
    }


def _scrub_tree(value, scrub):
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, list):
        return [_scrub_tree(v, scrub) for v in value]
    if isinstance(value, dict):
        return {k: _scrub_tree(v, scrub) for k, v in value.items()}
    return value


def pr_number_from_event() -> int | None:
    path = os.getenv("GITHUB_EVENT_PATH")
    if not path:
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle).get("pull_request", {}).get("number")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pr-guard", description="Audit a pull request.")
    parser.add_argument("--dry-run", action="store_true", help="audit a local git diff; no GitHub calls")
    parser.add_argument("--base", help="dry run: diff BASE...HEAD instead of uncommitted changes")
    parser.add_argument("--repo-dir", default=".", help="dry run: path to the git repository")
    parser.add_argument("--repo", default=os.getenv("GITHUB_REPOSITORY"), help="owner/name")
    parser.add_argument("--pr", type=int, help="pull request number")
    parser.add_argument("--no-ai", action="store_true", help="secret scan only")
    args = parser.parse_args(argv)

    client = None
    if not args.no_ai:
        client = LLMClient.from_env()
        if client is None and not args.dry_run:
            print("error: LLM_API_KEY is not set (use --no-ai for scan only)", file=sys.stderr)
            return 2

    session = requests.Session()
    api_url = os.getenv("GITHUB_API_URL", "https://api.github.com")
    try:
        if args.dry_run:
            parsed = local_diff(args.base, args.repo_dir)
        else:
            pr = args.pr or pr_number_from_event()
            token = os.getenv("GITHUB_TOKEN")
            if not (args.repo and pr and token):
                print("error: need GITHUB_TOKEN, --repo and --pr", file=sys.stderr)
                return 2
            session.headers.update({"Authorization": f"Bearer {token}",
                                    "Accept": "application/vnd.github+json"})
            parsed = github_diff(session, api_url, args.repo, pr)
    except (requests.RequestException, subprocess.CalledProcessError, OSError) as exc:
        detail = getattr(exc, "stderr", None)
        print(f"error: could not read diff: {detail.decode(errors='replace') if detail else exc}",
              file=sys.stderr)
        return 2

    report = audit(parsed, client)
    print(json.dumps(report, indent=2))

    if not args.dry_run:
        body = render(report)
        summary = os.getenv("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as handle:
                handle.write(body + "\n")
        try:
            upsert_comment(session, api_url, args.repo, pr, body)
        except requests.RequestException as exc:  # e.g. read-only token on fork PRs
            print(f"warning: could not post PR comment: {exc}", file=sys.stderr)

    if report["blocked"]:
        return 1
    return 2 if report["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
