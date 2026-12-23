"""Render the report as Markdown and keep exactly one PR comment up to date."""
from __future__ import annotations

import re

import requests

MARKER = "<!-- pr-guard-ai -->"
GATE = 8


def _safe(text: str, limit: int = 300) -> str:
    """Neutralise untrusted text: no newlines, HTML, mentions, links or images."""
    text = " ".join(str(text).split())[:limit]
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]|!])", r"\\\1", text)
    text = text.replace("://", ":\u200b//").replace("www.", "www\u200b.")
    return text.replace("@", "@\u200b")


def render(report: dict) -> str:
    verdict = "❌ Blocked" if report["blocked"] else "✅ Passed"
    score = f"{report['risk_score']}/10" if report["ai_reviewed"] or report["secrets_found"] else "not assessed"
    lines = [MARKER, f"## 🛡️ PR-Guard AI: {verdict}", f"**Risk score:** {score} (gate: ≥ {GATE})", ""]

    if report["secrets_found"]:
        lines += ["### 🔑 Secrets found",
                  "Rotate these now. Deleting the line does not remove them from git history.", ""]
        lines += [f"- **{s['type']}** in {_safe(s['file'])}:{s['line'] or '?'}"
                  for s in report["secrets_found"][:50]]
        lines.append("")

    for key, title in (("security_issues", "🔒 Security issues"), ("logic_risks", "🧠 Logic risks")):
        if report[key]:
            lines.append(f"### {title}")
            lines += [f"- **{i['severity']}** {_safe(i['file'])}:{i['line'] or '?'}: "
                      f"{_safe(i['description'])}" for i in report[key][:20]]
            lines.append("")

    if report["suggested_tests"]:
        lines.append("### 🧪 Suggested tests")
        lines += [f"- {_safe(t)}" for t in report["suggested_tests"][:10]]
        lines.append("")

    lines += [f"> ⚠️ {_safe(n, 500)}" for n in report["notes"]]
    return "\n".join(lines)


def upsert_comment(session: requests.Session, api_url: str, repo: str, pr: int, body: str) -> None:
    url: str | None = f"{api_url}/repos/{repo}/issues/{pr}/comments?per_page=100"
    existing = None
    while url and existing is None:
        response = session.get(url, timeout=30)
        response.raise_for_status()
        existing = next(
            (c for c in response.json()
             # Only edit a bot's comment, so nobody can hijack it by copying the marker.
             if c.get("user", {}).get("type") == "Bot" and (c.get("body") or "").startswith(MARKER)),
            None,
        )
        url = response.links.get("next", {}).get("url")

    if existing:
        response = session.patch(f"{api_url}/repos/{repo}/issues/comments/{existing['id']}",
                                 json={"body": body}, timeout=30)
    else:
        response = session.post(f"{api_url}/repos/{repo}/issues/{pr}/comments",
                                json={"body": body}, timeout=30)
    response.raise_for_status()
