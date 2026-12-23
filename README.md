# 🛡️ PR-Guard AI

A GitHub Action that audits pull requests: it finds leaked secrets, asks an LLM for a risk review, posts one summary comment and fails the check when the change is unsafe.

```
PR diff ─▶ secret scan ─▶ redact ─▶ truncate ─▶ LLM ─▶ Pydantic ─▶ comment + exit code
```

## Setup on GitHub

1. Copy these files to the root of your repository and merge them into the default branch. The audit runs code from the base branch, so it starts with the **next** PR.
2. In **Settings → Secrets and variables → Actions**, add the secret `LLM_API_KEY`. The default provider is Gemini (`gemini-3.8-flash`). For another OpenAI-compatible API, add the variables `LLM_BASE_URL` and `LLM_MODEL`.
3. In a branch protection rule or ruleset, make both `test` and `audit` required checks. Without this, a failed check does not block merging.
4. Protect `.github/workflows/` with CODEOWNERS and required code owner review, because a PR from a branch in your repository can edit the workflow itself.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q

python -m src.main --dry-run --no-ai          # uncommitted changes, scan only
cp .env.example .env                          # add your key
set -a; source .env; set +a
python -m src.main --dry-run --base main      # main...HEAD with AI review
```

Untracked files are not part of `git diff`; `git add` them first. A dry run without `LLM_API_KEY` only scans for secrets.

## Docker

```bash
docker build -t pr-guard .
docker run --rm -v "$PWD:/repo:ro" --env-file .env pr-guard --dry-run
```

## Output and exit codes

JSON on stdout: `risk_score` (1-10), `secrets_found`, `security_issues`, `logic_risks`, `suggested_tests`, plus `ai_reviewed`, `notes`, `blocked`, `error`. When `ai_reviewed` is false and there are no secrets, the score of 1 is a placeholder.

| Code | Meaning |
|---|---|
| 0 | Passed |
| 1 | Blocked: risk ≥ 8, a secret was added, or a file was too large to scan |
| 2 | Could not audit (bad config, GitHub or LLM failure). Also fails CI |

## Limits

- Redaction covers what the scanner **detects**. Short or word-like secrets in unusual formats can get through, so do not send a private repository to a provider you do not trust.
- Only the final PR diff is scanned. A secret added in one commit and removed in a later one is still in history.
- Binary files, and files GitHub shows without a text diff, are not scanned. They are listed in the comment.
- The AI sees at most 8,000 characters per file and 40,000 in total. The comment says when the diff was truncated.
- Entropy detection can raise false positives. There is deliberately no inline "ignore" comment, since a PR author could use it to skip the gate. Tune `src/secret_scanner.py` instead.
- The LLM reads attacker-controlled text and can be steered by it. It can add risk but cannot cancel a scanner hit. Keep human review.
- Fork and Dependabot PRs are scanned without AI. Their read-only token may prevent the comment; see the job summary.

Test change.

Test change.
