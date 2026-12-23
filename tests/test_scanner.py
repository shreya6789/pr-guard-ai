"""Fake secrets are assembled at runtime so PR-Guard does not flag its own tests."""
import json
import subprocess

import pytest

from src.ai_reviewer import LLMClient, LLMReview, build_payload
from src.commenter import MARKER, render
from src.diff_parser import parse_git_diff
from src.main import audit, main
from src.secret_scanner import scan, shannon_entropy

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB = "ghp_" + "a1B2c3D4" * 5
RANDOM = "q7Rk2LmX9vTz4Nw8" + "PcHj3YbD6sFg1AeU"
PASSWORD = "".join(("hunter", "2-pass"))


def make_diff(*added, path="app.py"):
    body = "".join(f"+{line}\n" for line in added)
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(added)} @@\n{body}")


class FakeClient:
    def __init__(self, score=2):
        self.score, self.seen = score, ""

    def review(self, diff):
        self.seen = diff
        return LLMReview(risk_score=self.score, security_issues=[], logic_risks=[], suggested_tests=["t"])


def test_parser_line_numbers_and_tricky_added_line():
    parsed = parse_git_diff(make_diff("a = 1", "++ not a header"))
    lines = parsed.files[0].hunks[0].lines
    assert [(ln.number, ln.text) for ln in lines] == [(1, "a = 1"), (2, "++ not a header")]


@pytest.mark.parametrize("line,path,kind", [
    (f'key = "{AWS}"', "app.py", "aws_access_key_id"),
    (f"t = '{GITHUB}'", "app.py", "github_token"),
    (f'blob = "{RANDOM}"', "app.py", "high_entropy_string"),
    (f'DB_PASSWORD = "{PASSWORD}"', "app.py", "hardcoded_credential"),
    (f"password: {PASSWORD}", "config.yml", "hardcoded_credential"),
    (f"DB=postgres://admin:{PASSWORD}@db/app", "app.py", "url_password"),
])
def test_detects_and_redacts(line, path, kind):
    result = scan(parse_git_diff(make_diff(line, path=path)).files)
    assert [f.type for f in result.findings] == [kind]
    assert result.values
    payload, _ = build_payload(result.files)
    assert all(value not in payload for value in result.values)
    assert "REDACTED" in payload


@pytest.mark.parametrize("line", [
    'password = os.environ["DB_PASSWORD"]',
    'api_key = "<your-key>"',
    'password = f"{db_password}"',
    "LLM_API_KEY: ${{ secrets.LLM_API_KEY }}",
    "uses: actions/checkout@0123456789abcdef0123456789abcdef01234567",
    "from src.very_long_module_name.submodule import thing",
])
def test_ignores_harmless_lines(line):
    assert scan(parse_git_diff(make_diff(line, path="ci.yml")).files).findings == []


def test_private_key_block_is_fully_redacted():
    dashes = "-" * 5
    diff = make_diff(f"{dashes}BEGIN RSA PRIVATE KEY{dashes}", "short", "body",
                     f"{dashes}END RSA PRIVATE KEY{dashes}", "x = 1")
    result = scan(parse_git_diff(diff).files)
    payload, _ = build_payload(result.files)
    assert [f.type for f in result.findings] == ["private_key"]
    assert "short" not in payload and "body" not in payload and "x = 1" in payload


def test_new_key_body_under_unchanged_header_blocks():
    dashes = "-" * 5
    diff = (f"diff --git a/k.pem b/k.pem\n@@ -1,2 +1,2 @@\n {dashes}BEGIN PRIVATE KEY{dashes}\n"
            "-old\n+new\n")
    assert [f.type for f in scan(parse_git_diff(diff).files).findings] == ["private_key"]


def test_removed_secret_is_redacted_but_does_not_gate():
    diff = f"diff --git a/a.py b/a.py\n@@ -1 +1 @@\n-k = '{AWS}'\n+k = load()\n"
    result = scan(parse_git_diff(diff).files)
    assert result.findings == []
    assert AWS not in build_payload(result.files)[0]


def test_secret_blocks_even_when_model_says_safe():
    client = FakeClient(score=1)
    report = audit(parse_git_diff(make_diff(f'k = "{AWS}"')), client)
    assert report["blocked"] and report["risk_score"] >= 8
    assert AWS not in client.seen
    assert AWS not in json.dumps(report) and AWS not in render(report)


@pytest.mark.parametrize("score,blocked", [(7, False), (8, True)])
def test_risk_gate(score, blocked):
    report = audit(parse_git_diff(make_diff("x = 1")), FakeClient(score))
    assert report["blocked"] is blocked


def test_unscanned_file_fails_closed():
    parsed = parse_git_diff(make_diff("x = 1"))
    parsed.unscanned.append("huge.sql")
    assert audit(parsed, None)["blocked"]


def test_model_text_is_neutralised_in_comment():
    report = audit(parse_git_diff(make_diff("x = 1")), FakeClient())
    report["suggested_tests"] = ["@admin ![x](https://evil.test/a) <!-- y -->"]
    body = render(report)
    assert body.startswith(MARKER)
    assert "@admin" not in body and "](https://" not in body and "<!-- y" not in body


def test_client_parses_fenced_json(monkeypatch):
    client = LLMClient("test-key")
    reply = ('```json\n{"risk_score": 3, "security_issues": [], '
             '"logic_risks": [], "suggested_tests": []}\n```')
    monkeypatch.setattr(client, "_complete", lambda messages: reply)
    assert client.review("diff").risk_score == 3


def test_entropy_bounds():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("abcd") == 2


def test_dry_run_end_to_end(tmp_path, capsys):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.email=t@t.test",
                        "-c", "user.name=t", *args], check=True, capture_output=True)

    git("init")
    (tmp_path / "app.py").write_text("x = 1\n")
    git("add", ".")
    git("commit", "-m", "init")
    (tmp_path / "app.py").write_text(f'x = 1\nkey = "{AWS}"\n')

    assert main(["--dry-run", "--no-ai", "--repo-dir", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert AWS not in out
    assert json.loads(out)["secrets_found"][0]["line"] == 2
