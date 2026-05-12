"""Tests for pr-checklist core logic."""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pr_checklist import (
    categorize_files,
    scan_diff_for_patterns,
    ChecklistResult,
    CheckItem,
    format_markdown,
    format_json,
    is_sensitive_path,
    build_checklist,
    diff_stat_from_text,
)
import json


# ─── categorize_files ────────────────────────────────────────────────────────

def test_categorize_test_files():
    files = ["src/utils.py", "tests/test_utils.py", "spec/utils_spec.rb"]
    cats = categorize_files(files)
    assert "tests/test_utils.py" in cats["test"]
    assert "spec/utils_spec.rb" in cats["test"]
    assert "src/utils.py" in cats["source"]


def test_categorize_docs():
    files = ["README.md", "docs/setup.rst", "CHANGELOG.md"]
    cats = categorize_files(files)
    for f in files:
        assert f in cats["docs"]


def test_categorize_ci():
    files = [".github/workflows/ci.yml", ".circleci/config.yml"]
    cats = categorize_files(files)
    for f in files:
        assert f in cats["ci"]


def test_categorize_deps():
    files = ["package.json", "requirements.txt", "pyproject.toml"]
    cats = categorize_files(files)
    for f in files:
        assert f in cats["deps"]


def test_categorize_migration():
    files = ["migrations/0012_add_users.py", "db/migrate/20240101_create_table.rb"]
    cats = categorize_files(files)
    for f in files:
        assert f in cats["migration"]


# ─── scan_diff_for_patterns ───────────────────────────────────────────────────

SAMPLE_DIFF = """+API_KEY=sk-prod-abc123supersecretvalue
+const apiKey = "hardcoded_secret_value_here";
+console.log("debug:", response);
+print(f"got result: {result}")
+# TODO: clean this up later
+# FIXME: broken in prod
+app.get('/api/users', handler)
+router.post('/api/login', loginHandler)
+CREATE TABLE sessions (id serial PRIMARY KEY);
+BREAKING CHANGE: removed /api/v1/users endpoint
"""

def test_scan_console_logs():
    p = scan_diff_for_patterns(SAMPLE_DIFF)
    assert len(p["console_logs"]) >= 1
    assert any("console.log" in l for l in p["console_logs"])


def test_scan_print_statements():
    p = scan_diff_for_patterns(SAMPLE_DIFF)
    assert any("print(" in l for l in p["console_logs"])


def test_scan_todo_fixme():
    p = scan_diff_for_patterns(SAMPLE_DIFF)
    assert len(p["todo_fixme"]) >= 2


def test_scan_api_endpoints():
    p = scan_diff_for_patterns(SAMPLE_DIFF)
    assert len(p["api_endpoint_changes"]) >= 1


def test_scan_db_schema():
    p = scan_diff_for_patterns(SAMPLE_DIFF)
    assert p["db_schema_changes"] is True


def test_scan_breaking_change():
    p = scan_diff_for_patterns(SAMPLE_DIFF)
    assert len(p["breaking_changes"]) >= 1


def test_scan_env_vars():
    diff = "+MY_SECRET_KEY=abc123\n+NORMAL_VAR=hello\n"
    p = scan_diff_for_patterns(diff)
    assert "MY_SECRET_KEY" in p["new_env_vars"]
    assert "NORMAL_VAR" in p["new_env_vars"]


def test_no_false_positive_env_from_process():
    diff = '+const key = process.env.API_KEY || "fallback"\n'
    p = scan_diff_for_patterns(diff)
    assert len(p["possible_secrets"]) == 0


def test_sensitive_path_detection():
    assert is_sensitive_path("src/auth/session.py")
    assert is_sensitive_path("app/billing/stripe_webhook.ts")
    assert is_sensitive_path("db/migrate/20260502_add_users.sql")
    assert not is_sensitive_path("docs/README.md")


def test_scan_sensitive_files_from_diff_headers():
    diff = """diff --git a/src/auth/login.py b/src/auth/login.py
--- a/src/auth/login.py
+++ b/src/auth/login.py
@@ -1 +1 @@
-pass
+return True
"""
    p = scan_diff_for_patterns(diff)
    assert p["sensitive_files"] == ["src/auth/login.py"]


def test_build_checklist_warns_on_sensitive_files():
    diff = """diff --git a/app/payments/checkout.ts b/app/payments/checkout.ts
--- a/app/payments/checkout.ts
+++ b/app/payments/checkout.ts
@@ -1 +1 @@
-export const total = 1
+export const total = 2
"""
    result = build_checklist("main", diff, ["app/payments/checkout.ts"])
    assert any(item.label == "Sensitive area changed" and item.status == "warn" for item in result.items)



def test_diff_stat_from_text_counts_patch_lines_not_headers():
    diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,3 +1,4 @@
 keep
-old
+new
+added
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-docs
+docs updated
"""
    assert diff_stat_from_text(diff, ["app.py", "README.md"]) == (2, 3, 2)


def test_build_checklist_uses_explicit_stats_for_diff_files():
    diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1 +1,4 @@
-old
+new
+added
+extra
"""
    result = build_checklist("main", diff, ["app.py"], stats=diff_stat_from_text(diff, ["app.py"]))
    assert result.files_changed == 1
    assert result.insertions == 3
    assert result.deletions == 1
    assert any(item.label == "PR size OK" and "4 lines changed" in item.detail for item in result.items)

# ─── ChecklistResult / output formatters ─────────────────────────────────────

def make_result():
    r = ChecklistResult(branch="feature/test", base="main",
                        files_changed=5, insertions=100, deletions=20)
    r.items = [
        CheckItem("Tests added/updated", "pass", "2 test files"),
        CheckItem("Possible hardcoded secrets", "fail", "1 suspicious value"),
        CheckItem("Debug statements found", "warn", "2 console.log"),
        CheckItem("PR size OK", "info", "120 lines"),
    ]
    return r


def test_result_grouping():
    r = make_result()
    assert len(r.passes()) == 1
    assert len(r.failures()) == 1
    assert len(r.warnings()) == 1
    assert len(r.infos()) == 1


def test_format_markdown_contains_sections():
    r = make_result()
    md = format_markdown(r)
    assert "## 🤖 PR Checklist" in md
    assert "Failures" in md
    assert "Warnings" in md
    assert "Passing" in md
    assert "feature/test" in md
    assert "main" in md


def test_format_markdown_verdict_fail():
    r = make_result()
    md = format_markdown(r)
    assert "Not ready to merge" in md


def test_format_markdown_verdict_warn():
    r = ChecklistResult("feat/x", "main", 1, 10, 5)
    r.items = [
        CheckItem("Tests", "warn", "missing"),
        CheckItem("Secrets", "pass", ""),
    ]
    md = format_markdown(r)
    assert "Review warnings" in md


def test_format_markdown_verdict_pass():
    r = ChecklistResult("feat/x", "main", 1, 10, 5)
    r.items = [CheckItem("All good", "pass", "")]
    md = format_markdown(r)
    assert "Looks good to merge" in md


def test_format_json():
    r = make_result()
    j = json.loads(format_json(r))
    assert j["branch"] == "feature/test"
    assert j["base"] == "main"
    assert j["summary"]["pass"] == 1
    assert j["summary"]["fail"] == 1
    assert j["summary"]["warn"] == 1
    assert j["summary"]["info"] == 1
    assert len(j["items"]) == 4


def test_check_item_emoji():
    assert CheckItem("x", "pass").emoji() == "✅"
    assert CheckItem("x", "warn").emoji() == "⚠️"
    assert CheckItem("x", "fail").emoji() == "❌"
    assert CheckItem("x", "info").emoji() == "ℹ️"


if __name__ == "__main__":
    # Simple test runner without pytest
    tests = [(k, v) for k, v in globals().items() if k.startswith("test_")]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  ✅ {name}")
            passed += 1
        except Exception as e:
            print(f"  ❌ {name}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
