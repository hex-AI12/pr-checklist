#!/usr/bin/env python3
"""
pr-checklist — Auto-generate a smart PR checklist by analyzing a git diff.

Usage:
    pr-checklist                         # diff current branch vs main
    pr-checklist --base develop          # diff vs develop
    pr-checklist --diff path/to/file.diff  # analyze an existing diff file
    pr-checklist --post                  # post checklist as GitHub PR comment (requires gh CLI)
    pr-checklist --json                  # output as JSON
"""

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ─── ANSI colors ────────────────────────────────────────────────────────────
RED = "\033[91m"
YLW = "\033[93m"
GRN = "\033[92m"
CYN = "\033[96m"
DIM = "\033[2m"
BLD = "\033[1m"
RST = "\033[0m"

def no_color(s): return s
def color(fn, s): return fn + s + RST


# ─── Data model ─────────────────────────────────────────────────────────────
@dataclass
class CheckItem:
    label: str
    status: str  # "pass" | "warn" | "fail" | "info"
    detail: str = ""

    def emoji(self):
        return {"pass": "✅", "warn": "⚠️", "fail": "❌", "info": "ℹ️"}.get(self.status, "❓")

    def color_label(self):
        c = {"pass": GRN, "warn": YLW, "fail": RED, "info": CYN}.get(self.status, RST)
        return color(c, self.label)


@dataclass
class ChecklistResult:
    branch: str
    base: str
    files_changed: int
    insertions: int
    deletions: int
    items: list[CheckItem] = field(default_factory=list)

    def passes(self): return [i for i in self.items if i.status == "pass"]
    def warnings(self): return [i for i in self.items if i.status == "warn"]
    def failures(self): return [i for i in self.items if i.status == "fail"]
    def infos(self): return [i for i in self.items if i.status == "info"]


# ─── Git helpers ────────────────────────────────────────────────────────────
def run(cmd: list[str], cwd=None) -> tuple[int, str, str]:
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def get_current_branch() -> str:
    _, out, _ = run(["git", "rev-parse", "--abbrev-ref", "HEAD"])
    return out or "HEAD"


def get_diff(base: str) -> str:
    _, out, err = run(["git", "diff", f"{base}...HEAD"])
    if not out:
        # Try two-dot diff as fallback
        _, out, _ = run(["git", "diff", f"{base}..HEAD"])
    return out


def get_diff_stat(base: str) -> tuple[int, int, int]:
    """Returns (files_changed, insertions, deletions)"""
    _, out, _ = run(["git", "diff", "--shortstat", f"{base}...HEAD"])
    files = insertions = deletions = 0
    m = re.search(r"(\d+) file", out)
    if m: files = int(m.group(1))
    m = re.search(r"(\d+) insertion", out)
    if m: insertions = int(m.group(1))
    m = re.search(r"(\d+) deletion", out)
    if m: deletions = int(m.group(1))
    return files, insertions, deletions


def get_changed_files(base: str) -> list[str]:
    _, out, _ = run(["git", "diff", "--name-only", f"{base}...HEAD"])
    return [f for f in out.splitlines() if f]


def get_pr_number() -> Optional[str]:
    """Try to get current PR number via gh CLI."""
    code, out, _ = run(["gh", "pr", "view", "--json", "number", "--jq", ".number"])
    return out if code == 0 else None


# ─── Analysis helpers ────────────────────────────────────────────────────────
def categorize_files(files: list[str]) -> dict:
    cats = {
        "test": [],
        "docs": [],
        "ci": [],
        "config": [],
        "source": [],
        "migration": [],
        "deps": [],
        "env": [],
        "other": [],
    }
    for f in files:
        fl = f.lower()
        p = Path(f)
        ext = p.suffix.lower()
        if re.search(r"(test|spec|__tests__|_test\.)", fl):
            cats["test"].append(f)
        elif re.search(r"(readme|\.md$|\.rst$|docs?/)", fl):
            cats["docs"].append(f)
        elif re.search(r"(\.github/|\.circleci|\.travis|jenkinsfile|\.drone|\.gitlab-ci)", fl):
            cats["ci"].append(f)
        elif re.search(r"(package\.json$|requirements\.txt$|pyproject\.toml$|go\.mod$|cargo\.toml$|gemfile$)", fl):
            cats["deps"].append(f)
        elif re.search(r"(migration|migrate)", fl) and ext in (".sql", ".py", ".rb", ".ts", ".js"):
            cats["migration"].append(f)
        elif re.search(r"(\.env|\.env\.|config\.|settings\.|\.yaml$|\.yml$|\.toml$|\.json$)", fl):
            cats["config"].append(f)
        elif re.search(r"(\.env$|\.env\.)", fl):
            cats["env"].append(f)
        elif ext in (".py", ".js", ".ts", ".go", ".rb", ".java", ".rs", ".c", ".cpp", ".cs", ".swift"):
            cats["source"].append(f)
        else:
            cats["other"].append(f)
    return cats


def scan_diff_for_patterns(diff: str) -> dict:
    """Scan diff text for concerning patterns."""
    findings = {
        "new_env_vars": [],
        "possible_secrets": [],
        "console_logs": [],
        "todo_fixme": [],
        "breaking_changes": [],
        "large_deletions": False,
        "new_dependencies": [],
        "db_schema_changes": False,
        "api_endpoint_changes": [],
        "sensitive_files": [],
    }

    lines = diff.splitlines()
    in_added = False

    for line in lines:
        added = line.startswith("+") and not line.startswith("+++")
        removed = line.startswith("-") and not line.startswith("---")
        content = line[1:] if (added or removed) else line

        if line.startswith("+++ b/") or line.startswith("--- a/"):
            path = line[6:]
            if path != "/dev/null" and is_sensitive_path(path):
                if path not in findings["sensitive_files"]:
                    findings["sensitive_files"].append(path)

        if added:
            # New env vars
            if re.match(r"[A-Z_]{3,}\s*=", content.strip()):
                var_name = content.strip().split("=")[0].strip()
                if var_name not in findings["new_env_vars"]:
                    findings["new_env_vars"].append(var_name)

            # Possible secrets
            secret_pat = re.compile(
                r"(api[_-]?key|secret|password|passwd|token|bearer|private[_-]?key)\s*[=:]\s*['\"]?[a-zA-Z0-9+/=_\-]{8,}",
                re.IGNORECASE
            )
            if secret_pat.search(content) and not re.search(r"(os\.environ|process\.env|getenv|\$\{|placeholder|example|<YOUR)", content):
                findings["possible_secrets"].append(content.strip()[:80])

            # Console logs / debug prints
            if re.search(r"(console\.log|print\(|debugger;|binding\.pry|byebug|dd\(|dump\()", content):
                findings["console_logs"].append(content.strip()[:60])

            # TODOs / FIXMEs
            if re.search(r"\b(TODO|FIXME|HACK|XXX|TEMP)\b", content, re.IGNORECASE):
                findings["todo_fixme"].append(content.strip()[:60])

            # API endpoint changes
            if re.search(r"(app\.(get|post|put|delete|patch)|router\.(get|post|put|delete|patch)|@app\.route|@router)", content, re.IGNORECASE):
                ep = content.strip()[:60]
                if ep not in findings["api_endpoint_changes"]:
                    findings["api_endpoint_changes"].append(ep)

            # New deps
            if re.search(r'(import|require|from)\s+[\'"]([a-zA-Z@][a-zA-Z0-9/_\-]*)[\'"]', content):
                m = re.search(r'[\'"]([a-zA-Z@][a-zA-Z0-9/_\-]*)[\'"]', content)
                if m:
                    dep = m.group(1)
                    if "/" not in dep or dep.startswith("@"):
                        if dep not in findings["new_dependencies"]:
                            findings["new_dependencies"].append(dep)

        # DB schema (anywhere in diff)
        if re.search(r"(CREATE TABLE|ALTER TABLE|DROP TABLE|ADD COLUMN|DROP COLUMN|CREATE INDEX)", content, re.IGNORECASE):
            findings["db_schema_changes"] = True

        # Breaking change signals in commit messages or comments
        if re.search(r"BREAKING[_\s]CHANGE|breaking change|removed?.*api|deprecated", content, re.IGNORECASE):
            if content.strip() not in findings["breaking_changes"]:
                findings["breaking_changes"].append(content.strip()[:80])

    return findings


def is_sensitive_path(path: str) -> bool:
    """Return True when a changed path deserves extra reviewer attention."""
    normalized = path.lower().replace("\\", "/")
    parts = [p for p in re.split(r"[/_.-]+", normalized) if p]
    joined = "/" + normalized

    sensitive_terms = {
        "auth", "oauth", "login", "session", "cookie", "jwt", "token",
        "permission", "permissions", "rbac", "acl", "policy", "security",
        "secret", "secrets", "password", "passwd", "credential", "credentials",
        "billing", "payment", "payments", "stripe", "checkout", "invoice",
        "admin", "middleware", "migration", "migrations",
    }
    sensitive_dirs = (
        "/auth/", "/security/", "/middleware/", "/migrations/",
        "/db/migrate/", "/billing/", "/payments/",
    )

    return any(term in parts for term in sensitive_terms) or any(d in joined for d in sensitive_dirs)


# ─── Checklist builders ──────────────────────────────────────────────────────
def diff_stat_from_text(diff: str, files: list[str]) -> tuple[int, int, int]:
    """Return (files_changed, insertions, deletions) for a unified diff string."""
    insertions = deletions = 0
    for line in diff.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            insertions += 1
        elif line.startswith("-"):
            deletions += 1
    return len(set(files)), insertions, deletions


def build_checklist(
    base: str,
    diff: str,
    files: list[str],
    stats: tuple[int, int, int] | None = None,
) -> ChecklistResult:
    branch = get_current_branch()
    fc, ins, dels = stats if stats is not None else get_diff_stat(base)
    cats = categorize_files(files)
    patterns = scan_diff_for_patterns(diff)

    result = ChecklistResult(
        branch=branch,
        base=base,
        files_changed=fc,
        insertions=ins,
        deletions=dels,
    )
    items = result.items

    # ── Tests ────────────────────────────────────────────────────────────────
    source_count = len(cats["source"])
    test_count = len(cats["test"])
    if source_count == 0 and test_count == 0:
        items.append(CheckItem("Tests", "info", "No source or test files changed"))
    elif test_count > 0:
        items.append(CheckItem("Tests added/updated", "pass", f"{test_count} test file(s) modified"))
    else:
        items.append(CheckItem("Tests missing", "warn", f"{source_count} source file(s) changed but no test files found"))

    # ── Docs ─────────────────────────────────────────────────────────────────
    if cats["docs"]:
        items.append(CheckItem("Docs updated", "pass", ", ".join(cats["docs"][:3])))
    elif source_count > 0:
        items.append(CheckItem("Docs not updated", "info", "Consider updating README or docs if behavior changed"))

    # ── Breaking changes ─────────────────────────────────────────────────────
    if patterns["breaking_changes"]:
        items.append(CheckItem("Breaking changes detected", "fail",
            f"Found {len(patterns['breaking_changes'])} signal(s): {patterns['breaking_changes'][0][:60]}"))
    elif patterns["api_endpoint_changes"]:
        items.append(CheckItem("API endpoints changed", "warn",
            f"{len(patterns['api_endpoint_changes'])} route(s) added/modified — confirm backward compatibility"))
    else:
        items.append(CheckItem("No breaking changes detected", "pass", ""))

    # ── Secrets / credentials ─────────────────────────────────────────────────
    if patterns["possible_secrets"]:
        items.append(CheckItem("Possible hardcoded secrets", "fail",
            f"Found {len(patterns['possible_secrets'])} suspicious value(s) — review before merging"))
    else:
        items.append(CheckItem("No hardcoded secrets detected", "pass", ""))

    # ── Debug code ───────────────────────────────────────────────────────────
    if patterns["console_logs"]:
        items.append(CheckItem("Debug statements found", "warn",
            f"{len(patterns['console_logs'])} console.log/print — remove before merge"))
    else:
        items.append(CheckItem("No debug statements", "pass", ""))

    # ── New env vars ──────────────────────────────────────────────────────────
    if patterns["new_env_vars"]:
        items.append(CheckItem("New env vars added", "warn",
            f"Make sure .env.example is updated: {', '.join(patterns['new_env_vars'][:5])}"))

    # ── TODOs ────────────────────────────────────────────────────────────────
    if patterns["todo_fixme"]:
        items.append(CheckItem("TODO/FIXME comments added", "info",
            f"{len(patterns['todo_fixme'])} found — intentional?"))

    # ── DB migrations ─────────────────────────────────────────────────────────
    if patterns["db_schema_changes"]:
        if cats["migration"]:
            items.append(CheckItem("DB schema change with migration", "pass",
                "Schema change detected and migration file present"))
        else:
            items.append(CheckItem("DB schema change — no migration file", "warn",
                "Schema SQL detected but no migration file found"))

    # ── Sensitive paths ────────────────────────────────────────────────────────
    if patterns["sensitive_files"]:
        sample = ", ".join(patterns["sensitive_files"][:3])
        extra = "" if len(patterns["sensitive_files"]) <= 3 else f" (+{len(patterns['sensitive_files']) - 3} more)"
        items.append(CheckItem("Sensitive area changed", "warn",
            f"Security/payment/auth-adjacent files touched: {sample}{extra}"))

    # ── Dependency changes ────────────────────────────────────────────────────
    if cats["deps"]:
        items.append(CheckItem("Dependency files modified", "info",
            f"{', '.join(cats['deps'][:3])} — confirm license compatibility"))

    # ── CI/CD ────────────────────────────────────────────────────────────────
    if cats["ci"]:
        items.append(CheckItem("CI/CD config changed", "warn",
            f"{', '.join(cats['ci'][:3])} — review pipeline changes"))

    # ── PR size ───────────────────────────────────────────────────────────────
    total_lines = ins + dels
    if total_lines > 1000:
        items.append(CheckItem("Large PR", "warn",
            f"{total_lines} lines changed ({ins}+ {dels}-) — consider splitting"))
    elif total_lines > 500:
        items.append(CheckItem("Medium PR size", "info",
            f"{total_lines} lines — reviewable but thorough review recommended"))
    else:
        items.append(CheckItem("PR size OK", "pass", f"{total_lines} lines changed"))

    return result


# ─── Output formatters ───────────────────────────────────────────────────────
def format_terminal(result: ChecklistResult) -> str:
    lines = []
    lines.append(f"\n{BLD}{'─'*60}{RST}")
    lines.append(f"{BLD}PR Checklist{RST}: {CYN}{result.branch}{RST} → {result.base}")
    lines.append(f"{DIM}{result.files_changed} files  +{result.insertions}  -{result.deletions}{RST}")
    lines.append(f"{BLD}{'─'*60}{RST}")

    for item in result.items:
        e = item.emoji()
        label = item.color_label()
        detail = f"  {DIM}{item.detail}{RST}" if item.detail else ""
        lines.append(f"  {e}  {label}{detail}")

    lines.append(f"{BLD}{'─'*60}{RST}")
    fails = len(result.failures())
    warns = len(result.warnings())
    passes = len(result.passes())
    summary_color = RED if fails else YLW if warns else GRN
    lines.append(
        color(summary_color, f"  {passes} passed  {warns} warnings  {fails} failures") +
        f"  {DIM}({len(result.items)} checks){RST}\n"
    )
    return "\n".join(lines)


def format_markdown(result: ChecklistResult) -> str:
    lines = []
    lines.append("## 🤖 PR Checklist")
    lines.append(f"> Auto-generated by `pr-checklist` | `{result.branch}` → `{result.base}` | {result.files_changed} files, +{result.insertions} -{result.deletions}")
    lines.append("")

    # Group by status
    groups = [
        ("❌ Failures — must fix before merge", result.failures()),
        ("⚠️ Warnings — review carefully", result.warnings()),
        ("✅ Passing", result.passes()),
        ("ℹ️ Info", result.infos()),
    ]

    for title, items in groups:
        if not items:
            continue
        lines.append(f"### {title}")
        for item in items:
            detail = f" — {item.detail}" if item.detail else ""
            lines.append(f"- {item.emoji()} **{item.label}**{detail}")
        lines.append("")

    fails = len(result.failures())
    warns = len(result.warnings())
    passes = len(result.passes())
    if fails:
        verdict = "❌ **Not ready to merge** — fix failures first"
    elif warns:
        verdict = "⚠️ **Review warnings** before merging"
    else:
        verdict = "✅ **Looks good to merge**"
    lines.append(f"---\n{verdict}")

    return "\n".join(lines)


def format_json(result: ChecklistResult) -> str:
    return json.dumps({
        "branch": result.branch,
        "base": result.base,
        "stats": {
            "files_changed": result.files_changed,
            "insertions": result.insertions,
            "deletions": result.deletions,
        },
        "items": [
            {"label": i.label, "status": i.status, "detail": i.detail}
            for i in result.items
        ],
        "summary": {
            "pass": len(result.passes()),
            "warn": len(result.warnings()),
            "fail": len(result.failures()),
            "info": len(result.infos()),
        }
    }, indent=2)


# ─── Main ────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Auto-generate a smart PR checklist by analyzing a git diff.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--base", default="main", help="Base branch to diff against (default: main)")
    parser.add_argument("--diff", help="Path to an existing .diff file to analyze")
    parser.add_argument("--post", action="store_true", help="Post checklist as a GitHub PR comment (requires gh CLI)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")
    parser.add_argument("--markdown", action="store_true", help="Output as Markdown (default when --post is used)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored terminal output")
    args = parser.parse_args()

    # Disable color if requested or not a TTY
    if args.no_color or not sys.stdout.isatty():
        global RED, YLW, GRN, CYN, DIM, BLD, RST
        RED = YLW = GRN = CYN = DIM = BLD = RST = ""

    # Get diff
    if args.diff:
        diff = Path(args.diff).read_text()
        base = args.base
        # Extract file list from diff
        files = re.findall(r"^\+\+\+ b/(.+)$", diff, re.MULTILINE)
        stats = diff_stat_from_text(diff, files)
    else:
        base = args.base
        diff = get_diff(base)
        if not diff:
            print(f"{YLW}No diff found between HEAD and '{base}'. Are you on a feature branch?{RST}", file=sys.stderr)
            sys.exit(0)
        files = get_changed_files(base)
        stats = None

    # Build checklist
    result = build_checklist(base, diff, files, stats=stats)

    # Output
    if args.as_json:
        print(format_json(result))
    elif args.markdown or args.post:
        md = format_markdown(result)
        print(md)
        if args.post:
            pr = get_pr_number()
            if not pr:
                print(f"\n{RED}No open PR found for this branch. Create a PR first with: gh pr create{RST}", file=sys.stderr)
                sys.exit(1)
            code, out, err = run(["gh", "pr", "comment", pr, "--body", md])
            if code == 0:
                print(f"\n{GRN}✅ Checklist posted to PR #{pr}{RST}", file=sys.stderr)
            else:
                print(f"\n{RED}Failed to post: {err}{RST}", file=sys.stderr)
                sys.exit(1)
    else:
        print(format_terminal(result))


if __name__ == "__main__":
    main()
