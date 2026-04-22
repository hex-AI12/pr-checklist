# Changelog

## [0.1.0] - 2026-04-22

### Added
- Initial implementation of `pr-checklist`
- 11 check categories: tests, docs, breaking changes, secrets, debug code, env vars, TODOs, DB migrations, deps, CI, PR size
- Terminal output with ANSI color-coding by severity
- `--markdown` output for copy-paste into PR body
- `--post` mode to post directly as GitHub PR comment via `gh` CLI
- `--json` output for scripting/CI integration
- `--diff` mode to analyze existing `.diff` files
- `--base` flag to compare against any base branch
- Zero external dependencies (stdlib only)
- 20 unit tests, 100% passing
