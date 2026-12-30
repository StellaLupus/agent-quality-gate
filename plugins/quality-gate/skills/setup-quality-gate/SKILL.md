---
name: setup-quality-gate
description: Connect and harden a Git repository with quality-guard using the offline 5-phase 3A-Safe protocol.
---

# Setup Quality Gate (`3A-Safe`)

Execute these 5 phases in order. Never invent CLI flags, never pass positional repository paths to `quality-guard inspect`, `init`, `doctor`, `verify`, or `upgrade`, and never pass `--json` to `init` or `verify`.

## Step 0 — Preflight (Binary & Git Root)

Run from the repository root:

```sh
cd "$(git rev-parse --show-toplevel)"
quality-guard --version
```

- Require `quality-guard` version `>= 0.2.0`.
- **Hard L1 rule:** If `quality-guard` is missing or older than `0.2.0`, **STOP immediately**. Never run `quality-guard self-update`, never download binaries, and never modify Level 1 protected paths (`~/.local/bin/quality-guard`, `/usr/local/bin/quality-guard`, `~/.agents/skills/setup-quality-gate`, `~/.claude/skills/setup-quality-gate`, `~/.config/opencode/skills/setup-quality-gate`, `~/.config/opencode/skill/setup-quality-gate`, `~/.gemini/config/plugins/quality-gate`).
- Ask the user to run one of the following in their own shell, then re-invoke this skill:

```sh
# Fresh install (binary + global skill & Antigravity plugin):
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://github.com/StellaLupus/agent-quality-gate/releases/latest/download/install.sh | sh -s -- --global

# Or update an already installed binary:
quality-guard self-update
```

## Phase 1 — Offline Inspection

Run deterministic offline inspection from the repository root:

```sh
quality-guard inspect --json
```

Parse the JSON output and present a concise summary table of all detected stacks, `forge`, `recommended_profile`, `top_risks`, and every quality layer graded as `strong`, `weak`, or `missing`.

## Phase 2 — Single `Clarify` Card

Ask the user for confirmation using **exactly one** compact `Clarify` card pre-filled with defaults from `inspect --json`:

| Parameter | Default (from `inspect --json`) | Allowed values |
| --- | --- | --- |
| `--profile` | `recommended_profile` | `wrap-freeze`, `brownfield-ratchet`, `greenfield-strict` |
| `--forge` | detected `forge` | `github`, `forgejo`, `gitverse` |
| `--clients` | `agy,claude,opencode` | comma-separated subset of `agy,claude,opencode` |
| `--codeowners` | repository owner/team handle (e.g. `@team`) | comma-separated handles |
| `--merge-governance` | omit unless merging existing `AGENTS.md`/`REVIEW.md`/`CODEOWNERS` | flag |

Also list any `weak` or `missing` stack configs you plan to harden in Phase 3 (only if `--profile` is `brownfield-ratchet` or `greenfield-strict`). Wait for a single approval before modifying files.

## Phase 3 — Profile-Consistent Hardening Strictly Before `init`

**Strict ordering & anti-bypass rules:**
1. Create or strengthen `weak`/`missing` linter and typechecker configs **strictly before** running `quality-guard init`.
2. Never manually create files managed by `quality-guard init` (`.quality-gate.json`, `.quality-gate/run-hook.sh`, `.githooks/*`, `.agents/hooks.json`, `.claude/settings.json`, `.opencode/plugins/quality-gate.ts`, `scripts/check.sh`, `AGENTS.md`, `REVIEW.md`, `CODEOWNERS`, CI policy workflow).
3. Never write exceptions, ignore rules, or relaxations into `.quality-gate.json`.

Consult [references/stack-hardening.md](references/stack-hardening.md) for stack-specific configs and commands.

### Profile Dry-Run Matrix (Before `init`)

Before keeping any added or strengthened config, verify the tool binary exists locally (`.venv/bin`, `./node_modules/.bin`, or `PATH`) and run a dry-run matching future `scripts/check.sh`:

- **`wrap-freeze`:** Make **0 edits** to linter or typechecker configs. Proceed directly to `quality-guard init`.
- **`brownfield-ratchet`:**
  - **Diff-ratchet linters** (`ruff`, `biome`, `oxlint`, `eslint`, `golangci-lint`): `scripts/check.sh` runs these only on changed files (or `--new-from-rev`). Verify the binary exists and validate the config in diff-ratchet mode so legacy repository tech debt does not block enabling the ratchet.
  - **Whole-repo checkers & builds** (`mypy`, `pyright`, `basedpyright`, `ty`, `pytest`, `tsc --noEmit`, `cargo clippy`, `go vet`, `./gradlew check`, `mvn verify`, `dotnet build`): `scripts/check.sh` always runs these across the entire repository. Require a **green full-repo dry-run before `init`**. If the tool binary is missing or the full-repo dry-run fails, **roll back** that config edit before `init` and report the failure to the user. This prevents self-lockout in `OpenCode` (`DenyOnly`, where `Ask`/`ForceAsk` becomes `Deny`) and `Stop` hooks.
- **`greenfield-strict`:** Verify binary availability and require a **green full-repo dry-run** for every added or strengthened config before `init`. Roll back any failing config before `init` and report why.

### Initialize Quality Gate

Run `quality-guard init` from the repository root with the approved flags (add `--merge-governance` only if approved):

```sh
quality-guard init \
  --profile <chosen> \
  --forge <forge> \
  --clients agy,claude,opencode \
  --codeowners <owners>
```

## Phase 4 — Final Verification Chain

Run the single-line verification chain from the repository root:

```sh
quality-guard doctor && quality-guard verify --skip-check && ./scripts/check.sh
```

- All three commands must exit `0`.
- If any step fails, diagnose and fix the root cause without weakening `[lints]`, `scripts/check.sh`, `REVIEW.md`, or `.quality-gate.json`.

## Phase 5 — Branch Protection & Maintenance

1. Provide the user with forge-specific Branch Protection / Rulesets and `CODEOWNERS` enforcement steps from [references/hosting-protection.md](references/hosting-protection.md).
2. Note that future offline updates to managed hooks, shims, and CI templates use:

```sh
quality-guard upgrade --dry-run
quality-guard upgrade
```
