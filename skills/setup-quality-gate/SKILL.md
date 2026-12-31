---
name: setup-quality-gate
description: Connect and harden a Git repository with quality-guard using the offline 5-phase 3A-Safe protocol.
---

# Setup Quality Gate (`3A-Safe`)

Execute these 5 phases in order. Never invent CLI flags, never pass positional repository paths to `quality-guard inspect`, `init`, `configure`, `run-check`, `doctor`, `verify`, or `upgrade`, and never pass `--json` to `init` or `verify`.

## Step 0 — Preflight (Binary & Git Root)

Run from the repository root:

```sh
cd "$(git rev-parse --show-toplevel)"
quality-guard --version
```

- Require `quality-guard` version `>= 0.3.0`.
- **Hard L1 rule:** If `quality-guard` is missing or older than `0.3.0`, **STOP immediately**. Never run `quality-guard self-update`, never download binaries, and never modify Level 1 protected paths (`~/.local/bin/quality-guard`, `/usr/local/bin/quality-guard`, `~/.agents/skills/setup-quality-gate`, `~/.claude/skills/setup-quality-gate`, `~/.config/opencode/skills/setup-quality-gate`, `~/.config/opencode/skill/setup-quality-gate`, `~/.gemini/config/plugins/quality-gate`).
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

Ask the user for confirmation using **exactly one** compact `Clarify` card pre-filled with the v0.3 defaults:

| Parameter | Default | Allowed values |
| --- | --- | --- |
| `--profile` | `inspect.recommended_profile` | `wrap-freeze`, `brownfield-ratchet`, `greenfield-strict` |
| `--forge` | detected `forge` | `github`, `forgejo`, `gitverse` |
| `--clients` | autodetect `.agents/`, `.claude/`, `.opencode/`, `opencode.json*` | comma-separated subset of `agy,claude,opencode` |
| `--perimeter` | `off` | `off`, `repo-hardened`, `full` |
| `--proof-of-done` | `off` | `off`, `diff-only`, `receipt` |
| `--codeowners` | repository owner/team handle (e.g. `@team`) | comma-separated handles |
| `--merge-governance` | omit unless merging existing `AGENTS.md`/`REVIEW.md`/`CODEOWNERS` | flag |

- With `--clients` omitted, `init` auto-detects client hook targets from `.agents/` (`agy`), `.claude/` (`claude`), and `.opencode/` or `opencode.json*` (`opencode`). If none are found, hooks are skipped with a hint to pass `--clients agy,claude,opencode`.
- `--perimeter off` keeps Tier 1A always on and disables opt-in Tier 1B/1C. `--proof-of-done off` disables `Stop`/`TaskCompleted` proof gates; choose `diff-only` or `receipt` only when the user wants them.
- Also list any `weak` or `missing` stack configs you plan to harden in Phase 3 (only if `--profile` is `brownfield-ratchet` or `greenfield-strict`). Wait for a single approval before modifying files.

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
  - **Whole-repo checkers & builds** (`mypy`, `pyright`, `basedpyright`, `ty`, `pytest`, `tsc --noEmit`, `cargo clippy`, `go vet`, `./gradlew check`, `mvn verify`, `dotnet build`): `scripts/check.sh` always runs these across the entire repository. Require a **green full-repo dry-run before `init`**. If the tool binary is missing or the full-repo dry-run fails, **roll back** that config edit before `init` and report the failure to the user. This prevents self-lockout across Antigravity, Claude Code, and `OpenCode` (`DenyOnly`) once `PreToolUse` denies edits to quality configs (and in `Stop` hooks if enabled).
- **`greenfield-strict`:** Verify binary availability and require a **green full-repo dry-run** for every added or strengthened config before `init`. Roll back any failing config before `init` and report why.

### Initialize Quality Gate

Run `quality-guard init` from the repository root with the approved flags (add `--merge-governance` only if approved; omit `--clients` to auto-detect or pass the approved CSV):

```sh
quality-guard init \
  --profile <chosen> \
  --forge <forge> \
  --perimeter <chosen> \
  --proof-of-done <chosen> \
  --clients agy,claude,opencode \
  --codeowners <owners>
```

If `.quality-gate.json` already exists, `init` preserves the effective `perimeter` and `proof_of_done.mode`; to change them later, use `quality-guard configure` instead of editing the file by hand. `quality-guard configure` is denied inside agent sessions by Tier 1A self-protection: ask the user to run it in their own shell:

```sh
quality-guard configure --perimeter repo-hardened --proof-of-done receipt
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
2. Future offline updates to managed hooks, shims, and CI templates use:

```sh
quality-guard upgrade --dry-run
quality-guard upgrade
```

3. Change repository perimeter or proof-of-done mode with `quality-guard configure` (it updates `.quality-gate.json` and re-renders connected client hooks). Inside agent sessions Tier 1A denies `configure`; ask the user to run these commands in their own shell:

```sh
quality-guard configure --perimeter off --proof-of-done off
quality-guard configure --perimeter full --proof-of-done diff-only
```

4. Change the **global** perimeter preset (machine config `~/.config/agent-quality-gate/config.json` plus installed AGY plugin `hooks.json`) with `--global`; this must also be run by the user in their own shell:

```sh
quality-guard configure --global --perimeter off
quality-guard configure --global --perimeter agent-configs
quality-guard configure --global --perimeter strict-home
```

5. In `--proof-of-done receipt` mode, run the configured check through `quality-guard run-check` so a SHA-256 receipt is written for the current worktree before ending the turn:

```sh
quality-guard run-check
```

   - `quality-guard run-check` writes worktree SHA-256 receipts to `~/.local/state/agent-quality-gate/receipts/` and runs a fail-fast pre-flight writability check before invoking the project check command.
   - In Antigravity's default terminal sandbox (`~/.local/` is read-only), `proof_of_done.mode: "receipt"` makes `quality-guard run-check` fail fast with exit `2`: ask the user to allow write access to `~/.local/state/agent-quality-gate` or run `quality-guard run-check` outside the sandbox (never move receipts into `/tmp` or the repository).
