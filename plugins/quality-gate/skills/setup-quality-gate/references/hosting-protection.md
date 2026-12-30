# Hosting Protection, `CODEOWNERS` & Offline Upgrade Reference

Use this reference in **Phase 5** of [SKILL.md](../SKILL.md) to enforce Contour 4 (server-side CI + branch protection) and maintain managed files offline.

## 1. Required `CODEOWNERS` Protection

`quality-guard init` generates and maintains the `# BEGIN quality-gate` / `# END quality-gate` block in the forge-specific `CODEOWNERS` file covering CI workflows, `.quality-gate.json`, `.quality-gate/`, `scripts/check*.sh`, `scripts/install.sh`, `.githooks/`, `.agents/`, `.claude/`, `.opencode/`, `AGENTS.md`, `REVIEW.md`, `CODEOWNERS`, and stack linter configs.

Path and syntax differ by forge:

- **GitHub** (`.github/CODEOWNERS`, or existing root `CODEOWNERS` / `docs/CODEOWNERS` — leading `/` and `**/` globs):

```text
/.github/ @your-org/maintainers
/.quality-gate.json @your-org/maintainers
/.quality-gate/ @your-org/maintainers
/scripts/check*.sh @your-org/maintainers
/scripts/install.sh @your-org/maintainers
/.agents/ @your-org/maintainers
/.claude/ @your-org/maintainers
/.opencode/ @your-org/maintainers
/.githooks/ @your-org/maintainers
**/AGENTS.md @your-org/maintainers
**/REVIEW.md @your-org/maintainers
**/CODEOWNERS @your-org/maintainers
```

- **Forgejo** (`.forgejo/CODEOWNERS` — regex patterns):

```text
^\.forgejo/ @your-org/maintainers
^\.quality-gate\.json$ @your-org/maintainers
^\.quality-gate/ @your-org/maintainers
(^|/)scripts/check[^/]*\.sh$ @your-org/maintainers
(^|/)scripts/install\.sh$ @your-org/maintainers
^\.(agents|claude|opencode|githooks)/ @your-org/maintainers
(^|/)(AGENTS|REVIEW)\.md$ @your-org/maintainers
(^|/)CODEOWNERS$ @your-org/maintainers
```

- **GitVerse** (`.gitverse/CODEOWNERS` — relative paths without leading `/`):

```text
.gitverse/ @your-org/maintainers
.quality-gate.json @your-org/maintainers
.quality-gate/ @your-org/maintainers
scripts/check*.sh @your-org/maintainers
scripts/install.sh @your-org/maintainers
.agents/ @your-org/maintainers
.claude/ @your-org/maintainers
.opencode/ @your-org/maintainers
.githooks/ @your-org/maintainers
AGENTS.md @your-org/maintainers
REVIEW.md @your-org/maintainers
CODEOWNERS @your-org/maintainers
```

Local hooks and `PreToolUse` prevent accidental agent tampering; server-side branch protection + `CODEOWNERS` is the authoritative enforcement boundary.

## 2. Required Status Check (`ci-gate`)

Across all three forges, the managed Contour 4 workflow exposes a single aggregating check named **`ci-gate`** that requires both `policy-guard` and `ci-security` (`gitleaks`/`zizmor`/`actionlint`) to pass.

- Always require **`ci-gate`** in branch protection (not `policy-guard` alone, which would allow PRs with failing `ci-security` to merge).
- If `quality-guard init` reported a collision with an existing external `ci-gate` job and renamed the aggregator to `quality-gate`, require **`quality-gate` alongside existing `ci-gate`** (not instead of it).

## 3. GitHub (Rulesets & Branch Protection)

Prefer **Repository Rulesets** (Settings -> Rules -> Rulesets -> New branch ruleset) targeting the default branch (`main`):

- **Restrict deletions** and **Block force pushes**: enabled.
- **Require a pull request before merging**:
  - Required approvals: `>= 1`.
  - **Require review from Code Owners**: enabled.
  - **Dismiss stale pull request approvals when new commits are pushed**: enabled.
- **Require status checks to pass**:
  - Add **`ci-gate`** (and **`quality-gate`** alongside existing `ci-gate` on external `ci-gate` collision) and enable **Require branches to be up to date**.
- Classic **Branch Protection** (Settings -> Branches -> Add branch protection rule) supports the same toggles if Rulesets are unavailable on the repository plan.

Example user-run `gh api` command to inspect existing Rulesets before applying changes:

```sh
gh api repos/{owner}/{repo}/rulesets
```

## 4. Forgejo

Configure **Settings -> Branches -> Add New Rule** for the default branch (`main`):

- Enable **Enable Push -> Whitelist restricted pushes** (or disable direct pushes so changes go through PRs).
- Enable **Require Pull Request Reviews**, set **Required Approvals >= 1**, enable **Dismiss Stale Approvals**, and enable **Require Review from Code Owners** (uses `.forgejo/CODEOWNERS`).
- Enable **Enable Status Check** and require **`ci-gate`** (and **`quality-gate`** alongside existing `ci-gate` on collision) from `.forgejo/workflows/quality-gate.yml`.
- For self-hosted or air-gapped Forgejo runners, set `QUALITY_GUARD_MIRROR_URL` in repository/organization variables to point at your internal release mirror hosting `SHA256SUMS` and archives.

## 5. GitVerse

Configure **Settings -> Repository -> Branch Protection** for the default branch (`main`):

- Block direct pushes and force pushes to `main`.
- Require Pull Request review with `>= 1` approval and `CODEOWNERS` approval enabled (uses `.gitverse/CODEOWNERS`).
- Require the aggregating CI status check **`ci-gate`** (and **`quality-gate`** alongside existing `ci-gate` on collision) from `.gitverse/workflows/quality-gate.yml`.
- For isolated corporate networks, configure `QUALITY_GUARD_MIRROR_URL` so CI and `install.sh` fetch verified release artifacts from the internal mirror.

## 6. Offline Upgrades (`quality-guard upgrade`)

When a newer `quality-guard` binary is installed on the machine, update repository-managed files (shims, `.githooks/*`, client hook configs, managed CI templates) **strictly offline**:

```sh
# Preview planned changes without modifying files:
quality-guard upgrade --dry-run

# Machine-readable dry-run report:
quality-guard upgrade --dry-run --json

# Apply offline updates to managed files:
quality-guard upgrade
```

After upgrading, re-run the Phase 4 verification chain from the repository root:

```sh
quality-guard doctor && quality-guard verify --skip-check && ./scripts/check.sh
```
