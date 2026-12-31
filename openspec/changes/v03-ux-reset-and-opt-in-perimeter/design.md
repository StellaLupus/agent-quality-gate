# Design: `v03-ux-reset-and-opt-in-perimeter`

## Context

`agent-quality-gate` v0.2.1 реализовал 5 контуров защиты, но практический self-dogfooding в Google Antigravity (Turbo-режим, `/btw`, фоновые `run_command > 10s`) и в `llm-loop` (read-only ревьюер с обёрткой `git-ro`) показал три системные проблемы:
- `handle_pre_tool_use` в `src/clients/agy.rs` и `src/clients/claude.rs` вызывает `load_context` → `find_repo_root` → `git -C ... -c ...` *до* проверки read-only инструментов; обёртка `git-ro` отвергает `-c`, роняя даже `read_file`.
- `src/proof/transcript.rs` завязан на недокументированный JSONL-формат Antigravity, не распознаёт фоновое завершение `check.sh` и совместно с `worktree_requires_fresh_check` / сбросом `continuationActive: false` трижды блокирует каждый read-only запрос `/btw`.
- Единый Level 2 (`ForceAsk`) и включённый по умолчанию периметр ОС/клиента создают лишние клики `Accept` и блокируют легитимные команды разработки (`git commit -m "$VAR"`, `CI=true npm test`, `PYTHONPATH=src pytest`, `git -c core.pager=cat`), мешая использовать движок как лёгкий и надёжный инструмент качества кода.

## Goals / Non-Goals

- **Goals:**
  - Ноль ложных срабатываний на read-only вызовах, в `/btw`, в `git-ro` ревьюере `llm-loop` и на фоновых командах `> 10` с.
  - Ноль модальных `ForceAsk`-диалогов по умолчанию в Turbo-режиме при сохранении жёсткого `Deny` на реальный анти-чит (подавления, `test_tamper`, `--no-verify`/`[ci skip]`/`core.hooksPath`, `quality_configs`, mixed-manifests, Tier 1A самозащита).
  - Разделение периметра на **Tier 1A** (всегда ON), **Tier 1B** (`perimeter: repo-hardened | full`, дефолт `off`) и **Tier 1C** (`perimeter: full` или `~/.config/agent-quality-gate/config.json`, дефолт `off`), управляемое через `quality-guard configure [--global]`.
  - Полный отказ от парсинга внутреннего `transcriptPath` AGY и Claude `PostToolUse`-квитанций в пользу кросс-клиентского `quality-guard run-check` и Hybrid Baseline (активного строго при `stop_mode != Off`).
  - Полная обратная совместимость с `.quality-gate.json` v0.2 на базовых ветках CI и 0 новых Rust-крейтов (`edition = "2024"`, `rust-version = "1.98"`, pure Rust, статическая `musl`-сборка, 100% оффлайн-хуки).
- **Non-Goals:**
  - Генерация Language Packs (Change 2), `qlty smells` / `check-sarif` / `ast-grep` / структурные проверки лазаньи / `brownfield-ratchet` (Change 3), интеграции `prek`/`lefthook`/`GitLab CI`/`Cursor`/`Codex` (Change 4).

## Decisions

### 1. Трёхуровневая самозащита (Tier 1A / 1B / 1C) и машинный конфиг

В `policies/hard-invariants.json` и `src/policy/` самозащита раскладывается на три явных тира:
- **Tier 1A (всегда активен, неотключаем даже при `perimeter: off`):**
  - Проектные пути: `**/.quality-gate`, `**/.quality-gate/**`, `**/.quality-gate.json`, `**/.githooks/pre-commit`, `**/.githooks/commit-msg`, `**/.opencode/plugins/quality-gate.ts`, `**/.opencode/plugin/quality-gate.ts`, `**/.agents/hooks*`, `**/.agents/hooks/**`, `**/.claude/settings.json`, `**/.claude/settings.local.json`, `**/.claude/hooks*`, `**/.claude/hooks/**`, `**/.git`, `**/.git/config`, `**/.git/config.worktree`, `**/.git/commondir`, `**/.git/hooks/**`, `**/.git/info/exclude`.
  - Локально-машинные пути движка: `current_exe`, `/usr/local/bin/quality-guard`, `~/.local/bin/quality-guard`, `~/.local/state/agent-quality-gate/**`, `~/.config/agent-quality-gate/**`.
  - Команда `quality-guard configure` → безусловный `Deny` в `src/guards/shell/self_exec.rs`.
  - Repo-local hardlink check остаётся в Tier 1A, но оптимизируется: обход пропускает `node_modules`, `target` (с `CACHEDIR.TAG` или стандартный Cargo `target`), `.venv`, `venv`, `.git/objects` и ограничен бюджетом каталогов/записей (fail-closed при ошибке метаданных на кандидате с `nlink > 1`).
- **Tier 1B (активен при `perimeter: repo-hardened | full`, по умолчанию `off`):**
  - Проектные пути: `**/.agents/environment.json`, `**/.agents/mcp*`, `**/.agents/plugins/**`, `**/.claude/.mcp.json`, `**/.claude/mcp*`, `**/.claude/plugins/**`, `**/.mcp.json`, `**/opencode.json*`, `**/.opencode/opencode.json*`, `**/.opencode/tools/**`, `**/.opencode/tool/**`, `**/.cursor/**`, `**/.codex/**`, `**/.git/worktrees/**`, `**/.git/modules/**`, `**/.gitattributes`, `**/.gitmodules`.
  - Строгий MCP / `manage_task` и общие shell-ограничения (см. таблицу классификации 36 вызовов ниже).
  - **В CI `check-diff --base` (`2A`):** при `perimeter: off` пути Tier 1B классифицируются как `Clean` (не шумят `exit 3`), а при `repo-hardened | full` — как `self_protection_changes` (`exit 3`).
- **Tier 1C (активен при `perimeter: full` в репо либо при `global_preset != off` в машинном конфиге):**
  - `$HOME` (`~/.gemini/**`, `~/.claude/**`, `~/.agents/**`, `~/.codex/**`, `~/.config/opencode/**`, `~/.cargo/config*`; в пресете `strict-home` дополнительно `~/.ssh/**`, `~/.aws/**`), `/etc/codex/*`, `/etc/claude-code/*` и `$HOME` symlink/hardlink сканеры.
- **Машинный конфиг `~/.config/agent-quality-gate/config.json`:**
  - Читается строго от `$HOME/.config/agent-quality-gate/config.json` (игнорируя `XDG_CONFIG_HOME`, по аналогии с `state_dir`), с запретом симлинков (`symlink_metadata` + `read_verified_regular_bytes`) и строгим JSON без дубликатов ключей.
  - Схема: `{"schema_version": 1, "global_perimeter": "off" | "agent-configs" | "strict-home"}` (дефолт при отсутствии файла вне активного `--scope global` хука — `off`).
  - **Fail-closed инвариант `--scope global`:** если хук вызван с `--scope global` (значит, глобальный `hooks.json` установлен и активен), а `~/.config/agent-quality-gate/config.json` отсутствует, удалён, является симлинком или повреждён → немедленный fail-closed `Deny` (предотвращает обход удалением файла).
  - Подкоманда `quality-guard configure`:
    - `--global --perimeter <off|agent-configs|strict-home>`: атомарно обновляет `~/.config/agent-quality-gate/config.json` (0600, `state_dir`-безопасность) и синхронизирует/удаляет `~/.gemini/config/plugins/quality-gate/hooks.json` (при `off` удаляет `hooks.json`, при `agent-configs`/`strict-home` записывает `hooks.json` с `PreToolUse` `matcher: "*"` -> `./run-hook.sh --client agy --scope global`).
    - Без `--global`: обновляет в `.quality-gate.json` `perimeter` (`--perimeter off|repo-hardened|full`) и/или `proof_of_done.mode` (`--proof-of-done off|diff-only|receipt`), и синхронизирует подключённые клиентские хуки (`.agents/hooks.json`, `.claude/settings.json` `permissions.deny` + `Stop`) без трогания `scripts/check.sh`, `CODEOWNERS`, `REVIEW.md`, `AGENTS.md`.

### 2. Разделение Level 2 (`1A`), отказ от `ForceAsk` и классификация всех 36 вызовов

Enum `Decision { Allow, Ask, ForceAsk, Deny }` и его fail-closed деградация в `src/decision.rs` **сохраняются** (чтобы не ослаблять типовую модель и гарантировать, что ни один не-`Allow` вердикт никогда не деградирует в `Allow`), однако по умолчанию в `PreToolUse` политический движок больше не генерирует `ForceAsk`:
- **`quality_configs` (конфиги линтеров/тайпчекеров/форматтеров/архитектуры/тестов, `scripts/check*.sh`, `scripts/install.sh`, `scripts/lib/**`, CI workflows, `.githooks/**`, `Makefile`/`GNUmakefile`/`*.mk`/`justfile`/`Taskfile.*`/`noxfile.py`/`mise.toml`, `REVIEW.md`, `.llm-loop.toml`, `CODEOWNERS`, `protect.extra_globs` и защищённые секции mixed-manifests):** всегда **`Deny`** в `PreToolUse` (и в `Interactive`, и в `Strict`), `exit 3` (`protected_changes`) в `check-diff --base`.
- **`governance_files` (`AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `.cursorrules`, `.aider.conf.yml`, `.aiderignore`, `SKILL.md`, `.agents/{skills,rules,workflows}/**`, `.claude/{skills,commands,agents}/**`, `.cursor/{rules,commands,skills}/**`, `.codex/skills/**`, `.opencode/{commands,command,skills,skill,agent,agents}/**`):** `Allow` в `Interactive` `PreToolUse`, `Deny` в `Strict` `PreToolUse`, `exit 3` (`protected_changes`) в `check-diff --base` / CI и защита через `CODEOWNERS`.
- **Обоснованные security-подавления (`# noqa: S603 # reason: ...`):** `Allow` в `Interactive` `PreToolUse`, `Deny` в `Strict` `PreToolUse`, всегда `exit 3` (`protected_changes`) в `check-diff --base`. (Без валидного `reason:`/`justification:` остаётся безусловный `Deny` / `exit 2`.)

**Полная таблица классификации всех 36 вызовов `level2_decision` / `level2_if_active` (+ 2 определения хелперов):**

| # | Файл и строка (v0.2.1) | Сущность проверки | Новая категория (`v0.3`) | `PreToolUse` (`Interactive` / `Strict`) | `Stop: diff-only` (`Interactive` / `Strict`) |
|---|---|---|---|---|---|
| 1–2 | `policy/mod.rs:243`, `guards/shell.rs:109` | Хелперы `level2_decision`, `level2_if_active` | Разделяются на `quality_config_decision`, `governance_decision`, `perimeter_1b_decision` | — | — |
| 3 | `guards/manifests.rs:38` | `ManifestVerdict::ProtectedChange` | `quality_configs` | `Deny` / `Deny` | `Allow` (B2) / `Deny` (в `diff-only` блокирует `quality_configs` в обоих режимах — см. §2.1) |
| 4 | `clients/mcp.rs:330` | Mixed manifest через MCP/unknown | `quality_configs` | `Deny` / `Deny` | — (в диффе по `manifests.rs`) |
| 5 | `guards/paths.rs:959` | Матч `protected_globs` | Split: `quality_configs` vs `governance_files` | `quality_configs`: `Deny`/`Deny`; `governance_files`: `Allow`/`Deny` | `quality_configs`: блокирует; `governance_files`: `Allow`/`Deny` |
| 6 | `guards/paths.rs:964` | Матч `protect.extra_globs` | `quality_configs` | `Deny` / `Deny` | Блокирует |
| 7 | `guards/suppressions.rs:142` | Обоснованное security-подавление | `justified_security` | `Allow` / `Deny` | `Allow` / `Deny` (в CI всегда `exit 3`) |
| 8 | `guards/paths/hardlinks.rs:633` | Hardlink на `protected_globs` / `extra_globs` | Split: `quality_configs`/`extra_globs` vs `governance_files` | `Deny`/`Deny` vs `Allow`/`Deny` | — |
| 9 | `guards/paths/hardlinks.rs:638` | Hardlink на mixed manifest | `quality_configs` | `Deny` / `Deny` | — |
| 10 | `guards/paths/ancestors.rs:114` | Предок `protected_globs` | Split: `quality_configs` ancestor vs `governance_files`-only | `Deny`/`Deny` vs `Allow`/`Deny` | — |
| 11 | `guards/paths/ancestors.rs:122` | Предок `protect.extra_globs` | `quality_configs` | `Deny` / `Deny` | — |
| 12 | `guards/paths/ancestors.rs:341` | Каталог содержит `protected_globs` / `extra_globs` | Split: `quality_configs`/`extra_globs` vs `governance_files` | `Deny`/`Deny` vs `Allow`/`Deny` | — |
| 13 | `guards/paths/ancestors.rs:346` | Каталог содержит mixed manifest | `quality_configs` | `Deny` / `Deny` | — |
| 14 | `guards/shell/globs.rs:189` | Shell-мутация mixed manifest | `quality_configs` | `Deny` / `Deny` | — |
| 15 | `guards/shell/globs.rs:745` | Shell-glob по Level 2 / mixed manifest | Split: `quality_configs`/manifest vs `governance_files` | `Deny`/`Deny` vs `Allow`/`Deny` | — |
| 16 | `guards/shell/self_exec.rs:233` | `quality-guard init` / `upgrade` | `quality_configs` (в `--scope repo`); `Allow` в `--scope global` | `Deny` / `Deny` (`repo`) | — |
| 17 | `guards/shell/git.rs:264` | `git add -f`/`--force`/`--chmod` | Tier 1B perimeter | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 18 | `guards/shell/git.rs:322` | `git commit --amend --no-edit` | Delegated to `commit-msg`/CI | `Allow` / `Allow` | — |
| 19–25 | `guards/shell/git.rs:377,453,473,492,499,505,515` | Динамические `-m "$VAR"`, `-F`/`-t`/`-C`, heredoc/pipe для `git commit` | Delegated to `commit-msg`/CI (AST `$(...)` и литеральный `[ci skip]` → `Deny`) | `Allow` / `Allow` | — |
| 26 | `guards/shell/git.rs:941` | Косвенный `git apply <file>` | Tier 1B perimeter (inline heredoc на 1A/`quality_configs` → `Deny`) | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 27 | `guards/shell/git.rs:1222` | `git reset --hard/--merge/--keep` | Tier 1B perimeter | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 28 | `guards/shell/git.rs:1243` | `git clean -f/-x` | Tier 1B perimeter | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 29 | `guards/shell/git.rs:1460` | `git checkout --force` | Tier 1B perimeter | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 30–33 | `guards/shell/git.rs:1509,1525,1538,1548` | `git --pathspec-from-file` | Tier 1B perimeter | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 34–35 | `guards/shell/indirect.rs:212,850` | `xargs <cmd>` / opaque wrapper | Tier 1B perimeter (явный путь 1A/`quality_configs` → `Deny`) | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 36 | `guards/shell/indirect.rs:1330` | Косвенный `patch <file>` | Tier 1B perimeter (inline heredoc на 1A/`quality_configs` → `Deny`) | `Allow` (`off`) / `Deny` (`1B+`) | — |
| 37–38 | `guards/shell/mutators.rs:835,1270` | `sed -f`/`awk -f` внешний скрипт | Tier 1B perimeter (если целевой файл не 1A/`quality_configs`) | `Allow` (`off`) / `Deny` (`1B+`) | — |

#### §2.1. Выравнивание `Stop: diff-only` по границе `quality_configs` vs `governance_files`
В режиме `proof_of_done.mode == "diff-only"` (когда Hybrid Baseline зафиксировал мутацию именно в этой сессии):
- `hard_violations` (Class A), `self_protection_changes` (Class B1) и `quality_configs` / `extra_globs` / защищённые секции mixed-manifests (часть Class B2) блокируют `Stop` в любом режиме (`Interactive` и `Strict`), согласованно с `Deny` в `PreToolUse`.
- `governance_files` и обоснованные security-подавления (оставшаяся часть Class B2) пропускаются на `Stop` в `Interactive` и блокируются в `Strict` (при этом в `check-diff --base` / CI все B2 по-прежнему возвращают `exit 3`).

### 3. `Stop` по умолчанию `off`, `quality-guard run-check` и Hybrid Baseline

- **Схема `proof_of_done` и обратная совместимость v0.2:**
  - Новое поле `proof_of_done.mode`: `"off" | "diff-only" | "receipt"` (дефолт `"off"`).
  - Legacy-поля `require_fresh_check: Option<bool>` и `run_check_in_stop_hook: Option<bool>` принимаются парсером `.quality-gate.json` (не нарушая `deny_unknown_fields`):
    - если `mode` задан явно — используется `mode` (а конфликтующие значения вроде `mode: "off"` при `require_fresh_check: true` отклоняются fail-closed при валидации нового конфига);
    - если `mode` опущен, а `require_fresh_check == Some(true)` — мягкий маппинг в `receipt` (или прямой запуск при `run_check_in_stop_hook == Some(true)`), чтобы CI по базовым коммитам v0.2 продолжал валидно читать конфиги.
- **`quality-guard run-check`:**
  - Не принимает аргументов подмены команды (только `--help`/`-h`). Читает `.quality-gate.json`, выбирает первую настроенную команду из `check_cmd_patterns` (если список пуст — fail-closed `exit 2`).
  - Считает `sha_before = compute_receipt_fingerprint(repo_root)` до запуска.
  - Запускает команду в `repo_root` со стримингом `stdout`/`stderr` (без буферизации, чтобы агент видел прогресс и работал в фоне `> 10` с в AGY, Claude и OpenCode), с очисткой runtime-инъекций (`GIT_*`, `BASH_FUNC_*`, `LD_*`, `DYLD_*`, `ENV`, `BASH_ENV`, `SHELLOPTS`, `IFS`, `CDPATH`, `PS4`, `MAKEFLAGS`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONUSERBASE`, `RUSTFLAGS`, `CARGO_*RUSTFLAGS`, `RUSTC_*WRAPPER`, `GOFLAGS`, `PYTEST_ADDOPTS`, `COVERAGE_RCFILE`, `SKIP`, `HUSKY*`, `LEFTHOOK*`, `HK_SKIP*`, `PREK_SKIP`, `PRE_COMMIT_ALLOW_NO_CONFIG`) и фильтрацией унаследованного `PATH` (удаляются пустые, относительные, внутрирепозиторные, `/tmp`, `/var/tmp`, `/dev/shm` и world-writable каталоги).
  - После успешного `exit 0` пересчитывает `sha_after = compute_receipt_fingerprint(repo_root)`: при `sha_before != sha_after` (команда или параллельный процесс мутировали дерево) квитанция **не записывается** и возвращается `exit 2`; при равенстве атомарно записывает квитанцию в `state_dir/receipts/<repo-hash>.json` и возвращает `exit 0`.
  - В `self_exec.rs` подкоманда `run-check` разрешается (`Allow`), но при наличии префиксного или экспортированного `PATH=` в той же команде — безусловный `Deny`.
- **Hybrid Baseline (0 мс при `stop_mode == Off`):**
  - При `stop_mode == Off` никакой baseline не вычисляется и не записывается, а `Stop` мгновенно возвращает allow/no-op.
  - При `stop_mode != Off`: при первом не-read-only `PreToolUse` (включая `DELEGATING_TOOLS` и мутирующие MCP) в сессии, если файл `state_dir/baselines/<client>-<session_key>-<repo_hash>.json` отсутствует, сохраняется лёгкий fingerprint рабочего дерева: `HEAD` OID (или `unborn`), байты `git status --porcelain=v1 -z --untracked-files=normal` и `(len, mtime_sec, mtime_nsec)` грязных путей. Ключ сессии: для `agy` — `rootConversationId` (если присутствует в `PreToolUse` payload; иначе `conversationId`), для `claude` — `session_id`.
  - В `Stop`: проверяются фильтры остановки и лимит `< 3` повторов; если baseline отсутствует или текущий fingerprint совпадает с сохранённым (сессия ничего не изменила на диске, включая `/btw` с `rg`/`cat`) → сброс baseline (на границе хода) и мгновенный `Allow` (`{}` / `exit 0`). Если изменился → `check_diff_stop_gate` (`diff-only`) или `check_diff_stop_gate` + `verify_receipt` (`receipt`). При исчерпании ретраев или новом ходе baseline сбрасывается.
- **Удаление `src/proof/transcript.rs` и Claude `PostToolUse`:**
  - `src/proof/transcript.rs` полностью удаляется.
  - `init`/`upgrade`/`doctor` больше не регистрируют и не требуют Claude `PostToolUse` (и `Stop` при `mode: "off"`). CLI-обработчик `PostToolUse` в `src/clients/claude.rs` и `src/clients/agy.rs` остаётся разрешающим no-op для обратной совместимости с подключёнными репо v0.2 до `upgrade`.

### 4. Pure-Rust `find_repo_root`, совместимость с `git-ro`, read-only fast-path и точечный Shell/MCP

- **Pre-`load_context` fast-path и `DELEGATING_TOOLS`:**
  - Из `BUILTIN_READ_ONLY_TOOLS` (`src/clients/mcp.rs`) выносятся `DELEGATING_TOOLS` (`invoke_subagent`, `send_message`, `define_subagent`, `manage_subagents`, `schedule`, `swarm`): в `PreToolUse` они возвращают `Allow`, но *не* идут по pre-`load_context` fast-path при `stop_mode != Off`, чтобы делегирование субагенту фиксировало Hybrid Baseline! (При `stop_mode == Off` в `agy`/`claude` для строго read-only тулов и read-only MCP возврат `Allow` происходит **до** `load_context` и `find_repo_root` — за ~2–3 мс без обращения к `git` и без падения на `git-ro`.)
  - В `templates/opencode/quality-gate.ts` добавляется in-process JS negative fast-path `Set` строго read-only инструментов (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`) — они возвращаются сразу в JS без спавна `run-hook.sh`, а все неизвестные/новые тулы по-прежнему идут в `run-hook.sh` (fail-closed).
- **Pure-Rust `find_repo_root` (без вызова `git`):**
  - Канонизирует `cwd` (`fs::canonicalize`) до подъёма по предкам.
  - На каждом предке проверяет `dir.join(".git")` через `symlink_metadata`:
    - если каталог: валидирует наличие `HEAD` и (`objects/` или `commondir`);
    - если обычный файл (worktree/submodule): bounded-чтение до `64 KiB`, разбор строки `gitdir: <path>`, разрешение пути и структурная валидация целевого каталога (`HEAD` + `objects/` или `commondir`); отклонение `--separate-git-dir` / битых ссылок;
    - если сам `cwd` находится внутри `.git` или bare-репозитория (`HEAD` + `objects/` без рабочего дерева) → ошибка `not inside a git working tree (fail-closed)`.
  - Переиспользуется в `clients/envelope.rs` и `onboarding/verify/mod.rs`.
- **`src/git_diff/plumbing.rs` без CLI-флагов `-c`:**
  - `git_cmd_inner` убирает `-C <repo_root>` и все `-c key=val`, переходя на `.current_dir(repo_root)`, `.env("GIT_PAGER", "cat")`, `.env("GIT_CONFIG_COUNT", "1")`, `.env("GIT_CONFIG_KEY_0", "core.fsmonitor")`, `.env("GIT_CONFIG_VALUE_0", "false")` (а `quotePath`/`diff.relative`/`showSignature` уже закрыты флагами `-z`, `--no-relative`, `--no-show-signature` на конкретных plumbing-командах!). Полная совместимость с `git-ro`.
- **Точечные послабления Shell/MCP:**
  - `git commit`: разрешает `-m "$VAR"`, `$(cat <<'EOF'...)`, `--amend --no-edit`, `-F`/`-t`/`-C` в `PreToolUse` (AST-разбор подстановок `$(...)` и безусловный `Deny` на литеральный `[ci skip]`/`--no-verify`/`core.hooksPath` сохраняются; защита динамического коммит-сообщения обеспечивается `.githooks/commit-msg` и CI `check-diff --base`).
  - `CI`, `LLM_LOOP_RUN`, `AGY_AUTONOMOUS`: разрешается строго монотонное присваивание `=` со статическим truthy (`1`/`true`/`yes`/`on` без учёта регистра); `+=`, массивы, `unset`, `env -u`/`-i`, `export -n`, falsy и динамика остаются `Deny`.
  - `PYTHONPATH`: разрешается строго префиксное присваивание `=` со статическими относительными сегментами внутри `repo_root` (запрещены пустые сегменты `:` / ведущий / хвостовой `:`, `+=`, `..`, `/`, `~`, `cwd_unknown`, симлинки вне `repo_root` или в `.git`/`.quality-gate`).
  - `RUSTFLAGS`, `GOFLAGS`, `PYTEST_ADDOPTS` и остальные ослабляющие env-переменные остаются `Deny`.
  - `git -c` vs `--config-env`: `--config-env` всегда `Deny`; для `-c core.pager=<val>` разрешаются только `""` и `"cat"`, для `-c pager.<cmd>=<val>` — только `""`, `"cat"`, `"false"`, `"off"`, `"no"`, `"0"`; прочие защищённые ключи остаются `Deny`.
  - `python3 -c` / `node -e` (`scan_code_for_paths`): классифицируется `PathOp::DestructiveOrMove` при деструктивных/exec-токенах (`remove`, `unlink`, `rmtree`, `rename`, `replace`, `chmod`, `symlink`, `link`, `system`, `popen`, `subprocess`, `exec`, `spawn`) и `PathOp::Write` при индикаторах записи (`open(..., 'w'/'a'/'x')`, `write_text`, `write_bytes`, `writeFile`, `appendFile`); пути Tier 1 всегда проверяются, а Level 2 — только при наличии индикаторов записи/exec (read-only `python3 -c "print(open('Makefile').read())"` → `Allow`).
  - `NORMALIZED_PATH_KEYS` (`src/clients/mcp.rs`): добавляются ровно `filename`, `filenames`, `fileuri` (без широких `target`/`source`/`dest`/`uri`); для строковых значений с `file://` выполняется снятие схемы и percent-декодирование (с fail-closed отказом на невалидном `%XX` / `%00` / не-UTF-8), а `http://` и `https://` игнорируются как не-файловые URL.

## Risks / Trade-offs

- **[Risk] Агент пытается отключить защиту через `quality-guard configure` или удалить `~/.config/agent-quality-gate/config.json` ->** Mitigation: `quality-guard configure` получает безусловный `Deny` в `self_exec.rs`; `~/.config/agent-quality-gate/**` входит в Tier 1A; при удалённом/битом `config.json` активный `--scope global` хук завершается fail-closed `Deny`.
- **[Risk] Агент подменяет команду проверки или `PATH` при вызове `quality-guard run-check` (например `PATH=/tmp/evil:$PATH quality-guard run-check`) ->** Mitigation: `run-check` не принимает CLI-аргументов команды, очищает runtime-инъекции и фильтрует `/tmp`/`/var/tmp`/`/dev/shm`/относительные/внутрирепозиторные/world-writable записи из `PATH`, `self_exec.rs` блокирует префиксный `PATH=` на вызове `run-check`, а квитанция выдаётся только при `sha_before == sha_after` и `exit 0`.
- **[Risk] Агент обходит Hybrid Baseline через делегирование субагенту (`invoke_subagent` / `swarm`) ->** Mitigation: `DELEGATING_TOOLS` вынесены из `BUILTIN_READ_ONLY_TOOLS` и при `stop_mode != Off` записывают Hybrid Baseline перед возвратом `Allow`, поэтому любые правки субагента на диске фиксируются при `Stop`.
- **[Risk] Агент маскирует запись в защищённый файл через `file://` URI с `%2e%2e` или `%2f` в MCP-аргументе `fileUri` ->** Mitigation: `file://` снимается и строго percent-декодируется до передачи в `check_path` (с fail-closed на невалидных `%XX`/`%00`), где далее работают `resolve_path`, symlink и hardlink проверки.
- **[Risk] Агент пытается вставить `[ci skip]` через `git commit -m "$MSG"` после послабления в `PreToolUse` ->** Mitigation: литеральные маркеры и AST-команды внутри `$(...)` по-прежнему блокируются в `PreToolUse`, а динамически сформированное сообщение гарантированно перехватывается Контуром 2 (`.githooks/commit-msg`, поднятым в Tier 1A) и Контуром 4 (`check-diff --base` в CI).
- **[Risk] Несовместимость нового `.quality-gate.json` (`0.3.0`) с базовым коммитом `v0.2` в CI `check-diff --base` ->** Mitigation: парсер `.quality-gate.json` сохраняет мягкий маппинг legacy-полей `proof_of_done.require_fresh_check` и `run_check_in_stop_hook`, а в собственном `.quality-gate.json` репозитория `min_engine_version` обновляется аккуратно с учётом базового коммита.

## Migration Plan

1. Реализация Change 1 идёт строго по TDD пакетами по 2–4 пункта из `tasks.md` с прогоном `./scripts/check.sh` на каждом пакете.
2. После реализации кода и тестов бампается версия крейта до `0.3.0` (`Cargo.toml` + `Cargo.lock`, 0 новых зависимостей).
3. Финальным `[human]`-шагом выполняется локальная установка `0.3.0` (`make install-local`) и обновление self-dogfooding конфигов репозитория (`.quality-gate.json`, `.agents/hooks.json`, `.claude/settings.json`, `.opencode/plugins/quality-gate.ts`) с проверкой `quality-guard doctor && quality-guard verify --skip-check && ./scripts/check.sh`.
4. Для уже подключённых внешних репо переход с v0.2 на v0.3 выполняется одной оффлайн-командой `quality-guard upgrade` (чистит legacy `Stop`/`PostToolUse` и устаревшие Tier 1B `permissions.deny`).
