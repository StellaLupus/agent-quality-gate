# Proposal

## Why

Боевой self-dogfooding `agent-quality-gate` v0.2.1 выявил три системных UX-проблемы, мешающих повседневной работе в Antigravity (включая Turbo-режим и `/btw`) и автономному конвейеру `llm-loop`:
1. **Конфликт `PreToolUse` с `read_file` и `git-ro`:** адаптеры вызывают `load_context` → `find_repo_root` → `git -C ... -c core.fsmonitor=false ...` *до* проверки read-only инструментов; в read-only ревьюере `llm-loop` обёртка `git-ro` запрещает `-c`, из-за чего fail-closed блокировал даже `read_file`.
2. **Сломанный и хрупкий `Stop`-хук в Antigravity:** парсер внутреннего `transcriptPath` не распознаёт уведомления о завершении фоновых `run_command` (> 10 с, например `./scripts/check.sh`), а проверка грязного дерева на диске и сброс счётчика при `continuationActive: false` трижды блокируют каждый вопрос в read-only чате `/btw`.
3. **Продуктовый перекос в «охрану периметра ОС/клиента»:** `ForceAsk` в Turbo-режиме и жёсткие глобальные/репо-ограничения периметра создают лишние клики `Accept` и трение, отвлекая от главной миссии продукта — детерминированного контроля качества кода с тонким анти-читом на границах результата.

Change 1 (`v03-ux-reset-and-opt-in-perimeter`, этап `v0.3` в `design.md` §11) переводит движок на Turbo-friendly UX по умолчанию, выносит охрану периметра ОС и расширенный периметр репозитория в строго opt-in режимы (`quality-guard configure`), заменяет хрупкий `transcriptPath` на кросс-клиентский `quality-guard run-check` + Hybrid Baseline и устраняет несовместимость с `git-ro`, подготавливая фундамент для Language Packs (Change 2) и `qlty smells` / `ast-grep` / `brownfield-ratchet` (Change 3).

## What Changes

- **Трёхуровневая самозащита и опциональный периметр (`Tier 1A` / `1B` / `1C`):**
  - **Tier 1A (минимальная самозащита движка, всегда ON даже при `perimeter: off`):** `.quality-gate`, `.quality-gate/**`, `.quality-gate.json`, `.githooks/pre-commit`, `.githooks/commit-msg` (подняты с Уровня 2), `.opencode/plugins/quality-gate.ts`, `.opencode/plugin/quality-gate.ts` (сужены с `.opencode/plugins/**`), `.agents/hooks*`, `.agents/hooks/**`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks*`, `.claude/hooks/**`, `**/.git`, `**/.git/config`, `**/.git/config.worktree`, `**/.git/commondir`, `**/.git/hooks/**`, `**/.git/info/exclude`, `current_exe` + установленные пути `quality-guard`, `~/.local/state/agent-quality-gate/**`, `~/.config/agent-quality-gate/**`, безусловный `Deny` на `quality-guard configure` в `self_exec.rs` и repo-local hardlink check (с пропуском `node_modules`, `target` с `CACHEDIR.TAG`, `.venv`, `.git/objects` и бюджетом обхода).
  - **Tier 1B (периметр репо, `perimeter: repo-hardened | full`, дефолт `off`):** `.agents/{environment.json,mcp*,plugins/**}`, `.claude/{.mcp.json,plugins/**}`, `.mcp.json`, `opencode.json*`, `.opencode/tools/**`, `.cursor/**`, `.codex/**`, `.git/{worktrees,modules}/**`, `.gitattributes`, `.gitmodules`, строгий MCP / `manage_task`, общие shell-ограничения (`git reset --hard`, `git clean -f`, `git checkout --force`, `git add -f`, `xargs`, внешние `patch`/`git apply`/`sed -f`/`awk -f`/`--pathspec-from-file`). В CI `check-diff --base` при `perimeter: off` классифицируются как `Clean` (`2A`), а при `repo-hardened | full` — `exit 3`.
  - **Tier 1C (периметр ОС / `$HOME`, `perimeter: full` или `configure --global`, дефолт `off`):** `$HOME` (`~/.gemini`, `~/.claude`, `~/.codex`, `~/.cargo/config`, опц. `~/.ssh`/`~/.aws`), `/etc/*`, `$HOME` symlink/hardlink сканеры.
  - **Машинный конфиг и глобальный плагин:** `~/.config/agent-quality-gate/config.json` (пресеты `off | agent-configs | strict-home`, дефолт `off`, без чтения `XDG_CONFIG_HOME`), управляемый через новую подкоманду `quality-guard configure --global`. `plugins/quality-gate/` поставляется **без `hooks.json`** по умолчанию; `scripts/install.sh` не требует `hooks.json` в архиве и при апгрейде синхронизирует глобальный хук с `~/.config/agent-quality-gate/config.json`. Вызов активного `--scope global` хука при удалённом `config.json` даёт fail-closed `Deny`.
- **Разделение Level 2 и отказ от `ForceAsk` по умолчанию (`1A`):**
  - **`quality_configs` + защищённые секции mixed-manifests → безусловный `Deny` в `PreToolUse`:** все конфиги линтеров/тайпчекеров/форматтеров/архитектуры/тестов, `scripts/check*.sh`, CI workflows, `.githooks/**`, `Makefile`/`justfile`/`Taskfile.*`/`noxfile.py`/`mise.toml`, `REVIEW.md`, `.llm-loop.toml`, `CODEOWNERS`, `protect.extra_globs` (включая `plugins/quality-gate/run-hook.sh` в нашем репо). Ноль модальных `ForceAsk` в Turbo-режиме.
  - **`governance_files` → `Allow` в `Interactive` `PreToolUse`, `Deny` в `Strict`, `exit 3` в CI / `CODEOWNERS`:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.agents/{skills,rules,workflows}/**`, `.claude/{skills,commands,agents}/**`, `.opencode/{skills,commands,agents}/**` (и аналоги).
  - **Обоснованные security-подавления (`# noqa: S603 # reason: ...`):** `Allow` в `Interactive`, `Deny` в `Strict`, всегда `exit 3` в CI (без `reason:` остаётся безусловный `Deny`).
- **`Stop` по умолчанию `off`, `quality-guard run-check` и Hybrid Baseline:**
  - `proof_of_done.mode`: `off | diff-only | receipt` (дефолт `off`), с обратной совместимостью legacy-полей (`require_fresh_check`, `run_check_in_stop_hook`) для CI на базовых коммитах v0.2.
  - Удаляется `src/proof/transcript.rs`; регистрация Claude `PostToolUse` убирается из `init`/`upgrade`/`doctor` (CLI-хэндлер остаётся no-op).
  - Добавляется **`quality-guard run-check`** (выполняет настроенную в `.quality-gate.json` команду без флагов подмены, стримит вывод, проверяет `sha_before == sha_after`, очищает runtime-инъекции и небезопасные сегменты `PATH`, пишет SHA-256 квитанцию в `state_dir`; `self_exec.rs` запрещает префиксный `PATH=` на вызове `run-check`).
  - Добавляется **Hybrid Baseline** (активен только при `stop_mode != Off`, 0 мс при `off`): при первом не-read-only `PreToolUse` (включая `DELEGATING_TOOLS` и мутирующие MCP) сохраняется лёгкий fingerprint (`HEAD` OID + `git status --porcelain=v1 -z` + stat грязных файлов) по ключу сессии; в `Stop` при отсутствии baseline или совпадении fingerprint — мгновенный `Allow` (ноль ложных срабатываний в `/btw` и read-only чатах).
- **Pure-Rust `find_repo_root`, `git-ro`, read-only fast-path и точечный Shell/MCP:**
  - `DELEGATING_TOOLS` выносятся из `BUILTIN_READ_ONLY_TOOLS`; в `agy`/`claude` сохраняется `PreToolUse` `matcher: "*"` с pre-`load_context` fast-path для строго read-only тулов; в `templates/opencode/quality-gate.ts` — in-process JS negative fast-path `Set` строго read-only тулов.
  - Чистый Rust `find_repo_root` (канонизация `cwd`, bounded-чтение `gitdir:` до `64 KiB`, структурная валидация `.git`, отказ на bare-репо и `--separate-git-dir`, переиспользуется в `verify`).
  - В `src/git_diff/plumbing.rs` убираются все CLI-флаги `-c`: переход на `.current_dir(repo_root)`, `GIT_PAGER=cat` и `GIT_CONFIG_COUNT=1` (`core.fsmonitor=false`) — 100% совместимо с `git-ro`.
  - Точечные послабления Shell/MCP: `git commit -m "$VAR"` / `$(cat <<'EOF'...)` / `--amend --no-edit` (`Allow` в `PreToolUse` с сохранением AST-сканирования `$(...)` и `Deny` на литеральный `[ci skip]`/`--no-verify`/`core.hooksPath`), монотонный truthy `CI`/`LLM_LOOP_RUN`/`AGY_AUTONOMOUS`, префиксный bounded relative `PYTHONPATH`, разделение `-c core.pager`/`-c pager.<cmd>` и `--config-env`, `PathOp` для `python3 -c`/`node -e`, расширение `NORMALIZED_PATH_KEYS` (`filename`, `filenames`, `fileuri` + percent-decode `file://`, игнор `http(s)://`).
- **Config-aware `init`, `doctor`, `verify`, `upgrade`, `install.sh` и обновление self-dogfooding:**
  - `init` ставит хуки только для авто-обнаруженных или явно запрошенных `--clients`, берёт дефолтный `--profile` из `inspect.recommended_profile`, поддерживает `--perimeter` и `--proof-of-done`, генерирует Claude `permissions.deny` строго по активному тиру периметра и не регистрирует `Stop`/`PostToolUse` при `off`.
  - `upgrade` чистит устаревшие managed-записи Tier 1B из Claude `permissions.deny` и синхронизирует клиентские хуки с активным `proof_of_done.mode`.
  - `doctor` и `verify` становятся config-aware (двусторонняя канарейка периметра `off / repo-hardened / full`, без обязательных `Stop`/`PostToolUse`/`transcriptPath`).

### Scope & Out of Scope (`design.md` §11)

- **In Scope (`v0.3`, Change 1 of 4, бамп версии до `0.3.0`):** все перечисленные изменения UX-сброса, опционального периметра, `configure`, `run-check`, Hybrid Baseline, pure-Rust `find_repo_root`, `git-ro` совместимости, точечных послаблений Shell/MCP и обновления self-dogfooding в `agent-quality-gate`; **0 новых Rust-крейтов** (`edition = "2024"`, `rust-version = "1.98"`, pure Rust, статическая `musl`-сборка).
- **Out of Scope (последующие этапы `v0.3`):**
  - Change 2 (`v03-code-quality-packs`): генерация Language Packs (`rust`, `ts`, `python`, `go`, `infra`), `@tauri-apps/api` в `inspect`, расширение `REVIEW.md` до 7–8 гейтов.
  - Change 3 (`v03-duplication-ast-grep-and-ratchet`): `qlty smells` + `quality-guard check-sarif`, `ast-grep` паки, структурные проверки лазаньи (`max_dir_depth`, взрыв микро-файлов), `brownfield-ratchet`.
  - Change 4 (`v03-integrations`): `prek`/`lefthook`, `GitLab CI`, адаптеры `Cursor`/`Codex CLI`.

## Capabilities

### New Capabilities
- *(Новые подкоманды `configure` и `run-check` интегрируются в существующие спецификации `policy-engine`, `proof-of-done` и `hook-cli-protocol` без дробления каталога спецификаций.)*

### Modified Capabilities
- `policy-engine`: добавление `perimeter` (`off | repo-hardened | full`), `proof_of_done.mode` (`off | diff-only | receipt`) с legacy-маппингом, машинного конфига `~/.config/agent-quality-gate/config.json` (`off | agent-configs | strict-home`), подкоманды `quality-guard configure [--global]` и fail-closed поведения `--scope global` при удалённом `config.json`.
- `path-self-protection`: трёхуровневая модель Tier 1A / 1B / 1C, поднятие `.githooks/{pre-commit,commit-msg}` в Tier 1A, сужение `.opencode/plugins/quality-gate.ts`, отсечение кэш-каталогов и бюджет в repo-local hardlink check, разделение Level 2 на `quality_configs` (`Deny`) и `governance_files` (`Allow` в `Interactive` / `Deny` в `Strict`).
- `client-hook-adapters`: pre-`load_context` read-only fast-path, вынос `DELEGATING_TOOLS` из `BUILTIN_READ_ONLY_TOOLS`, pure-Rust `find_repo_root` без `git -c`, отказ от `ForceAsk` по умолчанию, `filename`/`filenames`/`fileuri` с `file://` percent-decoding, no-op совместимость Claude `PostToolUse`.
- `proof-of-done`: `Stop` по умолчанию `off`, opt-in `diff-only | receipt`, подкоманда `quality-guard run-check`, Hybrid Baseline на первом мутирующем `PreToolUse`, удаление `transcriptPath`-верификации и Claude `PostToolUse`-квитанций, выравнивание `Stop: diff-only` по границе `quality_configs` vs `governance_files`.
- `shell-ast-guard`: `Deny` на `quality-guard configure`, запрет префиксного `PATH=` на `run-check`, точечные послабления (`git commit -m "$VAR"`/`--amend --no-edit`, монотонный `CI`, bounded relative `PYTHONPATH`, `-c core.pager`/`-c pager.<cmd>`, `python3 -c`/`node -e` `PathOp`) и перевод общих shell-мутаторов в Tier 1B.
- `suppression-test-tamper`: перевод обоснованных security-подавлений в `Allow` (`Interactive`) / `Deny` (`Strict`) / `exit 3` (CI) без `ForceAsk`.
- `git-diff-guard`: отказ от CLI-флагов `-c` в Git plumbing (`.current_dir` + `GIT_PAGER=cat` + `GIT_CONFIG_COUNT=1`) и классификация Tier 1B как `Clean` при `perimeter: off` (`2A`).
- `hook-cli-protocol`: расширение списка не-`hook` подкоманд до 10 (`configure`, `run-check`) с подавлением `--client`, `--help`/`-h` и `--json`.
- `offline-shim-and-audit`: in-process JS negative fast-path `Set` строго read-only тулов в `templates/opencode/quality-gate.ts`.
- `repo-onboarding-init`: автовыбор `--profile` из `inspect.recommended_profile`, автодетект/явный выбор `--clients`, флаги `--perimeter` и `--proof-of-done`, тир-зависимые Claude `permissions.deny` и отсутствие `Stop`/`PostToolUse` при `off`.
- `onboarding-doctor-verify`: config-aware `doctor` и `verify`, переиспользование pure-Rust `find_repo_root` и двусторонняя канарейка периметра `off / repo-hardened / full`.
- `skill-and-global-plugin`: поставка `plugins/quality-gate/` без `hooks.json` по умолчанию и актуализация `skills/setup-quality-gate/` под `configure` и дефолтные режимы v0.3.
- `release-and-update`: синхронизация глобального хука с `~/.config/agent-quality-gate/config.json` в `scripts/install.sh` без требования `hooks.json` в архиве и очистка устаревших Tier 1B / `Stop` / `PostToolUse` записей в `quality-guard upgrade`.

## Impact

- **Затронутые клиенты и форджи:**
  - Клиенты: `Google Antigravity` (`agy`), `Claude Code` (`claude`), `OpenCode` (`opencode`), `llm-loop`.
  - Форджи: `GitHub`, `Forgejo`, `GitVerse` (через `check-diff --base` с обратной совместимостью legacy `.quality-gate.json` на базовых ветках v0.2).
- **Пересекаемые границы доверия (Trust Boundaries):**
  1. *Агент → `PreToolUse` / `run-check` / `configure`:* `quality-guard configure` блокируется в `self_exec.rs` и `paths.rs` (`~/.config/agent-quality-gate/**` в Tier 1A), чтобы агент не мог понизить периметр; `run-check` очищает runtime-инъекции, фильтрует небезопасный `PATH`, запрещает префиксный `PATH=` и проверяет `sha_before == sha_after`.
  2. *Read-only ревьюер (`git-ro` / `/btw`) → `quality-guard`:* pre-`load_context` fast-path + pure-Rust `find_repo_root` + отказ от `-c` в `plumbing.rs` + Hybrid Baseline исключают ложные отказы без ослабления контроля мутирующих операций.
  3. *Глобальный хук (`--scope global`) → `$HOME`:* при удалённом `~/.config/agent-quality-gate/config.json` активный глобальный хук завершается fail-closed `Deny`, исключая тихий bypass удалением машинного конфига.
  4. *PR-ветка → CI (`check-diff --base`):* сохраняется чтение базовой политики с базового коммита (включая legacy v0.2 поля) и классификация Tier 1B согласно `perimeter` базового коммита.
- **Защищённые пути (`[unlock]` / `[human]` и ревью `CODEOWNERS`):**
  - `[unlock]` в `llm-loop`: `policies/hard-invariants.json`, `policies/protected-globs.json`, `templates/opencode/quality-gate.ts`, `scripts/install.sh`, `Makefile`, `plugins/quality-gate/**`, `skills/setup-quality-gate/**`, `Cargo.toml` и `Cargo.lock` (бамп версии `0.2.1 -> 0.3.0`, 0 новых крейтов, без изменения `[lints]`).
  - `[human]` (финальный шаг обновления self-dogfooding вне `llm-loop run`, т.к. пути входят в `protected_extra` `.llm-loop.toml`): `.quality-gate.json`, `.agents/hooks.json`, `.claude/settings.json`, `.opencode/plugins/quality-gate.ts` и локальная переустановка бинаря (`make install-local`).
  - `clippy.toml`, `deny.toml`, `scripts/check.sh`, корневые `REVIEW.md`, `AGENTS.md` и `openspec/config.yaml` **не ослабляются и не изменяются**.
