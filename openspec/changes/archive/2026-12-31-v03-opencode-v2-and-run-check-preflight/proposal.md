# Proposal: v03-opencode-v2-and-run-check-preflight

## Why

Живая обкатка `quality-guard 0.3.0` на реальных клиентах после завершения `v03-ux-reset-and-opt-in-perimeter` выявила две практические проблемы, не покрытые unit-тестами:

1. **Fail-open несовместимость плагина OpenCode с OpenCode v2.x (`v2.6.7`) и переименование shell-тула:**
   - Текущий шаблон `templates/opencode/quality-gate.ts` (и копия в `.opencode/plugins/quality-gate.ts`) использует v1-формат default-экспорта функции (`export default QualityGatePlugin`).
   - OpenCode `v2.6.7` отклоняет модуль при загрузке (`PluginModule.LoadError: Plugin must export a default definition with an id and an effect or setup function`), логирует `WARN` и **продолжает работу без хуков** — в результате `git commit --no-verify` и `quality-guard configure` выполняются без блокировки.
   - В уже подключённых репозиториях `quality-guard doctor` при расхождении `.opencode/plugins/quality-gate.ts` с каноническим шаблоном выдаёт лишь `warn` с подсказкой `quality-guard init`, не блокируя запуск с устаревшим или повреждённым плагином.
   - Кроме того, в OpenCode v2.x встроенный инструмент запуска команд называется `"shell"` (вместо v1 `"bash"`), а текущий `src/clients/opencode.rs` маршрутизирует в shell-гвард только `"bash"`; из-за этого `"shell"` попадает в fallback по путевым ключам и пропускает команды без анализа shell AST. Также в OpenCode v2 рабочий каталог передаётся в `ctx.location.directory` (а `ctx.worktree` является объектом `{}`), а `patch` может приходить как freeform-строка.

2. **Отсутствие fail-fast pre-flight проверки записываемости каталога квитанций в `quality-guard run-check`:**
   - В стандартной терминальной песочнице Antigravity каталог `~/.local/` смонтирован в режиме read-only (без `state/`).
   - Сейчас `quality-guard run-check` проверяет только наличие `$HOME`, тратит 1.5–5 минут на полный прогон `./scripts/check.sh`, и только после зелёного прогона падает fail-closed (`exit 2`) с `Read-only file system (os error 30)` на создании `~/.local/state/agent-quality-gate/receipts/`.
   - Перенос квитанций в `/tmp` или в рабочее дерево недопустим (нарушает границу доверия против подделки квитанций и/или меняет SHA-256 дерева, а `.git/` в песочнице также read-only). Правильное решение — **fail-fast pre-flight проверка каталога квитанций и заменяемости целевого файла квитанции сразу после проверки `$HOME` и до вычисления SHA-256 / запуска `check_cmd_patterns[0]`**, с детерминированной подсказкой пользователю при read-only ФС / ошибке прав, плюс краткая заметка в скилле `setup-quality-gate`.

## What Changes

- **Чистый OpenCode v2 плагин (`templates/opencode/quality-gate.ts`):**
  - Default-экспорт переводится на OpenCode v2 объект `{ id: "quality-gate", async setup(ctx) { ... } }` без внешних npm-зависимостей (чистый оффлайн ESM с `node:child_process`, `node:fs`, `node:path`). Legacy v1-экспорт `QualityGatePlugin` полностью удаляется.
  - В `setup(ctx)` регистрируется `await ctx.tool.hook("execute.before", async (event) => ...)` (при отсутствии `ctx.tool.hook` `setup` бросает `Error`; остаточный fail-open риск на уровне хоста OpenCode явно фиксируется в `design.md`).
  - Рабочий каталог извлекается по цепочке непустых (после `trim()`) строк: `ctx.location.directory` → `ctx.location.project.directory` → `process.cwd()`.
  - Сохраняется in-process `READ_ONLY_TOOLS` `Set`; `event.input` пробрасывается в `.quality-gate/run-hook.sh --client opencode --scope repo` без дублирования нормализации `patch` в JS (единственная нормализация — в Rust-адаптере).
- **Адаптер OpenCode в Rust (`src/clients/opencode.rs`):**
  - Инструмент `"shell"` (OpenCode v2) маршрутизируется в shell-гвард наравне с `"bash"`, с поддержкой опционального `workdir` для обоих (`bash` и `shell`; нестроковое/пустое/NUL значение — fail-closed `deny`).
  - `patch`/`apply_patch` принимает строковый freeform-аргумент или объект с существующими ключами `patchText`/`patch`/`diff`.
  - `src/clients/mcp.rs` и `DELEGATING_TOOLS` **не меняются**.
- **Строгая проверка каноничности OpenCode v2 плагина в `quality-guard doctor` (`src/onboarding/doctor.rs`):**
  - `.opencode/plugins/quality-gate.ts` является 100% управляемым файлом (пользовательские плагины OpenCode размещаются в соседних файлах `.opencode/plugins/*.ts`). Любое несовпадение с каноническим OpenCode v2 шаблоном (включая устаревший v1-плагин или no-op заглушку) даёт статус `fail` (`exit 2`) с подсказкой ``run `quality-guard upgrade` `` — без хрупких строковых JS-эвристик.
- **Fail-fast pre-flight в `quality-guard run-check` (`src/proof/exec.rs`, `src/audit/state_dir.rs`):**
  - Внутренние `resolve_state_dir` и `check_target_replaceable` переводятся на `StateDirError` (с `impl From<StateDirError> for String`, без дублирующих `*_detailed` функций), добавляется `probe_dir_writable`.
  - Сразу после проверки `$HOME` и до `build_safe_path`/`compute_receipt_fingerprint_with`/`run_streaming_shell` выполняется проверка каталога `<state_home>/.local/state/agent-quality-gate/receipts`, заменяемости целевого файла квитанции `receipts/<sha256(repo_root)>.json` (симлинк/hardlink/FIFO) и атомарная create/remove проба записываемости.
  - Строго при read-only ФС или ошибке прав (`ErrorKind::ReadOnlyFilesystem | PermissionDenied`) выводится подсказка попросить пользователя разрешить запись в `~/.local/state/agent-quality-gate` или запустить `quality-guard run-check` вне песочницы.
- **Управляемый UX для `quality-guard upgrade` в `--scope repo` (`src/guards/shell/self_exec.rs`, `src/guards/shell.rs`):**
  - В `--scope repo` команда `quality-guard upgrade` остаётся строго оффлайн-операцией без даунгрейда `min_engine_version` и без ослабления `perimeter`/`proof_of_done`: в режиме `interactive` чистый `quality-guard upgrade --dry-run [--json]` (и `upgrade --help|-h`) получает `Allow`, а `quality-guard upgrade [--json]` — `Ask` (подтверждение пользователя в 1 клик в `agy` и `claude`, автоматическая деградация в `Deny` в OpenCode `DenyOnly`).
  - В режиме `strict` (`mode: "strict"`, `CI=true`, `LLM_LOOP_RUN=1`, `AGY_AUTONOMOUS=1`), при любой мутации `PATH` (включая вызов из shell-функции) или при динамических/неизвестных аргументах `upgrade` получает безусловный `Deny` Tier 1A; `init`, `configure` и `self-update` не ослабляются.
- **Документация и self-dogfooding:**
  - Краткая заметка в `skills/setup-quality-gate/SKILL.md` (и 1:1 копии `plugins/quality-gate/skills/setup-quality-gate/SKILL.md`) о песочнице при `proof_of_done.mode: "receipt"`, плюс актуализация корневого `design.md` (OpenCode v2 plugin + `shell`, `doctor` exact v2-check, `run-check` pre-flight).
  - После реализации — пересборка локального бинаря (`make install-local`), обновление `.opencode/plugins/quality-gate.ts` через `quality-guard upgrade`, обновление глобального плагина/скилла Antigravity (`make install-global`) и опциональный ручной smoke-тест на OpenCode `v2.6.7`.

## Scope & Out of Scope (Roadmap `design.md`)

- **Входит в scope (стабилизация этапа `v0.3` из `design.md`, до тега `v0.3.0`):**
  - Поддержка OpenCode v2.x в `templates/opencode/quality-gate.ts` (чистый v2 без legacy `QualityGatePlugin`), `src/clients/opencode.rs` и `src/onboarding/doctor.rs`.
  - Fail-fast pre-flight проверка каталога и целевого файла квитанций в `quality-guard run-check`.
  - Разрешение `quality-guard upgrade --dry-run` (`Allow`) и `quality-guard upgrade` (`Ask`) в `--scope repo` в режиме `interactive` при сохранении `Deny` в `strict`, при мутации `PATH` и для `init`/`configure`/`self-update`.
  - Обновление `skills/setup-quality-gate/SKILL.md` (+ 1:1 копии в `plugins/quality-gate/`), корневого `design.md` и self-dogfooding текущего репо.
- **Out of Scope:**
  - Поддержка устаревшего OpenCode v1.x (v1-хоста для проверки нет; целевая версия для v0.3 — OpenCode v2.x).
  - Изменение `DELEGATING_TOOLS` / `src/clients/mcp.rs` ради `subagent` и обобщённая маршрутизация произвольных неизвестных тулов с полем `command`.
  - Расширение канареек `quality-guard verify` для OpenCode сверх `write` и добавление Node/Bun-зависимости в `verify`.
  - Перенос хранения квитанций в `/tmp`, рабочее дерево или клиент-специфичные каталоги; запись на диск из `quality-guard doctor`.
  - Новые клиенты (`Cursor`, `Codex CLI`), пакеты правил кода (`v03-code-quality-packs`), подъём версии с `0.3.0` на `0.3.1` (тег `v0.3.0` ещё не выпущен).

## Affected Clients, Forges & Trust Boundaries

- **Клиенты:**
  - `opencode` — основной затронутый клиент (v2 plugin lifecycle, `ctx.location.directory`, `shell` с `workdir`, freeform `patch`, строгая проверка плагина в `doctor`).
  - `agy` — fail-fast диагностика `quality-guard run-check` в read-only песочнице; `PreToolUse`/`Stop` и сканирование `mcp.rs` не ослабляются.
  - `claude`, `llm-loop` — сохраняют полный паритет; `run-check` получает тот же fail-fast pre-flight при read-only `$HOME`.
- **Форджи (`GitHub`, `Forgejo`, `GitVerse`):** шаблоны CI-воркфлоу не меняются.
- **Trust boundaries:**
  - Граница `OpenCode v2 host -> .opencode/plugins/quality-gate.ts -> .quality-gate/run-hook.sh -> quality-guard hook`: закрывается критический fail-open разрыв загрузки плагина и пропуск инструмента `"shell"`; любые устаревшие/изменённые копии `.opencode/plugins/quality-gate.ts` ловятся `doctor` со статусом `fail`.
  - Граница `sandboxed run-check -> ~/.local/state/agent-quality-gate/receipts/`: сохраняется строгий запрет на симлинки/hardlink/FIFO и запрет подмены каталога квитанций; проверка выполняется до вычисления SHA-256 и запуска проектной команды.

## Protected Paths Requiring `--unlock` or `CODEOWNERS` Review

По `.llm-loop.toml` и `.github/CODEOWNERS` изменения затрагивают защищённые пути:
- `templates/opencode/quality-gate.ts` (`templates/**` — требуется `--unlock`)
- `skills/setup-quality-gate/SKILL.md` и `plugins/quality-gate/skills/setup-quality-gate/SKILL.md` (`skills/**`, `plugins/**` — требуется `--unlock`)
- `.opencode/plugins/quality-gate.ts` (`.opencode/` — шаг self-dogfooding после сборки, `[human]`)
- `openspec/specs/**` и `openspec/changes/archive/**` (при архивации change — требуется `--unlock` и ревью `CODEOWNERS`)

## Capabilities

### Modified Capabilities
- `offline-shim-and-audit`: переход `templates/opencode/quality-gate.ts` на чистый OpenCode v2 default-экспорт `{ id, setup }` с `ctx.tool.hook("execute.before", ...)` и `ctx.location.directory` без внешних зависимостей и без legacy v1 `QualityGatePlugin`.
- `client-hook-adapters`: маршрутизация OpenCode v2 `shell` (и `bash`) с опциональным `workdir` в shell-гвард и поддержка freeform-строки в `patch`/`apply_patch`.
- `proof-of-done`: добавление отдельного требования fail-fast pre-flight проверки каталога и целевого файла квитанций в `quality-guard run-check` (существующее требование `run-check` / Hybrid Baseline сохраняется нетронутым).
- `onboarding-doctor-verify`: добавление требования строгой проверки побайтового соответствия `.opencode/plugins/quality-gate.ts` каноническому OpenCode v2 шаблону в `quality-guard doctor` (`fail` при любом отличии с подсказкой `quality-guard upgrade`).
- `shell-ast-guard`: ослабление `quality-guard upgrade` в `--scope repo` строго в режиме `interactive` (`--dry-run` → `Allow`, `upgrade [--json]` → `Ask`, с `Deny` в `strict`, при любой мутации `PATH` и при динамических/неизвестных аргументах; `init`/`configure`/`self-update` остаются `Deny`).
