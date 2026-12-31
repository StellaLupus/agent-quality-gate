# Design: v03-opencode-v2-and-run-check-preflight

## Context

Эмпирическая проверка на реальном OpenCode `v2.6.7` (модель `ecs4/dsv41`) и терминальной песочнице Antigravity показала:
1. OpenCode `v2.6.7` обнаруживает `.opencode/plugins/quality-gate.ts`, но отклоняет v1 default-экспорт функции с `PluginModule.LoadError: Plugin must export a default definition with an id and an effect or setup function`. При этом OpenCode не падает, а запускает агента без плагина (fail-open на уровне хоста).
2. Эмпирическая проверка на живом OpenCode `v2.6.7` (изолированные пробы в `/tmp`) подтвердила, что plain ESM-объект `export default { id: "quality-gate", async setup(ctx) { await ctx.tool.hook("execute.before", ...); } }`:
   - загружается **без импорта `@opencode/plugin`**;
   - получает `ctx.location = { directory: "<path>", project: { directory: "<path>", canonical: "<path>" } }` (при объектном `ctx.worktree = {}`);
   - **реально блокирует выполнение инструментов до их запуска**, когда колбэк `execute.before` бросает `new Error("...")` (эмпирически подтверждено на `shell` (`echo hello` не выполнился), `write` (`demo2.txt` не создан) и `edit` (`demo.txt` не изменён));
   - передаёт события в форме `event = { tool, input, info, sessionID, ... }`, где встроенные инструменты имеют форму:
     - `tool: "shell"`, `input: { command: "...", workdir?: "..." }`
     - `tool: "write"`, `input: { path: "...", content: "..." }`
     - `tool: "edit"`, `input: { path: "...", oldString: "...", newString: "...", replaceAll?: boolean }`
     - `tool: "patch"` (объявлен в `ctx.tool.list()` с `freeform` Lark-грамматикой `*** Begin Patch`).
3. В `src/onboarding/doctor.rs` (`verify_opencode_plugin`) уже сравнивается `.opencode/plugins/quality-gate.ts` побайтово с `init::OPENCODE_PLUGIN_TEMPLATE`, но при отличии возвращался `Warn` с подсказкой ``run `quality-guard init` ``. При этом `.opencode/plugins/quality-gate.ts` — 100% управляемый файл (`prepare_opencode_plugin` в `src/onboarding/init/client_hooks.rs` безоговорочно перезаписывает его при любом отличии, а пользовательские плагины OpenCode живут в соседних `.opencode/plugins/*.ts`).
4. В терминальной песочнице Antigravity каталог `~/.local/` смонтирован read-only (без `state/`). В `src/proof/exec.rs` (`run_checked_command`) раньше проверялось только `env.state_home.is_none()`, затем запускались `build_safe_path`, `resolve_safe_git`, `compute_receipt_fingerprint_with` и полностью прогонялся `check_cmd_patterns[0]`, и лишь затем команда падала на `write_receipt` с `Read-only file system (os error 30)`.

## Goals / Non-Goals

- **Goals:**
  - Перевести `templates/opencode/quality-gate.ts` на чистый OpenCode v2.x контракт (zero external deps, строго оффлайн, без legacy `QualityGatePlugin`, без дублирования логики Rust-адаптера).
  - Закрыть пропуск OpenCode v2 инструмента `"shell"` (с опциональным `workdir` для `"bash" | "shell"`) и поддержать freeform-строку в `patch`/`apply_patch` в одном месте (`src/clients/opencode.rs`).
  - Перевести расхождение `.opencode/plugins/quality-gate.ts` с `OPENCODE_PLUGIN_TEMPLATE` в `quality-guard doctor` со статуса `Warn` на `Fail` (`exit 2`) с подсказкой ``run `quality-guard upgrade` `` — без хрупких JS-эвристик.
  - Сделать `quality-guard run-check` fail-fast сразу после проверки `$HOME` (до вычисления SHA-256 и запуска `check_cmd_patterns[0]`) при незаписываемом каталоге или подменённом файле квитанции, с детерминированной подсказкой пользователю на `ReadOnlyFilesystem` / `PermissionDenied`.
- **Non-Goals:**
  - Не поддерживать OpenCode v1.x (нет v1-хоста для верификации; таргетируется OpenCode v2.x).
  - Не добавлять `"subagent"` в `DELEGATING_TOOLS`, не менять `src/clients/mcp.rs` и не вводить спекулятивные алиасы (`args.cwd`, `event.args`).
  - Не добавлять внешние npm-пакеты (`@opencode/plugin` и др.) и новые Rust-крейты (`Cargo.toml`/`Cargo.lock` не меняются; совместимость с Rust edition 2024, MSRV 1.98, static musl).
  - Не ослаблять хранение квитанций переносом в `/tmp` или внутрь рабочего дерева репозитория.
  - Не добавлять запись на диск в `doctor` и не добавлять Node/Bun-зависимость в `verify`.

## Decisions

### 1. Чистый оффлайн-плагин OpenCode v2 (`templates/opencode/quality-gate.ts`)

- Единственный экспорт модуля — OpenCode v2 default-объект `{ id: "quality-gate", async setup(ctx) { ... } }` (legacy named `QualityGatePlugin` удаляется полностью).
- Внутренняя функция `resolveCwd(ctx)` выбирает первую непустую строку (`typeof v === "string" && v.trim().length > 0`) в порядке:
  1. `ctx?.location?.directory` (основной путь OpenCode v2)
  2. `ctx?.location?.project?.directory` (подтверждённый fallback OpenCode v2)
  3. `process.cwd()` (fallback)
  `ctx.worktree` в v2 — объект `{}` и намеренно не используется.
- В `setup(ctx)`:
  1. Проверяет `ctx && ctx.tool && typeof ctx.tool.hook === "function"`. При отсутствии бросает `new Error("quality-guard fail-closed: OpenCode v2 plugin context missing ctx.tool.hook")`.
  2. Вычисляет `const cwd = path.resolve(resolveCwd(ctx))`.
  3. Регистрирует `await ctx.tool.hook("execute.before", async (event) => { ... })`:
     - Извлекает `tool = event && typeof event.tool === "string" ? event.tool : ""`.
     - Если `READ_ONLY_TOOLS.has(tool)` — немедленный `return` (in-process fast-path без спавна шима).
     - Извлекает `args`: если `event !== null && typeof event === "object" && "input" in event`, берёт `event.input` **как есть** (сохраняя `null`, строки для freeform `patch`, массивы, объекты и prototype-геттеры без подмены в JS); иначе `{}`. Это гарантирует, что: (а) явный `input: null` доходит до Rust и даёт fail-closed `Deny` (регрессия F6), (б) строковый freeform `patch` нормализуется в единственном месте — в `src/clients/opencode.rs`.
     - Находит локальный `.quality-gate/run-hook.sh` через `findLocalShim(cwd)` (не выходит выше `.git`, не следует симлинкам); при отсутствии бросает `Error`.
     - Формирует JSON-конверт для шима: `JSON.stringify({ hook_event_name: "tool.execute.before", tool, args, cwd })` (точный контракт `handle_opencode` в `src/clients/opencode.rs`).
     - Синхронно запускает `spawnSync("sh", [shimPath, "--client", "opencode", "--scope", "repo"], { cwd, input: payload, encoding: "utf8", timeout: SHIM_TIMEOUT_MS })`; при `res.error`, `res.signal` или `res.status !== 0` бросает `new Error(reason)`.
- **Оффлайн-гарантия и аудит:** только встроенные `node:child_process`, `node:fs`, `node:path`; проходит `opencode_plugin_static_audit` (ноль внешних npm-зависимостей и сетевых вызовов).
- **Node runtime E2E (`tests/client_hooks.rs`):** драйвер `OPENCODE_NODE_DRIVER` переводится на реальный OpenCode v2 контракт (`mod.default.id === "quality-gate"`, `await mod.default.setup(mockCtx)` с захватом `execute.before`, отсутствие `mod.QualityGatePlugin`) с **обязательным сохранением всех 6 существующих security-регрессий** (`opencode_plugin_node_runtime_e2e`):
  - `cwd-bypass` (подменённый `event.cwd` не обходит `ctx.location.directory`),
  - `parent-escape` (вложенный репо без шима не поднимается к родительскому шиму),
  - `crash` (`exit 137` шима → `Error`),
  - `nullArgs` (`input: null` не превращается в `{}` и отклоняется fail-closed),
  - `symlinkShim` и `danglingGit` (отказ на симлинк-шиме и висячем `.git`),
  - негативные fast-path проверки (`"Read"` в верхнем регистре, нестроковый `tool: 123`, отсутствующий `tool`),
  - плюс новые v2-проверки: цепочка `resolveCwd` (`ctx.location.directory` → `ctx.location.project.directory` → `process.cwd()`, whitespace-only, `ctx.worktree = {}`), `shell`, строковый freeform `patch` (проходящий сквозь шим до Rust-адаптера), и выброс `Error` при отсутствии `ctx.tool.hook`.

### 2. Адаптер OpenCode в Rust (`src/clients/opencode.rs`)

- **Shell-инструмент (`"bash" | "shell"`):**
  - В `eval_opencode_tool` обе ветки `"bash" | "shell"` вызывают `eval_opencode_bash(args, ctx, engine)`.
  - `eval_opencode_bash` извлекает обязательную строку `args.command` и опциональный `args.workdir` (отсутствие поля → используется `ctx.effective_cwd()`):
    - Нестроковое значение `args.workdir` (включая `null`) → fail-closed `Decision::deny(...)` (по паритету с `eval_agy_run_command` в `src/clients/agy.rs` через общий `resolve_optional_cwd` в `src/clients/envelope.rs`).
    - Строка валидируется через `validate_path_str` (запрет пустой/whitespace и NUL), разрешается относительно `ctx.effective_cwd()` (или берётся как абсолютная), после чего `PathContext::new(ctx.repo_root, Some(&resolved_dir))` передаётся в `check_shell_command(cmd, effective_ctx, engine)`.
    - Защита целевых путей при `workdir` (например, `workdir: ".git"`, `".quality-gate"`, `"../<repo>/.git"`) обеспечивается стандартными правилами `PathContext` + `check_shell_command` (Tier 1A/1B/1C согласно активному `perimeter`, без изобретения противоречащего `perimeter: "off"` запрета на произвольные внешние пути).
- **Патч-инструмент (`"patch" | "apply_patch"`):**
  - Извлечение `args`/`input` сохраняет строгий порядок:
    1. Проверка отсутствия конфликта `args` + `input` (`extract_opencode_args` в `src/clients/opencode.rs`) и проверка типа до read-only fast-path: для `"patch" | "apply_patch"` допускается `Value::Object` или `Value::String`; для всех остальных инструментов — строго `Value::Object` (иначе fail-closed `Deny`).
    2. Pre-`load_context` read-only fast-path (для `patch` не срабатывает).
    3. `load_context` → проверка `scope == Scope::Global && engine.is_global_noop()` → `is_delegating_tool`.
    4. Для `"patch" | "apply_patch"`: если `OpencodeArgs::FreeformPatch(text)` — напрямую `eval_patch(text, ctx, engine)`; если `OpencodeArgs::Object(map)` — существующие ключи `require_str_any(map, &["patchText", "patch", "diff"])` → `eval_patch` (без добавления спекулятивных алиасов).
- **Деградация `Decision` и перехват паник:**
  - `Client::OpenCode` имеет `DenyOnly`: `Allow` → `exit 0` (пустой stdout/stderr), `Ask`/`ForceAsk`/`Deny` → `Deny` (`exit 1` + stderr); паники перехватываются в `handle_hook_fail_closed` (`src/clients/mod.rs`).
  - `agy`, `claude` и `src/clients/mcp.rs` не затрагиваются (кроме выноса общего `resolve_optional_cwd` для `agy.rs` и `opencode.rs`).

### 3. Строгая проверка OpenCode-плагина в `quality-guard doctor` (`src/onboarding/doctor.rs`)

- В `verify_opencode_plugin(repo_root)` (`src/onboarding/doctor.rs`, строго read-only, без Node/Bun и без хрупких JS-эвристик):
  1. Читает `.opencode/plugins/quality-gate.ts` через `read_repo_diag_file` (симлинк/не-файл → `Fail`; не-UTF-8/пустой файл → `Fail` с подсказкой ``run `quality-guard upgrade` to refresh``).
  2. Если `src == init::OPENCODE_PLUGIN_TEMPLATE` → `Ok`.
  3. Иначе (любое отличие — устаревший v1-плагин, no-op заглушка или рассинхронизированная копия) → **`Fail`** (`exit 2`) с сообщением ``plugin differs from canonical OpenCode v2 template; run `quality-guard upgrade` to refresh`` (стиль бэктиков единый с `check_client_hooks` / `check_claude_edit_rules`).
  - Обоснование: файл `.opencode/plugins/quality-gate.ts` полностью управляется `quality-guard` (`prepare_opencode_plugin` в `src/onboarding/init/client_hooks.rs` безоговорочно перезаписывает его; пользовательские плагины OpenCode живут в соседних `.opencode/plugins/*.ts`, `tests/onboarding_init.rs`).

### 4. Fail-fast pre-flight в `quality-guard run-check` (`src/audit/state_dir.rs`, `src/proof/exec.rs`)

- В `src/audit/state_dir.rs` (без дублирующих `*_detailed` функций и без дублирования пути):
  - Вводится `pub(crate) struct StateDirError { io_kind: Option<std::io::ErrorKind>, message: String }` с `impl From<StateDirError> for String` и `pub(crate) fn is_readonly_or_permission(&self) -> bool` (`matches!(self.io_kind, Some(ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied))`, стабильно на MSRV 1.98). Все сообщения в `state_dir.rs` уже содержат `path.display()`, поэтому отдельное поле `path` не требуется.
  - `pub(crate) fn resolve_state_dir` переводится на `Result<Option<PathBuf>, StateDirError>`, а приватная `fn check_target_replaceable` поднимается до `pub(crate) fn` и также переводится на `Result<(), StateDirError>` — все существующие вызовы `resolve_state_dir` и `check_target_replaceable(...)?` компилируются через `?` без изменений, а явный `return Err(err)` в `write_file_atomic_with_mode` обновляется до `return Err(err.into())`.
  - Добавляется `pub(crate) fn probe_dir_writable(dir: &Path) -> Result<(), StateDirError>`, локально генерирующая уникальное имя `.probe-<pid>-<nanos>-<seq>` (без рефакторинга `write_file_atomic_*`), создающая файл через `open_create_new_0600` (`O_CREAT | O_EXCL`, `0600`), закрывающая fd и удаляющая его через `fs::remove_file` (ошибка создания или удаления сохраняет `io_kind` и возвращает `Err`).
- В `src/proof/mod.rs`: видимость `receipt_filename` менять не требуется (`mod exec` является дочерним модулем `proof` и уже видит `super::receipt_filename`; публичная сигнатура `pub fn write_receipt` остаётся `Result<bool, String>`).
- В `src/proof/exec.rs` внутри `run_checked_command` порядок шагов фиксируется так:
  1. `find_repo_root(cwd)` → `load_run_check_config(&repo_root)` → `select_explicit_check_command(...)`.
  2. Проверка `env.state_home.is_none()` → `Err` (`exit 2`, до любых git-вызовов и команды проверки).
  3. **Pre-flight `verify_receipt_storage_writable(env, &repo_root)`** — сразу после проверки `state_home` и **до** `build_safe_path`, `resolve_safe_git`, `compute_receipt_fingerprint_with` и `run_streaming_shell`:
     - `resolve_state_dir(env, Some("receipts"), true)` (ветка `Ok(None)` при неожиданно отсутствующем `state_home` также трактуется fail-closed как `Err`, никогда не пропускается)
     - `check_target_replaceable(&dir.join(super::receipt_filename(&repo_root)))`
     - `probe_dir_writable(&dir)`
     - При ошибке: возвращает `Err` (`exit 2`) с `err.message`; **строго если** `err.is_readonly_or_permission()`, добавляет подсказку: «ask the user to allow write access to `~/.local/state/agent-quality-gate` or run `quality-guard run-check` outside the sandbox». Для симлинков, hardlink, FIFO и не-каталогов (`io_kind: None`) подсказка не добавляется.
     - Замечание по Windows (`cfg(not(unix))`): `nlink` на Windows не проверяется (`state_dir.rs:139-149`), а блокировка/RO предсуществующего файла квитанции перехватывается на `fs::rename` в `write_receipt` (fail-closed `exit 2`).
  4. Только после успешного pre-flight выполняются `build_safe_path` → `resolve_safe_git` → `sha_before` → `run_streaming_shell` → `sha_after` → `write_receipt` (повторная двухфазная проверка закрывает TOCTOU).

### 5. Интерактивный `Ask` / `--dry-run` для `quality-guard upgrade` в `--scope repo` (`src/guards/shell/self_exec.rs`, `src/guards/shell.rs`)

- В `check_quality_guard_subcommand` (`src/guards/shell/self_exec.rs`) подкоманда `init` остаётся без изменений (`Allow` в `Scope::Global`, `Deny` в `Scope::Repo`), а `upgrade` выносится в отдельную проверку `check_quality_guard_upgrade(rest_args, state, engine)`:
  1. **Защита от PATH-hijack (все скоупы и режимы):** при `state.path_mutated` немедленно возвращает `Decision::deny(...)` (Tier 1A), и помечает вызов в `EvalState` (обобщение `func_calls_run_check` → `func_calls_path_sensitive_qg`), чтобы отложенный вызов `f() { quality-guard upgrade; }; PATH=/evil; f` также давал `Deny`.
  2. **`Scope::Global`:** возвращает `Decision::allow()` (при отсутствии мутации `PATH`).
  3. **`Scope::Repo` + `GuardMode::Strict`** (`mode: "strict"`, `CI=true`, `LLM_LOOP_RUN=1`, `AGY_AUTONOMOUS=1`): всегда `Decision::deny(...)` (включая `--dry-run`).
  4. **`Scope::Repo` + `GuardMode::Interactive`:** валидирует хвостовые аргументы `rest_args` строго по CLI-контракту `build_upgrade_subcommand`:
     - любой динамический/glob-аргумент → `Decision::deny(...)` (fail-closed);
     - точный `["--help"]` или `["-h"]` → `Decision::allow()`;
     - любой флаг/позиционный аргумент кроме `"--dry-run"` и `"--json"` → `Decision::deny(...)` (fail-closed);
     - наличие `"--dry-run"` (например, `upgrade --dry-run` или `upgrade --dry-run --json`) → `Decision::allow()` (строго read-only);
     - иначе (`upgrade` или `upgrade --json`) → `Decision::ask("quality-guard upgrade modifies managed repository guardrails; confirm to proceed")` (1-клик подтверждение в `agy` и `claude`; автоматическая деградация в `Deny` в `opencode`, имеющем `DenyOnly`).

## Risks / Trade-offs

- **[Risk] OpenCode v2 хост фейлится открыто (fail-open) при ошибке загрузки плагина или исключении в `setup()` (логирует `WARN` и запускает агента без хуков)** → **Mitigation:** `setup()` всегда выбрасывает `Error` при невалидном контексте (не глотает ошибку молча), но это остаточный риск на уровне хоста OpenCode; компенсация — строгий Node E2E-тест на v2-контракт (`tests/client_hooks.rs`), побайтовая проверка в `quality-guard doctor` со статусом `Fail` (`exit 2`) на любом отличии `.opencode/plugins/quality-gate.ts` и опциональный ручной smoke-тест на живом `opencode run`.
- **[Risk] Отказ от поддержки OpenCode v1.x и строгий `Fail` в `doctor` на любом отличии шаблона** → **Mitigation:** OpenCode v2.x — единственный поддерживаемый таргет v0.3 (`v0.3.0` ещё не тегирован), кастомные плагины OpenCode живут в соседних файлах `.opencode/plugins/*.ts`, а `quality-guard upgrade` детерминированно обновляет `.opencode/plugins/quality-gate.ts` до канонического v2-шаблона.
- **[Risk] Обход относительных путей через `args.workdir` в OpenCode v2 `shell` (например, `workdir: ".git"`, `".quality-gate"`, `"../<repo>/.git"`)** → **Mitigation:** `eval_opencode_bash` отвергает нестроковые/пустые/NUL значения `workdir`, разрешает путь относительно `ctx.effective_cwd()` и передаёт результирующий `PathContext` в `check_shell_command`, где срабатывают все проверки Tier 1A/1B/1C; добавляются адверсарные тесты.
- **[Risk] Подделка квитанций `run-check` при попытке обойти read-only песочницу переносом state dir в `/tmp` или рабочее дерево** → **Mitigation:** путь квитанций остаётся строго `<$HOME>/.local/state/agent-quality-gate/receipts/` с двухфазной проверкой `state_dir`; pre-flight ускоряет fail-closed отказ до запуска проверки и даёт понятную подсказку пользователю.
- **[Risk] Остаточный `.probe-*` файл при `SIGKILL` между create и remove в pre-flight** → **Mitigation:** `read_receipt` читает строго `<sha256(repo_root)>.json` (`src/proof/mod.rs:67-70`), поэтому `.probe-*` не может быть принят за квитанцию и не мешает последующим запускам (имя уникально по `pid`/`nanos`/`seq`).
- **[Risk] Тест на `chmod 0o500` в `tests/proof_of_done.rs` при запуске от `root`** → **Mitigation:** перед ассертом тест проверяет реальную незаписываемость каталога с `0o500` пробным `fs::OpenOptions` (без `unsafe`/`libc`), пропуская лишь `chmod`-ветку при успехе записи под `root`; ветка `ReadOnlyFilesystem` дополнительно покрыта чистым unit-тестом `StateDirError::is_readonly_or_permission()`, а тесты на симлинк, файл вместо каталога, FIFO и подменённый файл квитанции выполняются безусловно.
- **[Risk] Превышение бюджета `skills/setup-quality-gate/SKILL.md` (`<= 12 000` Б) или рассинхронизация с `plugins/quality-gate/`** → **Mitigation:** текущий размер 8095 Б; добавляется 2–3 строки, обязателен `make sync-plugin` и `cargo test --locked --test skill_and_plugin`.

## Migration Plan

1. TDD-реализация пакетами по `tasks.md`: Rust-адаптер OpenCode → чистый OpenCode v2 шаблон `templates/opencode/quality-gate.ts` + строгая проверка в `doctor` → `run-check` pre-flight → обновление `SKILL.md` (+ `make sync-plugin`) и корневого `design.md`.
2. Self-dogfooding: `make install-local`, `quality-guard upgrade` (обновит `.opencode/plugins/quality-gate.ts`), `make install-global` (обновит глобальный плагин/скилл Antigravity), обязательные `quality-guard doctor && quality-guard verify --skip-check && make openspec-validate && ./scripts/check.sh` и опциональный ручной smoke-тест на `opencode run`.
3. Откат: `git revert` + повторный `make install-local` / `quality-guard upgrade`.
