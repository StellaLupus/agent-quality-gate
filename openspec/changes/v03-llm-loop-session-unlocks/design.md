# Design: v03-llm-loop-session-unlocks

## Context

`quality-guard 0.3.0` (`v03-ux-reset-and-opt-in-perimeter` + `v03-opencode-v2-and-run-check-preflight`) убрал модальный `ForceAsk` для Turbo-friendly UX: все `quality_configs`, `protect.extra_globs` и защищённые секции смешанных манифестов возвращают безусловный `deny` в `PreToolUse`, а `LLM_LOOP_RUN=1` монотонно поднимает `effective_mode` до `strict` (из-за чего `governance_files` также дают `deny`).

`llm-loop-coder` (уже в `main`) пробрасывает в дочерние процессы детерминированный stateless-контракт:
- `executor_child_env`: `LLM_LOOP_RUN="1"`, `LLM_LOOP_ROLE="executor"`, непустой `LLM_LOOP_TURN=<mark>`, и при непустом `--unlock` — `LLM_LOOP_UNLOCK=<JSON-массив строк>`.
- `reviewer_child_env`: `LLM_LOOP_RUN="1"`, `LLM_LOOP_ROLE="reviewer"`, `LLM_LOOP_UNLOCK` удалён.
- `epic_child_env`: `LLM_LOOP_ROLE="epic"`, `LLM_LOOP_RUN`/`LLM_LOOP_UNLOCK`/`LLM_LOOP_TURN` удалены (поэтому `.githooks/pre-commit` не требует изменений).
- `checks_once()`: все 4 переменные удалены.

Цель данного изменения — добавить минимальный, структурно изолированный и fail-closed механизм `SessionUnlocks` внутри `PolicyEngine`, чтобы ход исполнителя `llm-loop --unlock ...` мог редактировать разблокированные файлы **строго Уровня 2** во всех инструментах `agy`, `opencode` и `claude`, не ослабляя Tier 1A/1B/1C, Class A, создание/алиасы hardlink, `security_suppression` и CLI `check-diff`/CI/`CODEOWNERS`.

## Goals / Non-Goals

**Goals:**
1. Единственный чистый seam активации: `PolicyEngine::with_session_unlocks_from_env()` вызывается строго в `src/clients/envelope.rs` (ветка `Scope::Repo`). Все остальные конструкторы (`baseline`, `strict_repo_baseline`, `from_project_json`, `load`, `tier1_only`) и `check-diff` CLI структурно не видят `SessionUnlocks`.
2. Fail-closed парсинг `LLM_LOOP_UNLOCK` (и невалидного непустого `LLM_LOOP_TURN`) с POSIX-корректной структурной защитой от overbroad-паттернов и без ложного падения на overlap с Tier 1A/1B (в рантайме `check_level1` всегда выполняется первым).
3. Сквозной паритет Level 2 across `paths.rs`, `ancestors.rs`, `hardlinks.rs`, `eval.rs` (без правок `manifests.rs`), `mcp.rs`, `patch.rs`, `shell/globs.rs`, `claude.rs` (`ConfigChange 'skills'`) и `proof/stop.rs`.
4. Безусловная защита от всех выявленных векторов обхода: запрет `ln`/`cp -l`/inline `os.link`/`fs.linkSync`/`Path.link_to`/`FileUtils.ln`/рефлексии даже на разблокированные файлы (без ложных отказов на `os.unlink`/`fs.unlinkSync`), самосовпадение `target_repo_rel` в `hardlinks.rs` (блок `evil.md -> scripts/check.sh`), строгий allowlist из 3 правил в `Stop` (без `*_symlink`), `resolve_path` на литеральном префиксе POSIX shell-глобов (блок symlink-в-префиксе, `/*.md` и `\` на Unix), защита `a/../Makefile` и существующих каталогов/симлинков `a`/`b` в `patch.rs`, очистка `LLM_LOOP_*` в `run-check`, `verify` и `tests/`.
5. Понятные контекстные `Deny`-подсказки строго при активном `LLM_LOOP_RUN=1` + `SessionUnlocks` (ноль шума вне `llm-loop`, без runtime-перекомпиляции глобов).
6. Ноль новых крейтов (11 pure-Rust крейтов, Rust edition 2024, MSRV 1.98, musl-совместимость, 100% оффлайн, `forbid(unsafe_code)`, без `unwrap`/`expect`/`panic!`, соблюдение порогов `clippy.toml`: `cognitive-complexity <= 20`, `too-many-lines <= 80`, `#[must_use]` на публичных геттерах).

**Non-Goals:**
- Правки `src/guards/manifests.rs`, `src/decision.rs`, `src/audit/mod.rs`, `src/clients/{mod,agy,opencode}.rs`.
- Изменение `.githooks/pre-commit`, CI-воркфлоу или `llm-loop-coder`.
- Разблокировка Tier 1A/1B/1C, Class A, `security_suppression` или `submodule_gitlink`.
- Автоматическое `anywhere`-сопоставление или расширение голых имён директорий через `fs::metadata`.

## Decisions

### 1. Модель доверия и защита переменных окружения (`policies/hard-invariants.json`)
- В `PreToolUse` хук запускается родительским процессом клиента (`agy`/`opencode`/`claude`), который унаследовал `environ` от `llm-loop`; дочерний агент не может модифицировать `environ` родительского процесса.
- В `policies/hard-invariants.json -> protected_env_vars` добавляются `"LLM_LOOP_ROLE"`, `"LLM_LOOP_UNLOCK"`, `"LLM_LOOP_TURN"`. В `src/guards/shell/env_vars.rs` в `is_monotonic_env_var` они **не** включаются — любая попытка задать, экспортировать, модифицировать или сбросить их в shell-команде (включая `env`, `export`, `unset`, `declare`) возвращает безусловный `deny` Level 1.
- Файл-секрет/HMAC на одном UID сознательно не вводится (security theater: обфусцированный процесс того же UID прочитал бы секрет так же, как записал бы файл напрямую — от этого защищают Контуры 2–5: внешний SHA-256 чек `llm-loop`, `.githooks/pre-commit`, CI `check-diff --base`, `CODEOWNERS`).

### 2. Контракт активации и парсер `SessionUnlocks` (`src/policy/unlocks.rs`, `src/policy/env.rs`)
- В `GuardEnv` добавляются поля `llm_loop_role: Option<String>`, `llm_loop_unlock: Option<String>`, `llm_loop_turn: Option<String>` (читаются через `read_env_lossy` в `from_process_env()`). `GuardEnv::resolve_mode` **не** трогает эти поля, чтобы `check-diff` CLI и `Scope::Global` не зависели от них.
- `SessionUnlocks` (декомпозирован на компактные хелперы `from_env`, `validate_and_normalize_entry`, `has_required_literal_char`, `format_deny_suffix` в пределах порогов `clippy.toml`) хранит:
  - `active: bool` (`true` когда активен ход исполнителя с хотя бы одним валидным паттерном — управляет контекстными `Deny`-подсказками);
  - `set: Option<GlobSet>` (скомпилировано через `GlobBuilder::new(&pat).literal_separator(true).case_insensitive(true)`);
  - `loose_star_set: Option<GlobSet>` (предкомпилировано один раз в `from_env` через `GlobBuilder::new(&pat).literal_separator(false).case_insensitive(true)` для паттернов, содержащих одиночный `*` и не содержащих `**` — для O(1) подсказки про `*` без runtime-компиляции глобов);
  - `subtree_prefixes: Vec<String>` (нормализованные префиксы `<prefix>` без wildcards для паттернов вида `<prefix>/**`, для O(N) 6-строчной проверки поддеревьев без glob-inclusion солвера);
  - `raw_patterns: Vec<String>` (нормализованные паттерны для адресных `Deny`-подсказок).
- **Условия активации в `SessionUnlocks::from_env(env)` (вызывается из `PolicyEngine::with_session_unlocks_from_env` строго при `Scope::Repo`):**
  1. Проверка `Scope::Repo` (для `Scope::Global` всегда возвращается `Ok(SessionUnlocks::empty())`).
  2. Проверка отсутствия `\u{FFFD}` (битого UTF-8) во всех четырёх полях `llm_loop_run`, `llm_loop_role`, `llm_loop_turn`, `llm_loop_unlock` → иначе fail-closed `Err(PolicyError)`.
  3. Проверка хода исполнителя: `env.llm_loop_run` truthy (`1`/`true`/`yes`/`on`, case-insensitive, как в `resolve_mode`) и строгое `env.llm_loop_role.as_deref() == Some("executor")` (без trim и без case-folding). Если любое из этих двух условий не выполнено (`reviewer`, `epic`, `EXECUTOR`, вне `llm-loop`) → возвращается `Ok(SessionUnlocks::empty())`.
  4. Проверка `env.llm_loop_turn` на ходе исполнителя (важен порядок: **сначала** длина и control-символы, затем `trim().is_empty()`, чтобы `"\n"`/`"\t"`/`" ".repeat(300)` давали fail-closed `Err`, а не `empty()`):
     - если `Some(turn)` и `(turn.len() > 256 || turn.chars().any(char::is_control))` → **fail-closed `Err(PolicyError)`**;
     - `turn_active = env.llm_loop_turn.as_deref().is_some_and(|t| !t.trim().is_empty())`.
  5. Проверка и валидация `env.llm_loop_unlock` на ходе исполнителя (при `Some(raw)` валидируется fail-closed всегда на ходе исполнителя, даже если `!turn_active`; при валидном `raw` и `!turn_active` возвращается `Ok(SessionUnlocks::empty())`):
     - если `None` → `Ok(SessionUnlocks::empty())`;
     - если `Some(raw)`:
       - Лимит размера JSON: `raw.len() <= 16 * 1024` (16 KiB). Пустая строка `""`, не-JSON или не JSON-массив строк → `Err(PolicyError)`. Пустой массив `"[]"` → валидный `Ok(SessionUnlocks::empty())`.
       - Лимит числа элементов: `entries.len() <= 128`.
       - Валидация и нормализация каждого элемента `entry`:
         - Длина `<= 512` байт; не пустой; `entry.trim() == entry` (без ведущих/хвостовых пробелов); без управляющих символов (`ch.is_control()`, вкл. `\0`, `\n`, `\r`); без `{` и `}`.
         - Замена `\` → `/`; отклонение абсолютных путей (`starts_with('/')`, Windows-диск `[A-Za-z]:` в начале) и любого пути с тильдой (`starts_with('~')`, вкл. `~`, `~/...`, `~user/...`).
         - Отклонение `//` и любого сегмента `..` (до и после снятия `./`).
         - Циклическое снятие ведущих `./` (`while let Some(r) = s.strip_prefix("./")`); отклонение оставшихся сегментов `.` и пустой строки.
         - Если заканчивается на `/` — заменить хвостовой `/` на `/**` (отклонить, если до `/` пусто).
         - **POSIX-корректный структурный инвариант против overbroad-паттернов (`has_required_literal_char`):** нормализованный паттерн обязан содержать хотя бы один литеральный символ `ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'` **вне** `[...]`-классов. Трекер символьного класса `[...]` соблюдает семантику `globset 0.4`/POSIX `fnmatch`: после открывающей `[` необязательный ведущий `!`/`^` не считается элементом класса, первый символ класса (включая `]`) трактуется как литерал внутри класса и не закрывает скобку, а закрывает класс только `]` после минимум одного элемента класса; кроме того, внутри `[...]` любая POSIX-последовательность `[:`, `[.` или `[=` **безусловно отклоняется fail-closed (`Err(PolicyError)`)**, полностью исключая parser differential с `globset::try_parse_posix_class` (рубит `*`, `**`, `**/*`, `*/*`, `*/**`, `**/**`, `?`, `?*`, `[!z]/**`, `[a-z]*/**`, `[!]a]*/**`, `[^]a]*/**`, `**/[[:print:]a]*`, `[[:graph:]a]*/**`, `.*`, `**/.*`, `*.*`, `**/*.*`, пропуская `Makefile`, `skills/**`, `*.mk`, `.github/workflows/**`, `.cargo/config.toml`).
         - Компиляция через `GlobBuilder::new(&norm).literal_separator(true).case_insensitive(true)` (ошибка компиляции → `Err(PolicyError)`); для паттернов с `*` и без `**` — компиляция `loose_star_set` (`literal_separator(false).case_insensitive(true)` с пробросом ошибки сборки в `Err(PolicyError)`).
         - Если `norm` имеет вид `<prefix>/**` и `<prefix>` непустой и не содержит метасимволов `*`, `?`, `[`, `]`, сохранить `<prefix>` (без хвостового `/`) в `subtree_prefixes`.
     - **Почему НЕ отклоняем overlap с Tier 1A/1B на этапе парсинга:** в реальном `.llm-loop.toml` встречаются `--unlock .agents/**`, `--unlock .claude/**`, `--unlock plugins/**` (где `plugins/**` пересекается с Tier 1B `**/opencode.json*`, а `.agents/**` — с Tier 1A `**/.agents/hooks/**`). В рантайме `check_level1` всегда выполняется до `check_level2`, поэтому Tier 1A и активный Tier 1B побеждают структурно и возвращают `deny` с понятной подсказкой, не ломая правку Level 2 файлов внутри `.agents/skills/**` или `plugins/**`.

### 3. Архитектурный seam в `PolicyEngine` и изоляция `check-diff`
- В `PolicyEngine` (`src/policy/mod.rs`) добавляется поле `session_unlocks: Arc<SessionUnlocks>`:
  - Во всех конструкторах (`baseline`, `strict_repo_baseline`, `from_project_json`, `load`) инициализируется `Arc::new(SessionUnlocks::empty())`.
  - В `tier1_only(&self)` сбрасывается на `Arc::new(SessionUnlocks::empty())`.
  - Добавляются методы (с `#[must_use]` на геттерах):
    - `pub fn with_session_unlocks_from_env(mut self) -> Result<Self, PolicyError>` — парсит `SessionUnlocks::from_env(&self.env)` строго при `self.scope == Scope::Repo`.
    - `#[must_use] pub(crate) fn without_session_unlocks(&self) -> Self` — клон с `SessionUnlocks::empty()` (для `hardlink == true` проверок в `shell/globs.rs`).
    - `#[must_use] pub fn is_level2_path_unlocked(&self, repo_rel: &str) -> bool` — нормализует `\` → `/`, снимает ведущие `./` и хвостовые `/`, проверяет `self.is_level2_active() && self.session_unlocks.matches_path(norm)`.
    - `#[must_use] pub fn is_level2_subtree_unlocked(&self, repo_rel_dir: &str) -> bool` — нормализует `repo_rel_dir`, проверяет `self.is_level2_active() && !norm.is_empty()` и совпадение с любым `prefix` из `subtree_prefixes` (`norm.eq_ignore_ascii_case(prefix)` или `norm` начинается с `"{prefix}/"` case-insensitive).
    - `#[must_use] pub(crate) fn format_unlock_deny_suffix(&self, repo_rel: Option<&str>, is_tier1: bool) -> String` — контекстная подсказка (пустая строка, если `!self.session_unlocks.is_active()`).
- **Единственная точка включения:** `src/clients/envelope.rs` в `load_context` (ветка `Scope::Repo`):
  ```rust
  let engine = PolicyEngine::load(Scope::Repo, &repo_root, env)
      .and_then(PolicyEngine::with_session_unlocks_from_env)
      .map_err(|err| err.to_string())?;
  ```
- **Гарантия изоляции:** `classify_repo_rel_path*`, `classify_manifest_diff_*`, `quality_config_decision`, `governance_decision` (используется в `suppressions.rs:142` для `security_suppression`), `git_diff/policy_load.rs` (`check-diff` CLI / `.githooks/pre-commit` / CI) и `worktree_requires_fresh_check` (`proof/stop.rs:205`) **никогда** не обращаются к `session_unlocks`.

### 4. Интеграция во все точки Level 2 (единые хелперы без дублирования)

1. **`src/guards/paths.rs` (`check_level1`, `check_level2` + два общих хелпера):**
   - Вынести `pub(super) fn check_level2_repo_rel(rel_path: &str, include_mixed_manifest: bool, extra_globs: Option<&GlobSet>, engine: &PolicyEngine, label_prefix: &str) -> Decision`.
   - Если `engine.is_level2_path_unlocked(rel_path)` → `Decision::allow()`. Иначе проверка `extra_globs`, `quality_configs`, (опционально) `classify_mixed_manifest`, `governance_files` с добавлением `engine.format_unlock_deny_suffix(Some(rel_path), false)` к причине `Deny`.
   - В `check_level2`: цикл по `repo_rel_lexical` и `repo_rel_canonical` отдельно (защита от симлинка `unlocked_link -> locked_file`: `canonical` не разблокирован → `Deny`).
   - На общем выходе `check_level1` (покрывает и `check_git_dirs_level1` для `.git/config`, и `check_project_level1`): при отказе Tier 1A/1B добавлять `engine.format_unlock_deny_suffix(resolved.repo_rel_canonical.as_deref().or(resolved.repo_rel_lexical.as_deref()), true)`.
   - Вынести один общий `pub(crate) fn check_mixed_manifest_path(path: &Path, ctx: PathContext<'_>, engine: &PolicyEngine, reason_prefix: &str) -> Decision` (включающий `resolve_path` и `#[cfg(unix)] resolve_path_literal` при `\`): проверяет пары `(&resolved.lexical, resolved.repo_rel_lexical.as_deref())` и `(&resolved.canonical, resolved.repo_rel_canonical.as_deref())`. Если кандидат классифицируется как mixed manifest (`classify_mixed_manifest`), пропускает **только** при `rel_opt.is_some_and(|r| engine.is_level2_path_unlocked(r))` (пути вне репо `None` никогда не разблокируются), а при `Deny` добавляет `engine.format_unlock_deny_suffix(rel_opt, false)`.

2. **`src/guards/paths/hardlinks.rs` (`classify_hardlink_repo_file` — закрытие вектора `evil.md -> scripts/check.sh`):**
   - Передавать `target_repo_rel: Option<&str>` в `check_hardlinks` → `classify_hardlink_repo_file` (из `paths.rs`: `resolved.repo_rel_canonical.as_deref()`; из `ancestors.rs:301` directory-walk: `None`).
   - Tier 1A/1B всегда `Deny` (проверяется первым).
   - Для Level 2: пропускать `rel_path` **строго только** если `target_repo_rel.is_some_and(|t| super::resolve::paths_equal(Path::new(t), Path::new(rel_path)))` (переиспользование существующего `resolve::paths_equal`, корректно различающего `macos` и прочие Unix) **И** `engine.is_level2_path_unlocked(rel_path)`. Любой hardlink-алиас по *другому* пути (`!paths_equal`) всегда остаётся `Deny`!
   - `is_protected_or_ancestor_repo_dir` (`hardlinks.rs:705`) **не** ослабляется, чтобы не пропустить спуск в разблокированную папку при поиске алиасов на защищённые файлы.

3. **`src/guards/paths/ancestors.rs` (`check_static_repo_ancestors` и `classify_descendant`):**
   - `classify_descendant` (вызывается для каждого реального файла внутри удаляемого/перемещаемого каталога): Tier 1A/1B проверяется первым (всегда `Deny`), затем делегирует в общий `check_level2_repo_rel(rel_path, true, extra_globs, engine, "directory contains ")`.
   - Fail-closed хелпер `is_target_dir_fail_closed(candidate: &Path) -> Result<bool, PolicyError>`, вызываемый отдельно для `resolved.lexical` и `resolved.canonical` в `check_destructive_ancestors` через одиночный `fs::metadata(candidate)`:
     - `Ok(m)` → `Ok(m.file_type().is_dir())` (одинаково и корректно обрабатывает обычный каталог, файл, симлинк на каталог и симлинк на файл за 1 syscall);
     - `Err(e)` если `e.kind() == ErrorKind::NotFound` → `Ok(false)` (отсутствующий путь или висячий симлинк);
     - `Err(e)` → `Err(PolicyError)` (fail-closed, никогда не глотая `EACCES`/`ELOOP`/`ENOTDIR`).
   - `check_static_repo_ancestors(rel_dir, target_is_dir: bool, engine)`:
     - Tier 1A/1B (`active_project_globs`) проверяется первым (всегда `Deny` с `engine.format_unlock_deny_suffix(Some(rel_dir), true)`, например `rm -rf .agents` при `--unlock .agents/**` остаётся `Deny`).
     - Для Level 2:
       - Если `engine.is_level2_subtree_unlocked(rel_dir)` → `Decision::allow()` (покрывает `rm -rf skills`, `mv plugins/quality-gate/skills ...` и удаление файла внутри `skills/**`).
       - Если `!target_is_dir && engine.is_level2_path_unlocked(rel_dir)` → `Decision::allow()` (покрывает `rm skills/old.md` или `apply_patch *** Delete File: skills/old.md` при одиночном `--unlock skills/old.md`, когда `extra_globs` содержит `skills/**`).
       - Иначе выполняются стандартные проверки предков Level 2 (`extra_globs`, `quality_configs`, `governance_files`) с сохранением существующей диспетчеризации `quality_config_decision`/`governance_decision` (незащищённые каталоги вроде `rm -rf src` и `governance_files` в `interactive` по-прежнему возвращают `Allow`, а при `Deny` добавляется `engine.format_unlock_deny_suffix(Some(rel_dir), false)`).

4. **`src/clients/eval.rs` (без правок `src/guards/manifests.rs`):**
   - В `check_resolved_content` (`eval.rs:580-591`) выделить компактный хелпер `check_resolved_manifests` для пар `(&resolved.canonical, resolved.repo_rel_canonical.as_deref())` и `(&resolved.lexical, resolved.repo_rel_lexical.as_deref())`.
   - Вызывать уже существующий `pub fn classify_manifest_diff_by_kind_optional(kind, before, Some(after), engine)`:
     - `ManifestDiffOutcome::Clean` → `Allow`;
     - `ManifestDiffOutcome::ParseError(err)` → **безусловный `Deny`** (Class A: битый TOML/JSON/XML, дубликаты ключей, `<!DOCTYPE>`, превышение `nodes_limit`);
     - `ManifestDiffOutcome::ProtectedChange(reason)` → `Allow` если `rel_opt.is_some_and(|r| engine.is_level2_path_unlocked(r))`, иначе `engine.quality_config_decision(format!("{reason}{}", engine.format_unlock_deny_suffix(rel_opt, false)))`.
   - `check_suppressions` и `check_test_tampering` выполняются всегда без ослаблений.

5. **`src/clients/mcp.rs` и `src/guards/shell/globs.rs` + `src/guards/shell/interpreters.rs`:**
   - `src/clients/mcp.rs:515` (`check_manifest_path_tier`) делегирует в общий `paths::check_mixed_manifest_path(path, ctx, engine, "modification of mixed manifest")` (обслуживает MCP, `NotebookEdit` и `apply_patch`).
   - `src/guards/shell/globs.rs`:
     - В `check_concrete_target` (`globs.rs:164`) и `check_unexpanded_tilde_target` (`globs.rs:261`): один раз вычислить `eff_engine: Cow<'_, PolicyEngine>` (`if hardlink { Cow::Owned(engine.without_session_unlocks()) } else { Cow::Borrowed(engine) }`) и передать его в оба вызова (`check_path` и `apply_mixed_manifest_check`), чтобы `ln Makefile alias` и `cp -l Makefile alias` всегда давали `Deny`.
     - В `apply_mixed_manifest_check` (`globs.rs:175`): единый вызов `paths::check_mixed_manifest_path(target_path, eff_ctx, eff_engine, "shell mutation of mixed manifest")`, и при `hardlink && mixed.kind() != DecisionKind::Allow` эскалация в Level 1 `Deny` (не блокируя обычные файлы вроде `ln src/a.rs src/b.rs`; лишние обёртки `is_mixed_manifest_target`/`resolved_is_mixed_manifest` удаляются).
     - В `match_glob_against_level2` (`globs.rs:671`): вынести хелпер `is_glob_prefix_subtree_unlocked(spec, cwd, ctx, engine) -> bool`:
       - Сразу `false`, если `spec.hardlink`, `spec.mode != PathTargetMode::PosixShell`, `spec.norm_pattern.starts_with('~')`, либо (на `#[cfg(unix)]`) `spec.raw_pattern.contains('\\')` (защита от буквального `\` в имени симлинка на Unix).
       - Алгоритм извлечения литерального префикса: `let is_abs = spec.norm_pattern.starts_with('/');`, затем взять сегменты из `spec.norm_pattern.trim_start_matches('/').split('/')` до первого сегмента с `['*', '?', '[', '{']` (пропуская пустые): если `is_abs`, то при пустом списке сразу `return false` (защита от `cd skills && rm /*.md`), иначе `format!("/{}", segs.join("/"))`; если `!is_abs`, то при пустом списке `"."`, иначе `segs.join("/")`.
       - Разрешить префикс через `resolve_path(prefix, PathContext::new(ctx.repo_root, Some(cwd)))` и вернуть `true` **только** если `resolve_path` успешен И **оба** `repo_rel_lexical` и `repo_rel_canonical` равны `Some(rel)` И оба удовлетворяют `engine.is_level2_subtree_unlocked(rel)`. При этом `match_glob_against_fs` всё равно проверит все реальные файлы на диске и Tier 1A! Это чинит `rm skills/*.md`, `cd skills && rm *.md`, `rm /repo/skills/*.md` и блокирует `rm *.toml` (при `--unlock Cargo.toml`), `cd skills && rm /*.md`, `rm 'skills\sub'/*.md` и symlink-в-префиксе (`skills/sub -> ../.github/workflows`).
   - `src/guards/shell/interpreters.rs:1166-1218` (`scan_code_for_paths`): вычислять `let is_link = has_link_indicator(code, mode);` **до** построения `scan_engine`, требовать `if relax && !is_link && !has_write_or_exec_indicator(code, mode == ScanMode::Js)` (иначе `Path("alias").link_to("Makefile")` или `attrgetter`/`syscall` релаксировались бы до `tier1_only()` до проверки `hardlink`!), и передавать `hardlink: is_link` в `check_shell_path_target(...)` (учитывая `mode: ScanMode`, чтобы не было UX-коллизий с `\u`/`\x`/словом `eval`/`exec`/JS `[]`/`for ln in` в Python):
     - токен-матчинг `has_word_token(&lower, ...)` для API создания ссылок: `link`, `symlink`, `linksync`, `symlinksync`, `link_to`, `ln_s`, `ln_sf` (плюс `ln`, `fileutils`, `send`, `public_send`, `__send__` строго при `mode == ScanMode::Full`, без коллизий с `os.unlink`, `fs.unlinkSync`, `readlink`, `islink`, `for ln in` и английским словом `send` в Python/JS);
     - токен-матчинг `has_word_token(&lower, ...)` для спавна подпроцессов и рефлексии: `getattr`, `vars`, `globals`, `locals`, `ctypes`, `importlib`, `builtins`, `syscall`, `system`, `popen`, `subprocess`, `child_process`, `spawn`, `spawnsync`, `execsync`, `execfile`, `execfilesync`, и `reflect` (строго при `mode == ScanMode::Js`);
     - точные подстроки без коллизий с обычным текстом: `hardlink`, `__getattribute__`, `__dict__`, `__import__`, `attrgetter`, `getownpropertydescriptor`, `fromcharcode`, `chr(`, `fromhex`.
     - Это блокирует `os.link`, `Path.link_to`, `fs.linkSync`, `FileUtils.ln`, `os.system("l"+"n ...")`, `subprocess.run(...)`, `getattr(os, "li"+"nk")`, `attrgetter(...)`, `Reflect.get(...)`, `File.send(...)`, при этом пропуская легитимные `python3 -c 'print("\u2192"); ...'` / `for ln in open("Makefile")` / `os.unlink("skills/old.md")` / `node -e 'fs.unlinkSync("skills/old.md")'` / `node -e` с `"- [x]"` и строкой `"exec \"$BIN\""`.

6. **`src/clients/patch.rs` (OpenCode unified diff `a/`/`b/`) и `src/clients/claude.rs` (`ConfigChange 'skills'`):**
   - В `src/clients/patch.rs:593-641`: вынести 6-строчный `path_is_absent(path: &Path) -> Result<bool, PolicyError>` на основе **`fs::symlink_metadata(path)`** (`Err(NotFound) => Ok(true)`, `Ok(_) => Ok(false)`, `Err(e) => Err(PolicyError)` — никогда `fs::metadata`, чтобы висячий симлинк `a -> /missing` гарантированно давал `Ok(false)`) и хелпер `is_synthetic_unlocked_ab_prefix(entry, stripped, ctx, engine) -> Result<bool, PolicyError>`, проверяющий ВСЕ 4 условия одновременно:
     1. `entry.strip_ab_prefix == true`, `entry.raw` начинается с `a/` или `b/`, `stripped` непустой, не абсолютный и не содержит сегмент `..` (`!stripped.split('/').any(|s| s == "..")`, закрывая атаку `a/../Makefile` при `cwd = sub`).
     2. `resolve_path(Path::new(stripped), ctx)` даёт `Some(r)` для обоих `repo_rel_lexical` и `repo_rel_canonical`, и оба удовлетворяют `engine.is_level2_path_unlocked(r)`.
     3. `resolve_path(Path::new(&entry.raw), ctx)` даёт `resolved_raw`, и `path_is_absent(&resolved_raw.lexical)? && path_is_absent(&resolved_raw.canonical)?` равно `true`.
     4. Для `prefix_dir = ctx.effective_cwd().join(prefix_segment)` (`"a"` или `"b"`): строго `path_is_absent(&prefix_dir)? == true` (любой существующий файл, каталог или симлинк `a`/`b` → `Ok(false)`, полностью закрывая `-p0` создание `--- /dev/null` / `+++ a/Makefile` даже при существующем корневом `Makefile`!).
   - Когда `is_synthetic_unlocked_ab_prefix == Ok(true)`, для синтетического `entry.raw` запускается **только** `check_path(Path::new(&entry.raw), entry.op, ctx, &engine.tier1_only())` и пропускается `check_manifest_path_tier` (это блокирует Tier 1A/1B на `a/.quality-gate.json` и одновременно снимает ложный Level 2 отказ и на `a/Makefile`, и на `a/Cargo.toml`), а для `stripped` выполняется полный `eval_patch_candidate` на полном `engine` (`check_path` + `check_manifest_path_tier` + `check_suppressions` + `check_test_tampering`).
   - В `src/clients/claude.rs:323-351` (`eval_skills_change`): в `Strict` режиме после успешного `check_path` разрешать `ConfigChange 'skills'`, если `file_path` строго внутри репозитория (для `resolve_path` — и на Unix при `\` также `resolve_path_literal` — оба `repo_rel_lexical` и `repo_rel_canonical` равны `Some(r)` и оба удовлетворяют `engine.is_level2_path_unlocked(r)`). Глобальные `~/.claude/skills/...` имеют `repo_rel == None` и остаются заблокированными.

7. **`src/proof/stop.rs` (`check_diff_stop_gate` — строгий allowlist из 3 правил):**
   - `check_diff(&repo_root, &DiffMode::WorkingTree, engine.env())` строит чистый `PolicyEngine` без `SessionUnlocks` и возвращает полный `DiffReport`.
   - В `check_diff_stop_gate`:
     - `report.hard_violations` (Class A) и `report.self_protection_changes` (Class B1) блокируют **всегда**.
     - Из `report.protected_changes` (Class B2) находка пропускается, если `(interactive && is_stop_interactive_allowed_rule(&finding.rule))` ИЛИ `(is_stop_session_unlock_allowed_rule(&finding.rule) && finding.path.as_deref().is_some_and(|p| engine.is_level2_path_unlocked(p)))`, где:
       ```rust
       fn is_stop_session_unlock_allowed_rule(rule: &str) -> bool {
           matches!(rule, "quality_config_path" | "governance_file_path" | "mixed_manifest")
       }
       ```
     - `quality_config_symlink`, `governance_file_symlink`, `security_suppression`, `submodule_gitlink` и `path: None` **никогда** не попадают в этот allowlist.
     - `worktree_requires_fresh_check` использует чистый `classify_repo_rel_path` и не ослабляется.

8. **Контекстные `Deny`-подсказки и санитизация env:**
   - `format_unlock_deny_suffix(repo_rel, is_tier1)` возвращает `""` если `!self.session_unlocks.is_active()` (нулевой шум вне `llm-loop`).
   - При активном `SessionUnlocks` (все сравнения case-insensitive):
     - `is_tier1 == true` → `" (Tier 1 self-protection cannot be unlocked via LLM_LOOP_UNLOCK / --unlock)"`;
     - `is_tier1 == false` и для любого литерального `<pat>` без `*`/`?`/`[` путь `rel` равен `<pat>` или начинается с `"{pat}/"` (покрывает `rm -rf skills`, `skills/a.md` и вложенный `plugins/quality-gate`) → `" (LLM_LOOP_UNLOCK entry '<pat>' matches only that exact path; use '<pat>/' or '<pat>/**')"`;
     - `is_tier1 == false` и `rel.contains('/')` и basename `rel` совпадает с `<pat>` без `/` → `" (LLM_LOOP_UNLOCK patterns are repo-root-relative; use '<rel>' or '**/<pat>')"`;
     - `is_tier1 == false` и предкомпилированный `loose_star_set` матчит `rel` → `" ('*' in LLM_LOOP_UNLOCK does not cross '/'; use '**' for subdirectories)"`.
   - В `src/proof/git_sanitized.rs` добавить `"LLM_LOOP_"` в `ENV_REMOVE_PREFIXES` (очищает `LLM_LOOP_RUN`, `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN` в `quality-guard run-check`).
   - В `src/onboarding/verify/mod.rs:43` добавить `"LLM_LOOP_"` в `SANITIZED_ENV_PREFIXES` (очищает все `LLM_LOOP_*` в `quality-guard verify`).
   - В хелперах `tests/` (`tests/client_hooks.rs` — 6 мест, `tests/proof_of_done.rs` — 2 места, `tests/onboarding_init.rs` — 2 места, `tests/onboarding_e2e.rs` — 1 место, `tests/fail_closed.rs:22`) удалять `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN` (и `LLM_LOOP_RUN` где отсутствует), чтобы `cargo test` внутри хода `llm-loop` был полностью герметичен.

### 5. Fail-Closed, обработка паник и деградация `Decision`
- Вся оценка остаётся внутри `std::panic::catch_unwind` в `src/main.rs`.
- Невалидный `LLM_LOOP_UNLOCK`, невалидный непустой `LLM_LOOP_TURN` на ходе исполнителя или битый UTF-8 в `LLM_LOOP_*` возвращают `PolicyError` → `fail_closed_response` в протоколе клиента (`agy`: `exit 0` + `{"decision":"deny","reason":"..."}`; `claude`: `exit 2` + `stderr`; `opencode`: `exit 1` + `stderr`).
- `SessionUnlocks` возвращает только `Decision::allow()` (для совпавшего Level 2) либо не меняет существующий `Decision::deny(...)`; `ForceAsk` и `Ask` не вводятся, деградация `Decision::degrade_for` сохраняется неизменной.
- Контракт `ParseError` для `apply_patch`/MCP/shell: `Write`/`Edit`/`MultiEdit`/`write_file`/`edit_file` (`eval.rs`) ловят битый синтаксис разблокированного манифеста немедленно в `PreToolUse`; для `apply_patch`/MCP/shell (где нет полного `after`-текста в `PreToolUse`) синтаксическую порчу гарантированно ловят `Stop` (`hard_violations/mixed_manifest_error`, Class A), `.githooks/pre-commit` и CI.

## Risks / Trade-offs

- **[Risk] Агент пытается подставить `LLM_LOOP_UNLOCK` или `LLM_LOOP_ROLE=executor` через shell-команду (`export`, `env`, inline `LLM_LOOP_UNLOCK=...`)** → **Mitigation:** `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN` добавлены в `policies/hard-invariants.json -> protected_env_vars` без `is_monotonic_env_var`; любые присваивания/сбросы блокируются Level 1 `deny`. На уровне процесса агент не может изменить `environ` родительского клиента (`agy`/`opencode`/`claude`); от обфусцированного `python3 -c` на том же UID защищают Контуры 2–5 (внешний SHA-256 контроль `llm-loop`, `.githooks/pre-commit`, CI `check-diff --base`, `CODEOWNERS`).
- **[Risk] Обход запрета создания hardlink (`ln Makefile evil`, `cp -l`, `python3 -c 'os.link(...)'`, `ruby -rfileutils -e 'FileUtils.ln(...)'`, `os.system("l"+"n ...")`, `getattr(os, "li"+"nk")`) на разблокированном файле** → **Mitigation:** при `hardlink == true` в `shell/globs.rs` используется единый `Cow<'_, PolicyEngine>` с `engine.without_session_unlocks()`, а в `shell/interpreters.rs` `has_link_indicator(code, mode)` использует `has_word_token` для API создания ссылок/спавна/рефлексии (с гейтингом `ln`/`fileutils` по `ScanMode::Full` и `reflect` по `ScanMode::Js`) + безопасные подстроки (`hardlink`, `__getattribute__`, `chr(`), не давая ложных отказов на `os.unlink`/`fs.unlinkSync`/`for ln in`/Unicode/JS-массивы.
- **[Risk] Обход Class A content/manifest-гвардов через предсуществующий hardlink с прозовым именем (`evil.md -> scripts/check.sh` или `Cargo.toml`)** → **Mitigation:** в `hardlinks.rs` Level 2 unlock разрешается строго при самосовпадении с редактируемым файлом (`resolve::paths_equal`); любой hardlink-алиас под другим именем остаётся `deny`.
- **[Risk] Symlink-target confusion в `Stop` (`skills/evil -> ../scripts/check.sh` при `--unlock skills/**`)** → **Mitigation:** в `check_diff_stop_gate` действует явный allowlist из ровно 3 правил (`quality_config_path`, `governance_file_path`, `mixed_manifest`); `quality_config_symlink` и `governance_file_symlink` никогда не пропускаются.
- **[Risk] Symlink внутри литерального префикса shell-глоба (`rm skills/sub/*.yml`), буквальный `\` на Unix (`rm 'skills\sub'/*.md`) или `cd skills && rm /*.md`** → **Mitigation:** в `match_glob_against_level2` отклоняются `raw_pattern.contains('\\')` на Unix и пустой префикс при `starts_with('/')`, а литеральный префикс резолвится через `resolve_path`, требуя покрытия `subtree_prefixes` для **обоих** `repo_rel_lexical` и `repo_rel_canonical`.
- **[Risk] Обход `-p0` через `--- a/../Makefile` из подкаталога или создание файла в существующем каталоге/симлинке `a/`/`b/` в `patch.rs`** → **Mitigation:** `is_synthetic_unlocked_ab_prefix` запрещает `..` в `stripped`, проверяет `path_is_absent` на `resolved_raw.{lexical,canonical}` и строго `path_is_absent(&prefix_dir)` для `a`/`b` от `ctx.effective_cwd()`, оставляя Tier 1 check через `tier1_only()`.
- **[Risk] Случайная утечка `SessionUnlocks` в CLI `check-diff`, `worktree_requires_fresh_check`, `run-check`, `verify` или `cargo test`** → **Mitigation:** базовые конструкторы `PolicyEngine` всегда создают `SessionUnlocks::empty()`; включение происходит строго в `envelope.rs` (`Scope::Repo`); `LLM_LOOP_*` очищаются префиксом `"LLM_LOOP_"` в `git_sanitized.rs` и `verify/mod.rs`, а также во всех хелперах `tests/`.
- **[Risk] Обход структурного инварианта overbroad-паттернов через POSIX-классы `[!]a]*/**`, `**/[[:print:]a]*` или тильду `~user/...`** → **Mitigation:** POSIX-корректный трекер `[...]` в `has_required_literal_char` с безусловным отказом на `[:`/`[.`/`[=` внутри `[...]` и запретом любого `starts_with('~')`.
- **[Risk] Ложное падение парсера на `--unlock .agents/**` или `--unlock plugins/**` из-за overlap с Tier 1A/1B** → **Mitigation:** парсер не проверяет overlap с Tier 1A/1B; в рантайме `check_level1` выполняется до `check_level2` и гарантированно возвращает `deny` с подсказкой для Tier 1 путей.

## Migration Plan

Изменение полностью обратно совместимо с `v0.3.0`:
- Новые поля в `.quality-gate.json` не добавляются, `min_engine_version` остаётся `"0.3.0"`.
- Вне `llm-loop` (и у ревьюера/оркестратора `llm-loop`) поведение идентично `v0.3.0` на 100%.
- После мержа в `main` достаточно выполнить `make install-local` на рабочей машине разработчика.
