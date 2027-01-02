# Proposal: v03-llm-loop-session-unlocks

## Why

После внедрения UX-сброса `v0.3.0` (`v03-ux-reset-and-opt-in-perimeter`) и восстановления OpenCode v2 плагина (`v03-opencode-v2-and-run-check-preflight`) возник прямой конфликт между двумя доверенными контурами при выполнении задач через `llm-loop` на `agy` и `opencode`:

1. В `v0.3.0` удалён модальный `ForceAsk`: все `quality_configs` (`Makefile`, `scripts/check*.sh`, `scripts/install.sh`, CI, `REVIEW.md`), `protect.extra_globs` (`skills/**`, `plugins/**`, `openspec/config.yaml`) и защищённые секции смешанных манифестов (`Cargo.toml`, `pyproject.toml`, `package.json`, `*.csproj`, `pom.xml`) возвращают безусловный `deny` в `PreToolUse`.
2. `llm-loop` пробрасывает в дочерние ходы `LLM_LOOP_RUN=1`, что монотонно поднимает `effective_mode` в `quality-guard` до `strict`, из-за чего `governance_files` (`AGENTS.md`, `SKILL.md`, `.agents/skills/**`) в ходах `llm-loop` также получают `deny`.
3. В задачах, где человек или `llm-loop-epic` осознанно разрешил править конкретные защищённые файлы флагом `--unlock` (например, `Makefile`, `scripts/install.sh`, `skills/**`, `plugins/**`, `templates/**`, `Cargo.toml`, `AGENTS.md`), `llm-loop` уже передаёт stateless-контракт окружения в ход исполнителя:
   - `LLM_LOOP_RUN=1`
   - `LLM_LOOP_ROLE=executor` (у ревьюера — `reviewer` без `LLM_LOOP_UNLOCK`; у оркестратора `epic` — `LLM_LOOP_ROLE=epic` со снятыми `LLM_LOOP_RUN`/`LLM_LOOP_UNLOCK`/`LLM_LOOP_TURN`; у `checks_once()` — все 4 сняты)
   - `LLM_LOOP_TURN=<mark>` (непустая метка активного хода)
   - `LLM_LOOP_UNLOCK=<JSON-массив строк>` (только на ходе исполнителя при непустом `--unlock`)
4. Без поддержки этого контракта в `quality-guard` любой `llm-loop run --unlock ...` по файлам Уровня 2 жёстко блокируется в `PreToolUse` на `agy` и `opencode` — в том числе предстоящий этап `v03-code-quality-packs`, где `templates/**` будет содержать шаблоны конфигов линтеров (`biome.json`, `.golangci.yml`, `deny.toml`, `ruff.toml`). Альтернативы (отключать хуки целиком на весь ход или временно ослаблять `.quality-gate.json`) разрушают защиту по Tier 1A, Class A (`# noqa`, `#[ignore]`, `--no-verify`) и всем неразблокированным файлам.

## What Changes

- **Политика и парсинг сессионных разблокировок (`src/policy/unlocks.rs`, `src/policy/env.rs`, `src/policy/mod.rs`, `policies/hard-invariants.json`):**
  - В `policies/hard-invariants.json -> protected_env_vars` добавляются `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN` (без послабления `is_monotonic_env_var`: любая попытка задать, экспортировать или сбросить их в shell → безусловный `deny` Level 1).
  - В `PolicyEngine` вводится компактный `SessionUnlocks`, который **всегда пуст** во всех базовых конструкторах (`baseline`, `strict_repo_baseline`, `from_project_json`, `load`, `tier1_only`) и активируется **только** явным opt-in вызовом из проектного хука (`src/clients/envelope.rs`, ветка `Scope::Repo`). Тем самым CLI `quality-guard check-diff`, `classify_repo_rel_path*`, `quality_config_decision`, `governance_decision` и `Scope::Global` структурно не могут ослабляться через `LLM_LOOP_UNLOCK`.
  - Условия активации (все одновременно): `Scope::Repo`, truthy `LLM_LOOP_RUN`, строгое `LLM_LOOP_ROLE == "executor"`, валидный непустой `LLM_LOOP_TURN` (`<= 256` Б без управляющих символов) и валидный JSON-массив строк в `LLM_LOOP_UNLOCK` (лимиты размера/числа записей; нормализация `\` → `/`, циклическое снятие `./`, `dir/` → `dir/**`; repo-root-relative `globset` с `literal_separator(true)` и `case_insensitive(true)`; POSIX-корректный структурный запрет overbroad-паттернов без хотя бы одного `[A-Za-z0-9_-]` вне `[...]`).
  - Невалидный UTF-8 в любых `LLM_LOOP_*`, невалидный непустой `LLM_LOOP_TURN` (`> 256` Б или с управляющими символами) либо невалидный `LLM_LOOP_UNLOCK` на активном ходе исполнителя → fail-closed `PolicyError` (`deny`). Пересечение паттерна с Tier 1A/1B **не** роняет парсер (чтобы `--unlock .agents/**` или `--unlock plugins/**` работали для Level 2 файлов), поскольку в рантайме `check_level1` всегда выполняется раньше и безусловно блокирует Tier 1A и активный Tier 1B.
- **Разблокировка строго Уровня 2 при сохранении всех инвариантов безопасности (`src/guards/`, `src/clients/`, `src/proof/`):**
  - В `src/guards/paths.rs` вводятся два переиспользуемых хелпера (`check_level2_repo_rel` и `check_mixed_manifest_path`) и 6-строчный `is_level2_subtree_unlocked` по плоскому списку литеральных префиксов `<prefix>/**` (без glob-inclusion солвера).
  - Поддерживается сквозной паритет для Level 2 (`quality_configs`, `protect.extra_globs`, `governance_files`, `ManifestDiffOutcome::ProtectedChange`) across `write_file`/`edit_file`/`Write`/`Edit`/`MultiEdit`/`edit`/`multiedit`/`NotebookEdit`, `apply_patch`/`patch` (включая безопасное снятие ложного Level 2 отказа и `check_manifest_path_tier` на синтетическом `a/`/`b/`-кандидате unified diff в `src/clients/patch.rs` строго при отсутствии `a`/`b` на диске), MCP, shell-мутаторов (`!hardlink`), удаления/перемещения разблокированных поддеревьев (`ancestors.rs` с fail-closed проверкой каталога), статических POSIX shell-глобов (`!hardlink` с `resolve_path` на литеральном префиксе, блокируя symlink-в-префиксе, `/*.md` и буквальный `\` на Unix), самосовпадения файла с `nlink > 1` в `hardlinks.rs` (запрещая любой hardlink-алиас по другому пути!) и `Claude` `ConfigChange 'skills'` внутри `repo_root`.
  - **Никогда не разблокируются:** Tier 1A, Tier 1B/1C, Class A (`bare_suppression`, `test_tamper`, превышение `max_new_suppressions`, `--no-verify`, `[ci skip]`, `protected_env_vars`, `ManifestDiffOutcome::ParseError` на битом TOML/JSON/XML/`<!DOCTYPE>`), создание hardlink (`ln`, `cp -l`, inline `os.link`/`fs.linkSync`/`Path.link_to`/`FileUtils.ln`, спавн подпроцессов и рефлексия в интерпретаторах, без ложного срабатывания на `os.unlink`/`fs.unlinkSync`/`for ln in`/Unicode/JS-массивы), обоснованные `security_suppression`, `submodule_gitlink` и CLI `quality-guard check-diff` (CI/`CODEOWNERS`).
  - В opt-in `Stop` (`src/proof/stop.rs`, `check_diff_stop_gate`) `SessionUnlocks` пропускает в `report.protected_changes` **строго** allowlist из 3 правил: `quality_config_path`, `governance_file_path`, `mixed_manifest` (никогда `quality_config_symlink`, `governance_file_symlink`, `security_suppression`, `submodule_gitlink` и без влияния на `worktree_requires_fresh_check`).
- **Контекстные `Deny`-подсказки и санитизация окружения (`src/proof/git_sanitized.rs`, `src/onboarding/verify/mod.rs`, `tests/`):**
  - Строго при активном `LLM_LOOP_RUN=1` + `SessionUnlocks` (и никогда вне `llm-loop`) `Deny`-причины дополняются адресной подсказкой (Tier 1 не разблокируется через `--unlock`; голый каталог `skills`/`plugins/quality-gate` vs `dir/`/`dir/**`; repo-root-relative `Cargo.toml` vs `crates/foo/Cargo.toml`; `*` не пересекает `/` — по предкомпилированному `loose_star_set`).
  - В `src/proof/git_sanitized.rs` (`quality-guard run-check`), `src/onboarding/verify/mod.rs` (`SANITIZED_ENV_PREFIXES`) и тестовые хелперы `tests/` добавляется очистка `LLM_LOOP_*`, чтобы прогон `./scripts/check.sh` и `verify` внутри хода `llm-loop` не наследовал активные разблокировки.
  - Актуализация корневого `design.md` (описание контракта `LLM_LOOP_UNLOCK`).

## Scope & Out of Scope (Roadmap `design.md`)

- **Входит в scope (стабилизация этапа `v0.3` из `design.md` перед `v03-code-quality-packs`):**
  - Поддержка `SessionUnlocks` (`LLM_LOOP_RUN`/`LLM_LOOP_ROLE`/`LLM_LOOP_TURN`/`LLM_LOOP_UNLOCK`) строго для Level 2 в проектных хуках (`agy`, `claude`, `opencode`) и opt-in `Stop`.
  - Защита `LLM_LOOP_{ROLE,UNLOCK,TURN}` в `protected_env_vars` и санитизация окружения в `run-check`, `verify` и `tests/`.
  - Контекстные `Deny`-подсказки при активном `SessionUnlocks` и актуализация `design.md`.
- **Out of Scope:**
  - Изменения в `llm-loop-coder` (контракт уже реализован в `main` `llm-loop-coder`, `.githooks/pre-commit` не требует правок, т.к. `epic_child_env` снимает `LLM_LOOP_RUN`).
  - Изменения в `src/guards/manifests.rs`, `src/decision.rs`, `src/audit/mod.rs` (`audit.jsonl` и wire-протоколы клиентов не меняются).
  - Разблокировка Tier 1A / Tier 1B / Tier 1C, Class A, `security_suppression` или ослабление CLI `check-diff` / `.githooks/pre-commit` / CI.
  - Автоматическое `anywhere`-сопоставление или расширение голых имён каталогов по ФС (`fs::metadata("skills").is_dir()`).
  - Пакеты правил качества кода (`v03-code-quality-packs`), дублирование/ast-grep (`v03-duplication-ast-grep-and-ratchet`), новые клиенты (`v03-integrations`) и подъём версии выше `0.3.0`.

## Affected Clients, Forges & Trust Boundaries

- **Клиенты:**
  - `agy`, `opencode`, `claude` — проектные хуки (`Scope::Repo`) активируют `SessionUnlocks` для Level 2 при выполнении всех 5 условий `LLM_LOOP_*`; в обычных сессиях вне `llm-loop`, у ревьюера (`reviewer`) и оркестратора (`epic`) поведение не меняется на 100%.
  - `llm-loop` — прямой потребитель контракта (`executor_child_env` с `--unlock`).
- **Форджи (`GitHub`, `Forgejo`, `GitVerse`):** шаблоны CI-воркфлоу, `policy-guard.yml` и CLI `check-diff --base` не меняются; любые правки защищённых файлов по-прежнему дают `exit 3` (`review_required`) для `CODEOWNERS` и human approval.
- **Trust boundaries:**
  - Граница `llm-loop -> client (agy/opencode/claude) -> run-hook.sh -> quality-guard hook`: агент не может модифицировать `environ` родительского процесса клиента; попытки задать/экспортировать/сбросить `LLM_LOOP_{ROLE,UNLOCK,TURN}` через shell режутся Level 1 (`protected_env_vars`).
  - Граница `PreToolUse -> Контуры 2–5`: `check-diff` CLI (Контур 2 `.githooks/pre-commit`, Контур 4 CI) и `CODEOWNERS` (Контур 5) структурно не читают `LLM_LOOP_UNLOCK`; внешний SHA-256 контроль и ревьюер `llm-loop` дополнительно проверяют фактический diff хода.
  - Граница `PreToolUse -> Class A / Hardlinks / Symlinks`: даже внутри разблокированного файла запрещены `# noqa`/`#[allow]`/`#[ignore]`, битые манифесты (`ParseError`), создание hardlink (`ln`/`cp -l`/`os.link`/`FileUtils.ln`), запись через hardlink-алиас под другим именем (например прозовым `evil.md`) и симлинки на неразблокированные цели.

## Protected Paths Requiring `--unlock` or `CODEOWNERS` Review

По `.llm-loop.toml` и `.github/CODEOWNERS` изменения затрагивают защищённые пути:
- `policies/hard-invariants.json` (`policies/**` — требуется `--unlock`)
- `openspec/specs/**` и `openspec/changes/archive/**` (при архивации change — требуется `--unlock` и ревью `CODEOWNERS`)

## Capabilities

### Modified Capabilities
- `policy-engine`: добавление контракта сессионных разблокировок Level 2 (`LLM_LOOP_UNLOCK`) строго для `Scope::Repo` хуков с fail-closed валидацией и структурной изоляцией от `check-diff` и `Scope::Global`.
- `path-self-protection`: точечное разрешение Level 2 путей, разблокированных поддеревьев (`ancestors`) и самосовпадения `nlink > 1` (`hardlinks`) при сохранении безусловного `deny` для Tier 1A/1B/1C и любых hardlink-алиасов по другому пути.
- `mixed-manifest-guard`: разрешение `ProtectedChange` в `PreToolUse` для разблокированного пути смешанного манифеста при сохранении безусловного `deny` на синтаксические ошибки и `exit 3` в `check-diff`.
- `shell-ast-guard`: добавление `LLM_LOOP_{ROLE,UNLOCK,TURN}` в `protected_env_vars` (без `is_monotonic_env_var`), запрет создания hardlink (`ln`, `cp -l`, inline `os.link`/`fs.linkSync`/`FileUtils.ln`/обфускация) даже для разблокированных путей и поддержка `LLM_LOOP_UNLOCK` для конкретных путей и литеральных префиксов POSIX shell-глобов (`!hardlink`).
- `client-hook-adapters`: активация `LLM_LOOP_UNLOCK` в `Scope::Repo` хуках, снятие ложного Level 2 и mixed-manifest отказа на синтетическом `a/`/`b/`-кандидате unified diff в `apply_patch`/`patch`, поддержка `ConfigChange 'skills'` внутри репо и контекстные `Deny`-подсказки.
- `proof-of-done`: строгий allowlist из 3 правил (`quality_config_path`, `governance_file_path`, `mixed_manifest`) для `LLM_LOOP_UNLOCK` в opt-in `Stop` без `*_symlink`/`security_suppression`/`submodule_gitlink` и очистка `LLM_LOOP_*` в `quality-guard run-check`.
- `onboarding-doctor-verify`: очистка `LLM_LOOP_*` в изолированной среде канареек `quality-guard verify`.
