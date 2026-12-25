# Proposal

## Why

На Шаге 0 создан только fail-closed каркас CLI `quality-guard` с заглушкой, отклоняющей любой вход `hook`. Чтобы реализовать рабочий локальный контур защиты `v0.1` из [design.md](../../../design.md), нужно построить само ядро политик (неотключаемые Hard Invariants + проектный контракт `.quality-gate.json`) и все пять детерминированных гвардов, на которые будут опираться `check-diff` / `check-commit-msg` (Change 2) и клиентские адаптеры хуков (Change 3).

## What Changes

- Внедряется двухуровневая модель политик `quality-guard`: встроенные на этапе компиляции (`include_str!`) неотключаемые Hard Invariants (Уровень 1) и полная каноническая схема `.quality-gate.json` (Уровень 2, строгий запрет неизвестных полей и дубликатов ключей, проверка `min_engine_version`, `protect.test_tamper_guard` только `"strict"`, `protect.extra_mixed_manifests` только `[]`, монотонность `interactive` → `strict`, строгое разграничение `Scope::Repo` vs `Scope::Global`).
- Реализуются 5 детерминированных read-only библиотечных гвардов в `src/guards/`:
  - защита путей и самозащита контура (защита глобальных и проектных путей включая `.git` worktree/submodules/`.gitattributes`, защита конфигов и `Makefile`/`GNUmakefile` на любой глубине `**/` против shadow-конфигов в подпапках и для монореп, разрешение от эффективного `cwd`, канонизация сырого пути через предка до схлопывания `..`, защита родительских каталогов при `mv`/`rm`/`chmod`, hardlink-индекс по репо + глобальным путям + исходникам);
  - структурный in-memory AST-diff защищённых секций в `pyproject.toml`, `Cargo.toml` и `package.json` на любой глубине `**/` через чистое ядро `(before, after)` + хелпер частичной правки (с запретом дубликатов JSON-ключей, защитой `Cargo.toml [profile.*]` и fail-closed `deny` при битом манифесте/неприменимом патче);
  - разбор shell-команд через POSIX/Bash AST + `word::parse` (`brush-parser`) с блокировкой обходов git-хуков, `[ci skip]`, любых переопределений `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`/`CARGO_TARGET_*_RUSTFLAGS`/`GOFLAGS`/`PYTEST_ADDOPTS`/`RUSTC_*WRAPPER`, трекингом `cd`/`pushd`, перехватом shell-мутаций защищённых путей и смешанных манифестов и защитой от stack-overflow;
  - мультиязыковой детектор голых/файловых подавлений, security-подавлений (с содержательным `justification:`/`reason:` в комментарии) и test-tampering (включая `.only`/`fit`/`#[ignore = "..."]`/`#[cfg(not(test))]`) по полным затронутым строкам с мультимножественным diff.
- В `Cargo.toml` подключаются 7 pure-Rust зависимостей Change 1 (`clap`, `serde`, `serde_json`, `globset`, `semver`, `toml_edit`, `brush-parser`), поднимается MSRV с `1.85` до `1.98` (в `Cargo.toml` и обеих строках `openspec/config.yaml`), а CLI-разбор в `src/main.rs` переводится на `clap` с полным сохранением fail-closed контракта `hook-cli-protocol`.

### Границы Scope и Out of Scope (Roadmap `design.md`)

- **В Scope (Change 1 из 3 для `v0.1`):** read-only ядро политик, встроенные реестры `policies/*.json`, все 5 гвардов, инъекция окружения `GuardEnv`, миграция CLI на `clap`, MSRV `1.98`, модульные и адверсарные тесты.
- **Out of Scope — Change 2 (`v0.1`, `v01-git-check-diff`):** подкоманды `check-diff [--staged | --base <ref>]` и `check-commit-msg <file>`, разбор `git diff`, чтение `.quality-gate.json` через `git show <ref>:.quality-gate.json`.
- **Out of Scope — Change 3 (`v0.1`, `v01-client-hooks-and-proof`):** полные протокольные адаптеры `agy`, `claude`, `opencode`, клиентские батчи `Edits`/`MultiEdit`/`Append`, best-effort аудит-лог `src/audit.rs` (`audit.jsonl`), `sha2`-квитанции Proof-of-Done и анализ `transcriptPath`, шаблоны `templates/shim/run-hook.sh` и `templates/opencode/quality-gate.ts`.
- **Out of Scope — `v0.2` / `v0.3`:** команды `inspect`, `init`, `verify`, `doctor`, `upgrade`, `self-update`, скилл `setup-quality-gate`, reusable CI-воркфлоу (`GitHub`/`Forgejo`/`GitVerse`), пользовательская схема `protect.extra_mixed_manifests`, адаптеры `Cursor`/`Codex CLI`, шаблоны `GitLab CI`, `ast-grep-core`.

## Capabilities

### New Capabilities
- `policy-engine`: Двухуровневая модель политик (вшитые Hard Invariants + канонический `.quality-gate.json`), проверка `min_engine_version`, строгая валидация схемы, монотонность режима `interactive` → `strict` и разграничение `repo`/`global`.
- `path-self-protection`: Самозащита глобальных и проектных путей контура (включая `.git` worktrees/`.gitattributes`), `**/`-защита конфигов и `Makefile` (вне `Cargo.lock`), защита родительских каталогов при удалении/перемещении, анти-обход symlink/hardlink.
- `mixed-manifest-guard`: Структурный `(before, after)` AST-diff защищённых секций в `pyproject.toml`, `Cargo.toml` и `package.json` на любой глубине `**/` с хелпером частичной правки и безусловным fail-closed `deny` при порче или неприменимом патче.
- `shell-ast-guard`: Детерминированный POSIX/Bash AST-анализ команд и слов (`$(...)`, кавычки, `cd`, `export`, обёртки) на обход git-хуков, `[ci skip]`, любые env-переопределения раннеров и shell-мутации защищённых путей и смешанных манифестов.
- `suppression-test-tamper`: Мультиязыковой анализ полных затронутых строк (мультимножественный diff) на голые/файловые и security-подавления и test-tampering с защитой Уровня 1 и строгим форматом `allowed_suppressions` (`<tool>:<rule>`).

### Modified Capabilities
<!-- Требования существующих спецификаций `decision-model` и `hook-cli-protocol` не меняются: перевод `src/main.rs` на `clap` полностью сохраняет внешний контракт `hook-cli-protocol`. -->

## Impact

- **Затронутые клиенты и форджи:** ядро политик и гварды формируют общую базу для всех клиентов `v0.1` (`agy`, `claude`, `opencode`, `llm-loop`) и защищают конфиги всех целевых форджей (`GitHub`, `Forgejo`, `GitVerse`, а также `.gitlab-ci.yml`/`.gitlab/**`).
- **Пересекаемые trust boundaries:** разбор недоверенного `.quality-gate.json`, недоверенных путей ФС (symlink/hardlink/parent-move/traversal), недоверенного содержимого манифестов (`TOML`/`JSON`), недоверенных shell-команд и текстов патчей; Change 1 не выполняет никаких записей в ФС (кроме временных каталогов в тестах).
- **Код и зависимости:** `policies/*.json`, `src/policy/`, `src/guards/`, `src/main.rs`, `src/lib.rs`, `tests/`. Новые pure-Rust зависимости: `clap`, `serde`, `serde_json`, `globset`, `semver`, `toml_edit`, `brush-parser` (проверка через `cargo deny --locked check all` и `cargo machete`).
- **Правки защищённых путей (требуют `--unlock` в `llm-loop` и ревью `CODEOWNERS`):**
  - `Cargo.toml` и `Cargo.lock` — добавление 7 крейтов и повышение `rust-version = "1.98"`.
  - `openspec/config.yaml` — синхронизация MSRV `1.85` → `1.98` в обеих строках (`context` и `rules.design`).
  - `openspec/specs/**` — только на этапе архивации change (`openspec archive`).
  - Синхронизация корневого `design.md` (MSRV `1.98`, перенос `Makefile` в `protected-globs.json`, перенос `audit.rs` в Change 3).
