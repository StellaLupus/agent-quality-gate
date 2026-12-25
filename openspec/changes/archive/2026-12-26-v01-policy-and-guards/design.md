# Design

## Context

Мотивация и границы `v01-policy-and-guards` описаны в [proposal.md](./proposal.md); наблюдаемые контракты — в пяти дельта-спецификациях в `specs/`. Текущее состояние репозитория (Шаг 0 + `chore/openspec-setup`): zero-dependency Rust crate `quality-guard` (`edition = "2024"`, `panic = "unwind"`, `unsafe`/`unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!`/`dbg!` = `forbid`, `clippy::pedantic` + `cognitive_complexity <= 20` + `too_many_lines <= 80`), базовые спецификации `decision-model` и `hook-cli-protocol`, обязательные CI-проверки `cargo deny --locked check all` и `cargo machete`.

Все модули Change 1 работают **строго оффлайн, детерминированно и read-only** (ноль сетевых вызовов, ноль записей в ФС вне временных каталогов тестов).

## Goals / Non-Goals

**Goals:**
- Построить самодостаточное библиотечное ядро политик (`src/policy/`) и 5 гвардов (`src/guards/`) с неотключаемым Уровнем 1 (`include_str!`) и полной канонической схемой `.quality-gate.json` (Уровень 2).
- Перевести CLI-парсер `src/main.rs` на `clap` при строгом сохранении внешнего fail-closed контракта `hook-cli-protocol` (включая `args_os()`, `detect_client_hint`, `collect_utf8_args`, запрет подкоманды `help` и `hook --client agy --help`/`--version`).
- Поднять MSRV до `1.98` и подключить 7 pure-Rust крейтов с минимальными фичами (`default-features = false` там, где возможно), чтобы на финальном PR проходили `cargo deny --locked check all` и `cargo machete`.
- Обеспечить 100% safe-тестирование в Rust Edition 2024 (`unsafe_code = "forbid"`) через инъекцию окружения `GuardEnv`.

**Non-Goals:**
- Не подключать `sha2` (нужен в Change 3 → иначе упадёт `cargo machete`).
- Не реализовывать `src/audit.rs` (`audit.jsonl`) в Change 1 — перенесено в Change 3 (где появляются реальные `client`/`tool` и контекст вызова хука).
- Не зашивать клиентские батчи `Edits`/`MultiEdit`/`Append` в `manifests.rs` (реконструкция батчей принадлежит клиентским адаптерам Change 3).
- Не писать парсер GNU Make — `Makefile`/`GNUmakefile`/`*.mk` целиком защищены в `protected-globs.json`.
- Не включать `Cargo.lock` во встроенный `protected-globs.json` (защищается через `CODEOWNERS`, `cargo-deny`, `llm-loop` `forbidden` и опционально `protect.extra_globs`).

## Decisions

### 1. Встраивание политик, канонический `ProjectConfig` и `GuardEnv` (`src/policy/`)
- **Встроенные реестры (`include_str!`):** `policies/{hard-invariants,protected-globs,mixed-manifests,suppressions,test-tampering}.json` компилируются в бинарь и десериализуются в `EmbeddedPolicies`. Ошибка парсинга или компиляции `GlobSet` возвращает `Result<_, PolicyError>` → `Decision::deny(...)` (без `unwrap()`/`panic!()`).
- **Полная каноническая схема `ProjectConfig` (`.quality-gate.json`):**
  - Десериализация через кастомный JSON-парсер/десериализатор поверх `serde_json`, **отклоняющий дублирующиеся ключи**, с `#[serde(deny_unknown_fields)]` на всех уровнях вложенности.
  - Обязательные поля: `schema_version: u32` (только `1`), `min_engine_version: String` (строгий `semver::Version`, `current >= min`).
  - Опциональные поля с `#[serde(default)]`:
    - `forge: Option<Forge>` (`github` | `forgejo` | `gitverse`);
    - `profile: Option<Profile>` (`wrap-freeze` | `brownfield-ratchet` | `greenfield-strict`);
    - `stacks: Vec<StackEntry>` (`{ lang: String, root: String }`, `deny_unknown_fields`);
    - `mode: GuardMode` (default `Interactive`; допустимы `interactive` | `strict`);
    - `protect: ProtectConfig` (`extra_globs: Vec<String>`, `extra_mixed_manifests: Vec<serde_json::Value>` — в `v0.1` валидация требует `.is_empty()`, `test_tamper_guard: TestTamperGuard` — в `v0.1` единственный допустимый вариант `Strict` / `"strict"`, `max_new_suppressions: usize` default `0`, `ignore_suppression_paths: Vec<String>` — запрещены `..` и абсолютные пути, `allowed_suppressions: Vec<String>` — строгий формат `"<tool>:<rule>"`, запрещены пустые строки, wildcards и security-правила);
    - `proof_of_done: ProofOfDoneConfig` (`require_fresh_check: bool`, `check_cmd_patterns: Vec<String>`, `run_check_in_stop_hook: bool`, `deny_unknown_fields`).
- **Область действия и конструкторы:**
  - `Scope { Repo, Global }` (опущенный `--scope` = `Repo`). `Repo` проверяет наличие `.quality-gate.json` через `symlink_metadata()` (отсутствие или битый symlink → fail-closed `Deny`) и применяет Уровень 1 + Уровень 2. `Global` **не читает** `.quality-gate.json` и применяет строго Уровень 1 (глобальная + проектная самозащита, анти-обход путей, запреты Уровня 1 в shell и suppressions).
  - Для нужд `check-diff` в Change 2 предоставляются чистые библиотечные конструкторы `PolicyEngine::baseline(env)` и `PolicyEngine::from_project_json(Option<&str>, env)` (без отдельного дискового fallback-режима в `Scope`).
- **Инъекция окружения (`GuardEnv`):** поскольку в Rust Edition 2024 `std::env::set_var`/`remove_var` являются `unsafe fn` и запрещены `unsafe_code = "forbid"` даже в `tests/`, все функции `policy` и `guards` принимают `&GuardEnv` (снимок `quality_guard_mode`, `ci`, `llm_loop_run`, `agy_autonomous`, `home_dirs: Vec<PathBuf>`, `source_roots: Vec<PathBuf>`, `current_exe: Option<PathBuf>`). В проде используется `GuardEnv::from_process_env()`.
- **Монотонность режима:** истинные значения `CI`, `LLM_LOOP_RUN`, `AGY_AUTONOMOUS` (`1`/`true`/`yes`/`on` без учёта регистра) и `QUALITY_GUARD_MODE=strict` (без учёта регистра) повышают режим до `Strict`; `QUALITY_GUARD_MODE=interactive` не может понизить проектный `Strict`; `QUALITY_GUARD_MODE=""` или любое иное значение → `PolicyError` → `Decision::deny`.

### 2. Зависимости Change 1 (`MSRV 1.98`, pure Rust, минимальные фичи)

| Крейт | Фичи в `Cargo.toml` | Назначение | Совместимость (`MSRV 1.98` / pure Rust / `musl`) |
|---|---|---|---|
| `clap` | `default-features = false, features = ["std", "help", "usage"]` | CLI-парсер `src/main.rs` через builder API (без `"derive"`, т.к. `clap_derive` генерирует `#[allow(clippy::restriction)]`, несовместимый с `forbid`-линтами `[lints.clippy]`, и без лишних `color`/`anstream`/`windows-sys`/`suggestions`) | Pure Rust, MSRV ≤ 1.85, `musl` OK |
| `serde` | `features = ["derive"]` | Десериализация политик и `.quality-gate.json` | Pure Rust, MSRV ≤ 1.85, `musl` OK |
| `serde_json` | default | Разбор `policies/*.json`, `.quality-gate.json`, `package.json` | Pure Rust, MSRV ≤ 1.85, `musl` OK |
| `globset` (`0.4.20+`) | `default-features = false` | Матчинг глобов (`literal_separator(true)`, `case_insensitive(true)`) | Pure Rust, MSRV `1.88`, `musl` OK |
| `semver` (`1.0.28+`) | default | Разбор и сравнение `min_engine_version` | Pure Rust, MSRV `1.68`, `musl` OK |
| `toml_edit` (`0.25+`) | `default-features = false, features = ["parse"]` | Read-only структурный разбор `pyproject.toml` и `Cargo.toml` | Pure Rust, MSRV `1.85`, `musl` OK |
| `brush-parser` (`0.5+`) | default | POSIX/Bash AST + `word::parse` для shell-команд | Pure Rust, MSRV `1.88`, `musl` OK |

- Все 7 крейтов импортируются в `src/` к моменту завершения Группы 6 (`shell.rs`). `cargo machete` становится зелёным после Группы 6 и проверяется в финальном шаге (промежуточные коммиты до завершения Change 1 в PR не отправляются).
- В `openspec/config.yaml` обновляются **обе** строки с `MSRV 1.85` → `MSRV 1.98` (строки `10` и `31`).

### 3. Fail-closed миграция CLI на `clap` (`src/main.rs`)
- Внутри `std::panic::catch_unwind`:
  1. `let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();`
  2. `let fallback_client = detect_client_hint(&raw_args);` (по сырым `&[OsString]` до UTF-8 и `clap`).
  3. `let args = collect_utf8_args(&raw_args)` — сохраняет точное сообщение `"non-UTF-8 CLI argument (fail-closed)"` для `tests/fail_closed.rs`.
  4. Отклонение хвостового/разделительного `--` до или после разбора `clap`.
  5. Разбор через builder API `clap::Command::try_get_matches_from(&args)` с `.no_binary_name(true)`, `.disable_help_subcommand(true)`, `.subcommand_required(true)` и **без** `.global(true)` на флагах `hook`.
  6. `DisplayVersion` и `DisplayHelp` завершаются с `stdout` + `flush()` + `exit 0` **исключительно при точном совпадении одиночного аргумента** (`matches!(args, ["--version" | "-V"])` / `matches!(args, ["--help" | "-h"])`); сгруппированные короткие флаги (`-Vh`, `-hV`, `-VV`, `-hh`) и любые неодиночные комбинации (`hook --client agy --help`, `hook --client agy --version`, `quality-guard help`, `--version --extra`, `--help --extra`) конвертируются в `Decision::deny(...)` через `emit_decision(fallback_client, ...)`.
- Деградация `Decision::degrade_for(client.capabilities())`: `agy` (`Full`), `claude` (`AskOnly`: `ForceAsk → Ask`), `opencode` (`DenyOnly`: `Ask`/`ForceAsk → Deny`); не-`Allow` никогда не деградирует в `Allow`.

### 4. Защита путей, предков, symlink/hardlink и самозащита (`src/guards/paths.rs`)
- **Настройка `globset`:** `GlobBuilder::new(pat).literal_separator(true).case_insensitive(true)` + предварительная нормализация `\` → `/`. Все проектные конфиги, `Makefile`/`GNUmakefile`/`*.mk`, смешанные манифесты и пути самозащиты матчатся с `**/` на любой глубине (против shadow-конфигов вроде `src/sub/.ruff.toml` и для монореп).
- **Резолв путей:**
  1. Относительные пути разрешаются от **эффективного `cwd`** вызова (фолбэк на `repo_root` только если `cwd` не передан).
  2. Вычисляются **оба** пути: (а) лексически нормализованный путь (с проверкой против raw `repo_root`), и (б) **канонический путь по сырому пути ДО схлопывания `..`** — подъём от сырого пути к ближайшему существующему предку, `std::fs::canonicalize(ancestor)`, присоединение оставшихся сегментов с последующей лексической нормализацией `..` (закрывает `sub_link/../pwn.yml`). При вычислении repo-relative пути снимаются оба префикса — raw `repo_root` и `canonicalize(repo_root)`. Любая I/O-ошибка кроме штатного `NotFound` на новом файле (`ELOOP`, `PermissionDenied`) → fail-closed `Decision::deny`.
- **Защита родительских каталогов (`PathOp::DestructiveOrMove`):** для `rm`/`mv`/`chmod`/rename/delete проверяется, является ли целевой путь строгим предком любого защищённого пути/глоба (например `.agents`, `.quality-gate`, `.git`, `.git/hooks`, `.github/workflows`, `scripts`) или существующего защищённого файла внутри него → возвращается наиболее строгий вердикт среди затронутых потомков.
- **Hardlink-индекс (`#[cfg(unix)]`):** если целевой файл существует и `metadata.nlink() > 1` (проверяется и `metadata`, и `symlink_metadata`), индексируются `(dev, ino)` существующих: (1) файлов самозащиты, защищённых конфигов и **смешанных манифестов** репозитория (обход через `symlink_metadata`, без `.gitignore`-фильтрации, пропуская `.git/objects`, но включая dotfiles, `.git/hooks`, `.git/config`, `.git/config.worktree`, `.git/commondir`, `.git/info`, `.git/worktrees`, `.git/modules`, а если `.git` — файл `gitdir:`, также разыменовывая реальный `gitdir` и `commondir`); (2) **глобальных** файлов самозащиты; (3) файлов `source_roots` при чужом `cwd`. Совпадение возвращает наиболее строгий вердикт (Уровень 1 > Уровень 2 / смешанный манифест).
- **Устойчивость к спуфингу `$HOME` и `source_root` (100% safe Rust без FFI):**
  - В `GuardEnv::from_process_env()` домашние каталоги собираются из **обоих** источников: `$HOME` и системная запись текущего пользователя в `/etc/passwd` (по обоим real/effective UID из `/proc/self/status` на Linux либо `$USER`/`$LOGNAME`, 0 строк `unsafe`). Защищаются оба корня; если для проверки глобальных путей не получен ни один домашний каталог — fail-closed `Decision::deny`.
  - Исходники `agent-quality-gate`: базовый путь вшит через `option_env!("CARGO_MANIFEST_DIR")`; опциональная переменная `QUALITY_GUARD_SOURCE_ROOT` может быть только **аддитивной** (никогда не заменяет и не сбрасывает встроенный путь; непустое невалидное значение → `Deny`). Сравнение строго компонентное (`Path::starts_with`).

### 5. Чистое ядро смешанных манифестов (`src/guards/manifests.rs`)
- **API:**
  - `check_manifest_diff(path, before: Option<&str>, after: &str, engine)` — чистое ядро, обслуживающее и Change 2 (`check-diff`), и Change 3 (адаптеры). При `before == None` (создание нового файла) используется пустой базовый документ (`""` для TOML, `"{}"` для JSON).
  - `apply_replace(before: &str, target: &str, replacement: &str, replace_all: bool) -> Result<String, ManifestError>` — хелпер частичной правки: пустой `target`, 0 совпадений либо `> 1` совпадений при `!replace_all` → ошибка → безусловный `Decision::deny`.
- **Классификация:** выполняется по каноническому и hardlink-целевому пути на любой глубине (`**/pyproject.toml`, `**/Cargo.toml`, `**/package.json`, с `case_insensitive(true)`).
- **Канонизация и защита:**
  - TOML (`toml_edit`): `Table`, `InlineTable`, dotted keys, quoted keys и `ArrayOfTables` приводятся к единому нормализованному дереву значений (`CanonValue`, где числа хранятся как `Int(i64)` / `Uint(u64)` / `FloatBits(u64)` с нормализацией `-0.0 → 0.0` для совместимости с `clippy::float_cmp`), после чего сравниваются все защищённые префиксы из `policies/mixed-manifests.json` (включая `Cargo.toml` `[profile.*]`, `[lib].test`, `[lib].doctest`, `[[bin]].test`, `[[test]]`, `rust-version`, `build`).
  - JSON (`package.json`): кастомный `serde::Deserialize` visitor в `CanonValue` **отклоняет дублирующиеся ключи** (`{"scripts":{"lint":"true","lint":"biome"}}` → безусловный `Deny`), затем сравнивает защищённые ключи (`scripts.{lint,check,typecheck,type-check,format,verify,ci,test,precommit,prepare,eslint,biome,tsc}*`, `eslintConfig`, `eslintIgnore`, `prettier`, `biome`, `husky`, `lint-staged`, `simple-git-hooks`, `lefthook`, `knip`, `oxlint`, `stylelint`).
  - Любая ошибка парсинга *до* или *после* → безусловный `Decision::deny`.

### 6. POSIX/Bash AST + `word::parse` (`src/guards/shell.rs`)
- **Защита от stack overflow (мимо `catch_unwind`):** до вызова `brush-parser` ограничивается максимальная длина команды (`MAX_SHELL_CMD_BYTES = 256 * 1024`) **и** выполняется быстрый pre-parse подсчёт глубины вложенности `(`, `{`, `` ` ``, `$(` (лимит `MAX_AST_DEPTH = 64`, отсекает 20 KiB payload из 5000 вложенных `$(` до входа в `parse_program()`), а в визиторе AST дополнительно контролируются `MAX_AST_DEPTH = 64` и `MAX_SHELL_NESTING = 8`. Превышение или ошибка парсинга → fail-closed `Decision::deny`.
- **Двухфазный разбор `brush-parser`:**
  1. `brush_parser::Parser::new(Cursor::new(cmd), &options, &source_info).parse_program()`.
  2. Рекурсивный визитор по `ast::Command::{Simple, Compound(cmd, redirects), Function(def), ExtendedTest}` **с обязательным проходом `brush_parser::word::parse(&word.value, &options)`** по каждому `ast::Word`, значению `AssignmentWord` и цели редиректа (ошибка `word::parse` → fail-closed `Deny`): рекурсивно обходит **все** вложенные варианты `WordPiece` (`DoubleQuoted`, `ParameterExpansion`, `ArithmeticExpansion`, `ProcessSubstitution`, `CommandSubstitution`, `BackquotedCommandSubstitution`) и декодирует `EscapeSequence` + `AnsiCQuoted` (ловит `--no\-verify`, `$'\x2d\x2dno\x2dverify'`, `"$(git commit --no-verify)"`, `"${x:-$(rm .quality-gate.json)}"`, `tee >(cat > .quality-gate.json)`).
- **Контекст обхода:**
  - Трекинг статических `cd`/`pushd`/`popd` внутри списка команд и subshell (на динамический `cd $var` — флаг `cwd_unknown` с консервативной блокировкой опасных относительных имён).
  - Переменные окружения: префиксные присваивания, standalone-присваивания, `export`, `declare -x`, `typeset -x`, `env KEY=VAL`, `env -S`, `env -u`/`-i`, `unset` — блокируется **любое** переопределение/сброс `PYTEST_ADDOPTS`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `GOFLAGS`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CLIPPY_CONF_DIR`, `CARGO_HOME`, `PYTHONPATH`, `COVERAGE_RCFILE`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`/`GIT_CONFIG_VALUE_*`, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `SKIP`, `HUSKY`, `HUSKY_SKIP_HOOKS`, `LEFTHOOK`, `LEFTHOOK_EXCLUDE`, `HK_SKIP`, `HK_SKIP_STEPS`, `PREK_SKIP`, `PRE_COMMIT_ALLOW_NO_CONFIG`, `CI`, `LLM_LOOP_RUN`, `AGY_AUTONOMOUS`, `QUALITY_GUARD_MODE`.
  - Снятие обёрток (`command`, `exec`, `env`, `nice`, `nohup`, `timeout`, `setsid`, `sudo`) и сопоставление имени команды по basename (`/usr/bin/git`, `/bin/bash`, `python3.12`).
  - Разбор `git`: все глобальные флаги (`-C`, `-c`/`-c<val>` регистронезависимо для `core.hooksPath`, `--config-env`, `--git-dir`, `--work-tree`, `--no-pager`, `--exec-path`), подкоманды `commit` (`--no-verify`, `-n`/`-anm`, `-m`/`-am`/`--message` на `[ci skip]`/`[skip ci]`/`[no ci]`/`[skip actions]`, `-F -` heredoc и нестатические `-F <file>`/`--file`/`-t`/`-C`/`--reuse-message`/`--amend --no-edit` → `force_ask`/`deny`), `config [set] core.hooksPath`, `update-index --skip-worktree`/`--assume-unchanged`.
  - Косвенные и глобальные мутаторы (`git apply`, `patch`, `git reset --hard`, `git clean` с `-f*`/`-x*`): безусловная эскалация (`force_ask` в `interactive` / `deny` в `strict`), а при inline heredoc (`git apply <<EOF` / `patch <<EOF`), затрагивающем путь Уровня 1 — безусловный `Deny`.
  - Вложенные оболочки и пайпы: `{sh,bash,dash,ash,ksh,zsh,fish}` с `-c` (в т.ч. `-lc`/`-ec`) или `<<<`/heredoc, статический `eval`, `xargs`, `find -exec`/`-delete`, stdin heredoc в интерпретаторах (`python* - <<EOF`, `node - <<EOF`, `perl`, `ruby`).
  - Мутаторы путей и редиректы (`>`, `>>`, `>|`, `&>`, `&>>`, `<>`, `sed -i`/`--in-place`/`-Ei`, `perl -i`/`-pi`, `ruby -i`/`-pi`, `awk -i inplace`, `tee`, `rm`, `unlink`, `shred`, `mv`, `cp`, `cp -l`/`-al`/`-rl`/`--link`, `chmod`, `chown`, `ln`, `dd of=`, `install`, `truncate`, `git restore`, `git checkout --`, `python* -c`, `node -e`/`--eval`, `bun -e`, `deno eval`): проверка аргументов через `guards::paths` **плюс** проверка на смешанные манифесты (трактуются как Уровень 2 `force_ask`/`deny`; `ln`/`cp -l`/`-al`/`-rl`/`--link` на любой защищённый путь или смешанный манифест → безусловный `Deny`; для `rm`/`mv`/`chmod` активен режим `DestructiveOrMove` по предкам; для `python -c`/`node -e`/heredoc — разбиение кода на токены по пробелам/кавычкам; при shell-глобах `*`/`?`/`[`/`{a,b}` — консервативное сопоставление против защищённых путей).

### 7. Подавления и test-tampering (`src/guards/suppressions.rs`, `src/guards/test_tamper.rs`)
- **Вычисление добавляемых строк:** хелпер `pub fn extract_added_lines<'a>(before: &str, after: &'a str) -> Vec<&'a str>` работает по **полным строкам** `before` и `after` через мультимножество (`HashMap<&str, usize>` кратностей в `before` — каждая строка в `after`, превышающая свою кратность в `before`, попадает в `added_lines`). Это гарантированно закрывает и 2-шаговые split-token правки (`# noq` → `# noqa`), и дублирование существующих маркеров.
- **Канонический словарь `<tool>` для `protect.allowed_suppressions` (`"<tool>:<rule>"`):** `ruff`, `mypy`, `pyright`, `pylint`, `nolint`, `eslint`, `biome`, `oxlint`, `rust`, `clippy` (зафиксирован в `policies/suppressions.json` для единообразия с `v0.2` `inspect`/`doctor`).
- **Детерминированный матчинг (без `regex`-крейта):** чистый строковый/токенный разбор комментариев и атрибутов (регистронезависимо для comment-маркеров, включая внутренние `#![allow(...)]`/`#![expect(...)]`, `#[cfg_attr(..., allow|expect(...))]` с классификацией вложенного правила и точной границей слова/скобки для `fit(`/`xit(`) в порядке:
  1. Уровень 1 — голые/файловые подавления → безусловный `Deny`.
  2. Уровень 1 — security-подавления (включая `# noqa: S` без цифр): проверка комментария `justification:`/`reason:` (минимум 8 непробельных символов после двоеточия, не из стоп-списка заглушек `ok`/`todo`/`none`/`.`/`fix`/`temp`/`tbd`/`na`/`n/a`) → без обоснования `Deny`, с обоснованием `ForceAsk` (`interactive`) / `Deny` (`strict`).
  3. Test-tampering (всегда активен в `v0.1`): совпадение с расширенным реестром `policies/test-tampering.json` → `Deny`.
  4. Уровень 2 — точечные не-security подавления (`scoped`): проверяется канонический путь против `protect.ignore_suppression_paths` и все коды директивы против `protect.allowed_suppressions` (`"<tool>:<rule>"`); превышение `protect.max_new_suppressions` → `Deny`.

## Risks / Trade-offs

- **[Risk] Конфликт `multiple-versions = "deny"` в `deny.toml` от `brush-parser` (`syn` 2.x vs 3.x, `winnow` 0.7 vs 1.0, `hashbrown`)** -> **Mitigation:** Минимальные фичи `clap`/`globset`/`toml_edit` убирают `anstream`/`windows-sys`/`log`; подключение всех 7 крейтов изолировано в одиночном `[unlock]` шаге `1.1` с немедленной проверкой `cargo deny --locked check all`. При неразрешимом конфликте зависимостей задача останавливается и эскалирует человеку (`[human]`), без ослабления `deny.toml`.
- **[Risk] `Cargo.lock` не входит во встроенный `protected-globs.json`** -> **Mitigation:** Намеренный компромисс, чтобы легитимное добавление обычной зависимости в `Cargo.toml` не блокировалось. Подмена зависимостей закрывается в CI (`cargo-deny` + `CODEOWNERS` на `Cargo.lock`), в `llm-loop` (встроенный `forbidden` на lockfiles) и при необходимости через `protect.extra_globs` конкретного репозитория.
- **[Risk] Обход `shell-ast-guard` через динамическую обфускацию (`'.ruff' + '.toml'`, `base64`, `cd $var`, `for`-циклы, `git update-index --stdin`) или `tool.ruff.extend = "other.toml"`** -> **Mitigation:** Контур 1 даёт быструю детерминированную обратную связь; обфусцированные изменения гарантированно перехватываются по фактическому `git diff` в Контурах 2–5 (`check-diff` Change 2, `Stop` Change 3, CI + `CODEOWNERS`).
- **[Risk] Ограничения `clippy.toml` (`too_many_lines <= 80`, `cognitive_complexity <= 20`) и отсутствие `tempfile` в `tests/`** -> **Mitigation:** Разбивать визиторы и тесты на небольшие чистые функции; использовать общий `std`-RAII хелпер временных каталогов в `std::env::temp_dir()` (строго вне корня репозитория, чтобы не задевать sha256-защиту `.agents/`/`.claude/`/`.git/` в `llm-loop`).
- **[Risk] Перенос строки `#[ignore]` с удалённого теста на падающий либо семантическое ослабление теста (`assert True`, `#[should_panic]`)** -> **Mitigation:** Статический построчный детектор закрывает явные маркеры пропуска/фокусировки; семантический test-tampering и нетто-удаление тестов закрываются в Контуре 4 (CI) и Контуре 5 (`REVIEW.md` + `llm-loop` ревью).
- **[Risk] Многострочные блочные комментарии (`/* eslint-disable\n ... */` при правке второй строки)** -> **Mitigation:** При вставке новых строк сканируются полные затронутые строки; модификация старого незакрытого многострочного блока закрывается в CI (`check-diff` Change 2) и ревью.
- **[Risk] Отсутствие `/proc/self/status` на macOS при safe-чтении `/etc/passwd`** -> **Mitigation:** На Linux используются real и effective UID из `/proc/self/status`; на macOS фолбэк идёт на `$USER`/`$LOGNAME` + `$HOME` (без `unsafe` FFI), при отсутствии всех источников глобальные проверки завершаются fail-closed `Deny`.

## Migration Plan

1. Вести Change 1 в ветке от актуального `main` (после слияния `chore/openspec-setup`) через `llm-loop-epic`:
   - Одиночный запуск `1.1 [unlock]`: `Cargo.toml` (`MSRV 1.98` + 7 крейтов с минимальными фичами), `Cargo.lock`, обе строки `openspec/config.yaml` (`:10`, `:31`), проверка `cargo deny --locked check all` (требует сеть для скачивания `brush-parser` и RustSec DB).
   - Обычный запуск `2.1`: миграция `src/main.rs` на `clap` + регрессионные тесты `tests/fail_closed.rs`.
   - Пакеты 3–7 (каждая TDD-пара `X.1 + X.2` идёт в одном запуске `llm-loop run` с инкрементальным экспортом `pub mod` в `src/lib.rs`, оставляя `./scripts/check.sh` зелёным на коммите): `policy`, `guards/paths`, `guards/manifests`, `guards/shell`, `guards/suppressions` + `guards/test_tamper`.
   - Финальный шаг `8.1`: синхронизация корневого `design.md` + полные ворота (`./scripts/check.sh`, `cargo deny --locked check all`, `cargo machete`, `make openspec-validate`).
2. После прохождения CI (`ci-gate`) заархивировать Change 1 (`openspec archive v01-policy-and-guards`) и перейти к Change 2 (`v01-git-check-diff`).
3. Откат: Change 1 не меняет внешний протокол `hook-cli-protocol` и не устанавливает хуки в целевые репозитории, поэтому откат сводится к `git revert` PR.
