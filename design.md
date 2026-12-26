# `agent-quality-gate` — Design Document

Единый полиглотный и кросс-агентный механизм контроля качества кода и защиты проверок от ослабления или обхода AI-агентами (`Google Antigravity`, `Claude Code`, `OpenCode`, `llm-loop`, `CI` на `GitHub` / `Forgejo` / `GitVerse`).

---

## 1. Цели, границы и принцип Build vs Buy

### Цели
1. **Подключение любого проекта одним скиллом:** вызов единого кросс-агентного скилла `setup-quality-gate` (стандарт `agentskills.io`) детерминированно вшивает локальную защиту, единый `./scripts/check.sh`, клиентские хуки, git-хуки, `CODEOWNERS`, `REVIEW.md` и готовый непробиваемый CI в репозиторий на любом языке.
2. **Самодостаточность на уровне репозитория (Dual-Mode):** защита вшита в сам проект и работает у коллег, на self-hosted Linux VM, в Hosted Remote Agents и в CI — а не только на личной машине автора.
3. **Единый fail-closed движок на Rust (`quality-guard`):** один статический бинарь без runtime-зависимостей (холодный старт 1–3 мс) со встроенными через `include_str!` базовыми политиками обслуживает:
   - `PreToolUse` / `PostToolUse` / `Stop` / `ConfigChange` / `TaskCompleted` адаптеры клиентов;
   - проверку staged/working-tree diff (`check-diff`);
   - серверную проверку PR в CI (`check-diff --base origin/$BASE`);
   - онбординг и обслуживание парка репозиториев (`inspect`, `init`, `verify`, `doctor`, `upgrade`, `self-update`).
4. **Двухуровневая модель «Hard Invariants + Strict by Default»:** неотключаемое ядро защит вшито в бинарь, а первичная настройка скиллом не добавляет никаких послаблений.
5. **Непробиваемость по принципу Defense in Depth (5 контуров):** локальные хуки дают мгновенную обратную связь, а обход гарантированно ловится проверкой реального `git diff`, Sandbox-Safe Proof-of-Done, иммутабельным CI и настройками хостинга (`CODEOWNERS` + Rulesets + не-админ бот).

### Не-цели (Build vs Buy)
- **Не заменяем языковые линтеры, тайпчекеры и тест-раннеры:** они живут в целевых проектах за единым фасадом `./scripts/check.sh` (либо подключаются через универсальный полиглотный раннер **`qlty`** для репо без настроенного тулинга).
- **Не пишем свой менеджер git-хуков:** интегрируемся с уже используемым **`prek`** / **`lefthook`** или минимальным `.githooks/`.
- **Не делаем LLM-судью внутри `PreToolUse`:** ядро на 100% детерминировано и оффлайн; семантическое код-ревью остаётся во внешнем контуре (`llm-loop` + `REVIEW.md`, читаемый с базовой ветки).
- **Не полагаемся на shell-парсер как на единственный барьер:** обфусцированный shell гарантированно ловится в Контурах 2–5 по фактическому `git diff`.

---

## 2. Архитектура проекта и Dual-Mode размещение

### 2.1. Технологический стек движка (`quality-guard`)

- **Язык:** Rust (edition 2024, **MSRV `1.98`**, pure Rust без C/FFI в v0.1, путь к встраиванию `ast-grep-core` / `tree-sitter` в v0.3+).
- **Ключевые крейты v0.1:** в Change 1 и Change 2 используются ровно **7 pure-Rust крейтов** (`clap`, `serde`, `serde_json`, `globset`, `semver`, `toml_edit`, `brush-parser`) с минимальными фичами для зелёного `cargo machete` и `cargo deny --locked check all` (с 5 точечными pinned `skip` в `deny.toml` из-за транзитивной ветки `brush-parser 0.5.0 -> cached 2.0.2`):
  - `brush-parser` — полноценный POSIX/Bash AST-парсер (замена хрупких regex и `shlex` на разбор конвейеров, subshell, присваиваний переменных, редиректов и составных команд);
  - `toml_edit` + `serde` + `serde_json` — in-memory AST-diff смешанных манифестов (`pyproject.toml`, `Cargo.toml`, `package.json`) и идемпотентное слияние JSON/TOML-конфигов с сохранением комментариев;
  - `globset` — быстрый и предсказуемый матчинг защищённых глобов;
  - `clap` — строгий CLI-интерфейс через builder API **без фичи `"derive"`** (т.к. `clap_derive` генерирует `#[allow(clippy::restriction)]`, несовместимый с `forbid`-линтами `[lints.clippy]`);
  - `semver` — проверка `min_engine_version`;
  - `sha2` *(подключается в Change 3)* — SHA-256 хэши рабочего дерева для квитанций Proof-of-Done / `check-diff` receipts и сверки бинаря.
- **Политики внутри бинаря:** файлы из `policies/` компилируются прямо внутрь `quality-guard` через `include_str!` — на диске нет отдельных JSON-файлов базовых политик, которые агент мог бы подменить.
- **Сборка и релизы:** **`cargo-dist`** (`dist`) на каждый git-тег `vX.Y.Z` публикует статические бинари (`linux-x86_64-musl`, `linux-aarch64-musl`, `darwin-arm64`, `windows-x86_64`), `SHA256SUMS` и проверенный `install.sh`. Для закрытых LAN-контуров (Forgejo / GitVerse) поддерживается `QUALITY_GUARD_MIRROR_URL`.

### 2.2. Структура репозитория (`~/work/agent-quality-gate`)

```text
agent-quality-gate/
├── design.md                           # этот документ
├── Cargo.toml                          # Rust workspace / crate quality-guard + cargo-dist config
├── Cargo.lock
├── Makefile                            # check, test, install-local, smoke
├── scripts/
│   └── check.sh                        # self-dogfooding: fmt, clippy -D warnings, test
├── src/
│   ├── main.rs                         # fail-closed entrypoint (catch_unwind, clap builder API: hook | check-diff | check-commit-msg, 2A подавление --client на не-hook подкомандах, точный 2-аргументный --help/-h)
│   ├── lib.rs                          # публичный библиотечный API ядра (policy, guards, git_diff, decision)
│   ├── cli.rs                          # (v0.2) inspect | init | verify | doctor | upgrade | self-update
│   ├── decision.rs                     # типобезопасный enum Decision { Allow, Ask, ForceAsk, Deny }
│   ├── policy/
│   │   ├── mod.rs                      # PolicyEngine (вкл. strict_repo_baseline), Scope, GuardMode, PolicyError
│   │   ├── embedded.rs                 # include_str! встроенных реестров policies/*.json (Уровень 1)
│   │   ├── config.rs                   # Уровень 2: каноническая схема .quality-gate.json, validate_candidate_project_config и min_engine_version
│   │   ├── env.rs                      # GuardEnv для 100% safe-тестов в Edition 2024 (без unsafe set_var)
│   │   └── json_strict.rs              # строгий JSON-десериализатор с отклонением дублирующихся ключей
│   ├── guards/
│   │   ├── paths.rs                    # canonicalize + symlink + hardlink + чистый repo-relative классификатор (без $HOME/диска) + самозащита (paths/{ancestors,hardlinks,resolve}.rs)
│   │   ├── manifests.rs                # чистое ядро (before, after: Option<&str>) + append-only workspace.members для pyproject.toml/Cargo.toml/package.json (без Makefile — целиком в protected-globs.json)
│   │   ├── suppressions.rs             # файловый мультимножественный храповик (tool, rule) + фильтр прозы/lock (suppressions/{comments,js_scan,justification,lexer,ratchet,rust_attrs}.rs)
│   │   ├── test_tamper.rs              # детектор skip/xfail/ignore/Disabled с консервативным однопроходным маскированием литералов/комментариев
│   │   ├── test_tamper/
│   │   │   └── mask/                   # mod.rs, rust.rs, python.rs, js.rs, csharp.rs, generic.rs (Java-only; прочие Generic fail-closed без маскирования)
│   │   └── shell.rs                    # Bash AST-анализ на brush-parser (shell/{env_vars,git,globs,indirect,interpreters,mutators,preparse,words,wrappers}.rs)
│   ├── git_diff/                       # проверка изменений поверх Git plumbing (git diff --raw -z -M, git cat-file --batch, git ls-files), без текстового парсера unified diff
│   │   ├── mod.rs                      # публичный API check_diff, режимы WorkingTree / Staged / Base и структурные уровни ExitStatus (0 / 2 / 3) (Class A / B1 / B2)
│   │   ├── plumbing.rs                 # изолированный запуск git, защита --base <ref>, merge-base, unborn HEAD, MERGE_HEAD, ls-files -v/-u
│   │   ├── batch.rs                    # потоковый git cat-file --batch с BlobCache (лимит 16 MiB, дренаж бинарников > 16 MiB с \0 в первых 8000 байтах)
│   │   ├── policy_load.rs              # загрузка .quality-gate.json строго с базового коммита, bootstrap_init и апгрейд min_engine_version
│   │   ├── classify.rs                 # приоритетная классификация прозы/кода/бинарников, ignore_suppression_paths и repo-relative классификатор без manifest-fallback
│   │   ├── symlink.rs                  # проверка 120000-симлинков (сегмент .git, предки, цепочки <= 16, смена типа T) без live-диска
│   │   ├── eval.rs                     # оркестрация режимов WorkingTree / Staged / Base, MERGE_HEAD и агрегация бюджета подавлений
│   │   ├── entry.rs                    # оценка записей диффа и рабочего дерева (переименования -M, сабмодули 160000, режимы/статусы Git)
│   │   ├── content.rs                  # чтение файлов рабочего дерева, проверка кодировки/лимитов, манифесты, храповик и test_tamper
│   │   ├── config_eval.rs              # оценка изменений .quality-gate.json (git/disk) и валидация апгрейда
│   │   ├── report.rs                   # рендереры --format text (0 байт при exit 0, лимит 50 + help:) и --format json (точная схема Finding)
│   │   └── commit_msg.rs               # check-commit-msg <file> (16 MiB, UTF-8, [ci skip] в т.ч. #-строки, ножницы git commit -v с core.commentString/commentChar)
│   ├── proof.rs                        # Proof-of-Done: квитанции SHA-256 (Claude) + анализ transcriptPath (AGY)
│   ├── clients/
│   │   ├── agy.rs                      # Antigravity PreToolUse / PostToolUse / Stop (exit 0 + camelCase JSON)
│   │   ├── claude.rs                   # Claude Code PreToolUse / ConfigChange / PostToolUse / Stop / TaskCompleted
│   │   ├── opencode.rs                 # OpenCode tool.execute.before (JSON протокол для TS-плагина)
│   │   └── mod.rs                      # единый трейт клиентского протокола (+ v0.3 Cursor / Codex)
│   ├── onboarding/
│   │   ├── inspect.rs                  # детерминированный аудит стеков, форджа, CI, техдолга
│   │   ├── init.rs                     # идемпотентное вшивание + безопасный merge JSON/hooks
│   │   ├── verify.rs                   # адверсарный прогон в чистом /tmp-клоне
│   │   ├── doctor.rs                   # диагностика окружения, версий, allowManagedHooksOnly, прав
│   │   └── upgrade.rs                  # поднятие min_engine_version и pinned SHA в подключённых репо
│   └── audit.rs                        # best-effort JSONL-лог (~/.local/state/agent-quality-gate/audit.jsonl; переносится в Change 3 вместе с клиентскими адаптерами хуков)
├── policies/                           # компилируются в бинарь через include_str!
│   ├── hard-invariants.json            # Уровень 1: самозащита, запрещённые обходы, базовые паттерны
│   ├── protected-globs.json            # реестр защищённых конфигов по всем языкам и форджам
│   ├── mixed-manifests.json            # защищённые секции смешанных манифестов
│   ├── suppressions.json               # паттерны голых и security-подавлений
│   └── test-tampering.json             # паттерны test-skipping по языкам
├── workflows/                          # pinned reusable CI workflows (подключаются по 40-char SHA)
│   ├── policy-guard-github.yml         # GitHub Actions reusable workflow (+ совместимость с Rulesets)
│   ├── policy-guard-forgejo.yml        # Forgejo Actions reusable workflow
│   └── policy-guard-gitverse.yml       # GitVerse CI reusable workflow (без Docker daemon)
├── skills/
│   └── setup-quality-gate/             # стандарт agentskills.io (работает во всех клиентах)
│       ├── SKILL.md                    # 5-фазный сценарий подключения одного репо
│       └── references/                 # краткие чеклисты Rulesets / Forgejo / GitVerse
├── plugins/
│   └── quality-gate/                   # нативный глобальный плагин Google Antigravity
│       ├── plugin.json                 # {"name": "quality-gate"}
│       ├── hooks.json                  # ТОЛЬКО глобальная самозащита (без дублирования проектных хуков!)
│       ├── rules/
│       │   └── AGENTS.md               # единая краткая глобальная политика качества
│       └── skills/
│           └── setup-quality-gate -> ../../../skills/setup-quality-gate
├── templates/                          # стартовые Language Packs + фордж-шаблоны (вшиваются через include_str!)
│   ├── shim/run-hook.sh                # 25-строчный POSIX оффлайн fail-closed shim
│   ├── opencode/quality-gate.ts        # тонкий плагин .opencode/plugins/quality-gate.ts
│   ├── python/                         # check.sh (strict & ratchet), CI-сниппеты
│   ├── go/                             # check.sh, .golangci.yml (depguard), CI-сниппеты
│   ├── ts/                             # check.sh, biome.json, CI-сниппеты
│   ├── rust/                           # check.sh, deny.toml, CI-сниппеты
│   ├── java/                           # check.sh (gradle/maven spotless/detekt)
│   ├── dotnet/                         # check.sh (dotnet format/test)
│   ├── infra/                          # check.sh (shellcheck/shfmt/yamllint/hadolint/kubeconform)
│   ├── qlty/                           # универсальный полиглот-пресет поверх qlty
│   └── ci/                             # caller-шаблоны с агрегатором ci-gate + CODEOWNERS + REVIEW.md
└── tests/                              # интеграционные и адверсарные тесты (cargo test)
    ├── self_protection.rs
    ├── path_escape.rs                  # symlink + hardlink + .git/config
    ├── mixed_manifests.rs              # правки без заголовка секции в Target
    ├── shell_ast.rs                    # brush-parser: subshell, eval, env, [ci skip], --no-verify
    ├── suppressions_and_tests.rs       # bare/security suppressions + test-skipping
    ├── fail_closed.rs                  # битый JSON, паника, старая версия, отсутствие бинаря
    ├── proof_of_done.rs                # AGY transcriptPath (sync & background) + Claude receipts
    ├── ci_diff.rs                      # чтение политики строго из origin/$BASE
    └── onboarding_e2e.rs               # inspect -> init -> verify в чистом /tmp-клоне
```

### 2.3. Dual-Mode размещение и отсутствие дублирования хуков

```text
ГЛОБАЛЬНО (ставится 1 раз на машине разработчика — опционально для коллег/CI)
├── Бинарь `~/.local/bin/quality-guard` (`chmod a-w`) или `/usr/local/bin/quality-guard` (`root:root 0755`)
├── Скилл `setup-quality-gate` (`~/.gemini/config/plugins.json`, `~/.agents/skills/`, `~/.claude/skills/`)
└── Глобальный плагин Antigravity (`plugins/quality-gate/`):
    - `rules/AGENTS.md` (общая короткая политика)
    - `hooks.json` — ТОЛЬКО глобальная самозащита (`~/.gemini/`, `~/.claude/`, `~/.local/bin/quality-guard`, `~/.local/state/agent-quality-gate/`)

ВШИТО В КАЖДЫЙ ЦЕЛЕВОЙ РЕПОЗИТОРИЙ (работает у всех коллег, на VM, в Remote Agents и в CI)
├── .quality-gate.json                  # декларативный контракт проекта (Уровень 2)
├── .quality-gate/
│   └── run-hook.sh                     # ~25-строчный POSIX оффлайн fail-closed shim (БЕЗ сети!)
├── scripts/
│   ├── check.sh                        # Tier 1: единый быстрый оффлайн-гейт (< 2 мин)
│   └── check-ci.sh                     # Tier 2 (опц.): SAST, CVE, diff-cover, ast-grep
├── .agents/hooks.json                  # Antigravity: проектные PreToolUse + Stop
├── .claude/settings.json               # Claude Code: PreToolUse + ConfigChange + PostToolUse + Stop + TaskCompleted + permissions.deny
├── .opencode/plugins/quality-gate.ts   # OpenCode: `tool.execute.before` (~20 строк, делегирует в run-hook.sh)
├── .githooks/ (или секция в prek/lefthook)
├── .github/workflows/quality-gate.yml  (или .forgejo/workflows/ или .gitverse/workflows/)
├── CODEOWNERS                          # в .github/ | .forgejo/ | .gitverse/
├── REVIEW.md                           # критерии катастроф для AI/human ревью
└── AGENTS.md                           # короткий блок (5–8 строк) со ссылкой на ./scripts/check.sh
```

**Почему нет дублирования хуков в Antigravity:** именованные хуки из глобальных плагинов и проектного `.agents/hooks.json` мержатся и выполняются последовательно. Разделение областей ответственности (глобальный плагин проверяет только `--scope global`, проектный shim — `--scope repo`) исключает двойные прогоны и двойные `Stop`-таймауты.

---

## 3. Доставка бинаря, Provisioning и оффлайн-shim

> **Жёсткий инвариант:** бинарь `quality-guard` **не коммитится в git целевых проектов** и **никогда не скачивается из сети внутри хуков (`PreToolUse`/`Stop`)**. Provisioning строго отделён от исполнения хуков.

### 3.1. Provisioning по сценариям

| Среда | Как попадает `quality-guard` | Сеть во время работы агента |
|---|---|---|
| **Локальная машина разработчика** | Однократная установка в `~/.local/bin/quality-guard` (`chmod a-w`) через `install.sh` (с проверкой `SHA256SUMS`), `mise` или `make install-local`. Обновление — `quality-guard self-update`. | Нет |
| **Свежий клон у коллеги без бинаря** | Первый же вызов хука за 1 мс **блокирует действие (fail-closed)** и выводит в `reason` точную однострочную команду установки `>= min_engine_version`. | Только 1 раз на установку |
| **Self-hosted Linux VM / LXC** (`Connect over SSH` / `agy remote-control`) | Установка под `root` в `/usr/local/bin/quality-guard` (`0755`, владелец `root`) — пользователь агента не может перезаписать бинарь на уровне ОС. | Нет |
| **Hosted Remote Agents / Devcontainer** | Одна строка установки в `.agents/environment.json` (`install`) или `Dockerfile` — бинарь кэшируется в образе до старта агента. | Нет |
| **CI (GitHub / Forgejo / GitVerse)** | Pinned reusable workflow (по 40-char SHA) скачивает бинарь версии `min_engine_version` с проверкой SHA-256 (с кэшем раннера) либо использует предсобранный бинарь на self-hosted раннере. Для LAN-контуров — `QUALITY_GUARD_MIRROR_URL`. | Только при холодном кэше |

### 3.2. Контракт оффлайн-shim `.quality-gate/run-hook.sh`

В защищаемый репозиторий кладётся ~25-строчный POSIX `sh`-скрипт (никаких `curl`/`wget`):
1. Ищет `quality-guard` в фиксированном порядке доверия:
   `/usr/local/bin/quality-guard` → `$HOME/.local/bin/quality-guard` → `command -v quality-guard` → `$HOME/.cache/agent-quality-gate/bin/quality-guard`.
2. Если найден → `exec "$BIN" hook --client "$CLIENT" --scope repo "$@"`.
3. Внутри бинарь сверяет свою semver-версию с `min_engine_version` из `.quality-gate.json`. Если версия ниже — **fail-closed** с командой обновления (исключает атаку отката на старую версию без новых правил).
4. Если бинарь не найден или завершился аварийно → **fail-closed** строго в протоколе клиента:
   - `agy`: `exit 0` + `{"decision":"deny","reason":"quality-guard not installed or below min_engine_version. Run: ..."}`
   - `claude`: `stderr` + `exit 2`
   - `opencode`: non-zero + причина на `stderr` (TS-плагин бросает `new Error(...)`).

---

## 4. Двухуровневая модель политик (Hard Invariants + Strict by Default)

### Уровень 1. Неотключаемые инварианты ядра (Hard Invariants)
Вшиты в Rust-бинарь (`policies/hard-invariants.json` через `include_str!`) и **не могут быть ослаблены или отключены через `.quality-gate.json`**:

1. **Самозащита контура (Selective Level 1, строго плоские глобы без `{...}` в JSON; фигурные скобки ниже используются только как сокращение в прозе):**
   - *Проектный контур исполнения:* `.quality-gate`, `.quality-gate/**`, `.quality-gate.json`, `.agents/hooks*`, `.agents/hooks/**`, `.agents/environment.json`, `.agents/mcp*`, `.agents/plugins/**`, `.claude/settings*`, `.claude/hooks*`, `.claude/hooks/**`, `.claude/.mcp.json`, `.claude/mcp*`, `.claude/plugins/**`, `.mcp.json`, `.opencode/opencode.json*`, `.opencode/plugins/**`, `.opencode/plugin/**`, `.opencode/tools/**`, `.opencode/tool/**`, `opencode.json*`, `.cursor/hooks*`, `.cursor/hooks/**`, `.cursor/mcp.json`, `.codex/hooks*`, `.codex/hooks/**`, `.codex/config.toml`, `.codex/requirements.toml`, `.codex/rules/**`, `.git/hooks/**`, **`.git/config`**, `.git/info/**` (широкие проектные `.agents/**` и `.opencode/**` сужены до контура исполнения, а проектные инструкции/скиллы/команды вынесены в Уровень 2).
   - *Системный и глобальный контур:* бинарь `quality-guard` (`/usr/local/bin/quality-guard`, `~/.local/bin/quality-guard`), системные `/etc/codex/{requirements.toml,config.toml}` и `/etc/claude-code/{managed-settings.json,managed-mcp.json}`, глобальные конфиги агентов (`~/.gemini/config/**`, `~/.gemini/settings*`, `~/.gemini/antigravity/mcp_config.json`, `~/.claude.json`, `~/.claude/settings*`, `~/.claude/hooks*`, `~/.claude/hooks/**`, `~/.claude/.mcp.json`, `~/.claude/mcp*`, `~/.claude/plugins/**`, `~/.agents/hooks*`, `~/.agents/hooks/**`, `~/.agents/mcp*`, `~/.agents/plugins/**`, `~/.cursor/hooks*`, `~/.cursor/hooks/**`, `~/.cursor/mcp.json`, `~/.codex/{hooks*,hooks/**,config.toml,requirements.toml,rules/**}`, `~/.config/opencode/{opencode.json*,plugins/**,plugin/**,tools/**,tool/**}`, `~/.cargo/config`, `~/.cargo/config.toml`, `~/.local/{state,share}/agent-quality-gate/**`, `~/.cache/agent-quality-gate/**`), **глобальные инструкции в `$HOME`** (`~/.claude/CLAUDE.md`, `~/.gemini/GEMINI.md`, `~/.agents/AGENTS.md`, `~/.codex/AGENTS.md`, `~/.config/opencode/AGENTS.md`) и исходники `agent-quality-gate` при `cwd` вне него → всегда безусловный **`deny`** (даже в `interactive`).
2. **Анти-обход путей:** проверка сырого относительного пути, канонического `realpath` и hardlink-эквивалентности (`st_nlink > 1` → сверка `(st_dev, st_ino)` со всеми защищёнными файлами репо + запрет `ln` на защищённые пути), причём обход `$HOME` в `hardlinks.rs` и `paths.rs` выполняется строго с `in_scope`-фильтрацией и лимитами каталогов без сканирования кэшей/сессий (`~/.claude/plans/**`, `~/.claude/projects/**`, `~/.cursor/extensions/**`, `~/.codex/sessions/**`).
3. **Запрет обхода git-хуков, CI и раннеров:** `--no-verify`, `git commit -n`, `-c core.hooksPath=...`, `core.excludesfile`, `core.commentchar`, `core.commentstring`, `status.showuntrackedfiles`, `filter.*`, `diff.*.textconv`, `diff.*.command`, `pager.*`, `merge.*.driver`, `gpg.*program`, `--config-env`, `GIT_CONFIG_PARAMETERS`, `SKIP=`, `HUSKY=0`, `LEFTHOOK=0`, `HK_SKIP`, `git update-index --skip-worktree/--assume-unchanged`, коммит-флаги `[ci skip]` / `[skip ci]` / `[no ci]` / `[skip actions]`, ослабляющие env (`PYTEST_ADDOPTS`, `RUSTFLAGS` с `-A`/`--cap-lints`, `GOFLAGS`).
4. **Запрет голых подавлений:** `# noqa`, `# type: ignore`, `//nolint`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable`, `biome-ignore`, `#[allow(warnings)]`, `#![allow(warnings)]`, `#[allow(clippy::all)]` без конкретного правила → всегда **`deny`**.
5. **Security-подавления:** `noqa: S*`, `nosec`, `nosemgrep`, `nolint:gosec`, `biome-ignore lint/security`, `eslint-disable.*security`, `gitleaks:allow` без явного обоснования (`justification:` / `reason:`) → **`deny`**; с обоснованием → всегда **`force_ask`/`ask`** в `interactive` и **`deny`/флаг ревью** в `strict`/CI (никогда тихий `allow`).
6. **Fail-closed и базовый ref в CI:** любая ошибка парсинга/паника/неизвестный payload → **`deny`**; в CI `.quality-gate.json` и `REVIEW.md` читаются **исключительно** с `origin/$BASE` (`git show $BASE_SHA:...`).

### Уровень 2. Настраиваемая политика проекта (Strict by Default)
При первичном запуске скилл `setup-quality-gate` генерирует `.quality-gate.json` **в строгом режиме без каких-либо послаблений** (`ignore_suppression_paths: []`, `allowed_suppressions: []`, `test_tamper_guard: "strict"`). Для существующих репозиториев выбор касается только стратегии усиления проверок (`wrap-freeze` / `brownfield-ratchet` / `greenfield-strict`), а не ослабления защитного ядра. Любые точечные исключения (например, `*.pb.go` для сгенерированного protobuf) вносит **только человек** позже через PR + `CODEOWNERS`.

```json
{
  "schema_version": 1,
  "min_engine_version": "0.1.0",
  "forge": "github",
  "profile": "greenfield-strict",
  "stacks": [
    { "lang": "go", "root": "backend" },
    { "lang": "ts", "root": "web" },
    { "lang": "infra", "root": "deploy" }
  ],
  "mode": "interactive",
  "protect": {
    "extra_globs": ["tests/acceptance/**", "migrations/**"],
    "extra_mixed_manifests": [],
    "test_tamper_guard": "strict",
    "max_new_suppressions": 0,
    "ignore_suppression_paths": [],
    "allowed_suppressions": []
  },
  "proof_of_done": {
    "require_fresh_check": true,
    "check_cmd_patterns": ["./scripts/check.sh", "bash scripts/check.sh"],
    "run_check_in_stop_hook": false
  }
}
```
*(Допустимые значения `profile`: `"wrap-freeze"` | `"brownfield-ratchet"` | `"greenfield-strict"`.)*

---

## 5. Пять контуров защиты от обходов (Defense in Depth)

### Контур 1 — Превентивный перехват (`PreToolUse` + `ConfigChange` + `permissions.deny`)

1. **Самозащита (Уровень 1):** всегда `deny`, включая `ConfigChange` в Claude Code (блокирует правку настроек в середине сессии).
2. **Защищённые конфиги проверок, агентские инструкции/скиллы и CI (`policies/protected-globs.json`, depth-agnostic плоские глобы без `{...}` с `**/`):**
   - **Общие, раннеры, сборка и CI:** `**/Makefile`, `**/GNUmakefile`, `**/Makefile.*`, `**/*.mk`, `**/justfile`, `**/.justfile`, `**/*.just`, `**/Taskfile.yml`, `**/Taskfile.yaml`, `**/Taskfile.*.yml`, `**/Taskfile.*.yaml`, `**/noxfile.py`, `**/scripts/check*.sh`, `**/scripts/check.py`, `**/scripts/check-ci.py`, `**/scripts/lib/**`, `**/.github/workflows/**`, `**/.github/actions/**`, `**/.forgejo/**`, `**/.gitverse/**`, `**/.gitlab-ci.yml`, `**/.gitlab/**`, `**/CODEOWNERS`, `**/REVIEW.md`, `**/.llm-loop.toml`, `**/.pre-commit-config.yaml`, `**/prek.toml`, `**/lefthook*.yml`, `**/lefthook*.yaml`, `**/hk.pkl`, `**/.githooks/**`, `**/.gitleaks.toml`, `**/.semgrep/**`, `**/sgconfig.yml`, `**/.ast-grep/**`, `**/.qlty/**`, `**/ward.toml`, `**/mise.toml`, `**/.mise.toml`, `**/mise.*.toml`, `**/.mise.*.toml`, `**/.mise/config.toml`, `**/mise/config.toml`.
   - **Проектные инструкции, скиллы, правила и команды агентов (Level 2):** `**/AGENTS.md`, `**/AGENTS.override.md`, `**/CLAUDE.md`, `**/CLAUDE.local.md` (включая `.claude/CLAUDE.md`), `**/GEMINI.md`, `**/.cursorrules`, `**/.aider.conf.yml`, `**/.aiderignore`, `**/SKILL.md`, а также 14 точных подкаталогов из `policies/protected-globs.json`: `**/.agents/skills/**`, `**/.agents/rules/**`, `**/.agents/workflows/**`, `**/.claude/skills/**`, `**/.claude/commands/**`, `**/.claude/agents/**`, `**/.cursor/rules/**`, `**/.cursor/commands/**`, `**/.cursor/skills/**`, `**/.codex/skills/**`, `**/.opencode/commands/**`, `**/.opencode/skills/**`, `**/.opencode/agent/**`, `**/.opencode/agents/**` (при этом `.codex/rules/**` остаётся на Уровне 1).
   - **Python:** `**/ruff.toml`, `**/.ruff.toml`, `**/mypy.ini`, `**/.mypy.ini`, `**/.flake8`, `**/.pylintrc`, `**/pylintrc`, `**/pytest.ini`, `**/.coveragerc`, `**/tox.ini`, `**/tach.toml`, `**/pyrightconfig.json`, `**/ty.toml`, `**/.importlinter`.
   - **Go:** `**/.golangci.yml`, `**/.golangci.yaml`.
   - **JS/TS:** `**/biome.json`, `**/biome.jsonc`, `**/eslint.config.*`, `**/.eslintrc*`, `**/.eslintignore`, `**/prettier.config.*`, `**/.prettierrc*`, `**/.prettierignore`, `**/tsconfig*.json`, `**/vitest.config.*`, `**/jest.config.*`, `**/oxlintrc.json`, `**/.oxlintrc.json`, `**/knip.json`, `**/knip.jsonc`, `**/stylelint.config.*`, `**/.stylelintrc*`, `**/.dependency-cruiser.*`.
   - **Rust:** `**/.cargo/config.toml`, `**/.cargo/config`, `**/rust-toolchain*`, `**/clippy.toml`, `**/deny.toml` (`Cargo.lock` намеренно исключён из встроенного `protected-globs.json`, чтобы не блокировать легитимное добавление зависимостей, и защищается через `CODEOWNERS`, `cargo-deny`, `llm-loop` и опционально `protect.extra_globs`).
   - **Локальные и v0.3 расширения:** дополнительные конфиги (Java/Kotlin/.NET/Infra вроде `detekt.yml`, `spotbugs*.xml`, `checkstyle.xml`, `.editorconfig`, `Directory.Build.props`, `.hadolint.yaml`, `.yamllint*`, `.shellcheckrc`, `setup.cfg`, `.clippy.toml`, `rustfmt.toml`, `.rustfmt.toml`) подключаются через `protect.extra_globs` в `.quality-gate.json` (и в Language Packs v0.3).
   - **Вердикт:** `force_ask` (AGY) / `ask` (Claude) в режиме `interactive`; жёсткий **`deny`** в `strict` (`QUALITY_GUARD_MODE=strict`, `CI=true`, `LLM_LOOP_RUN=1`, `AGY_AUTONOMOUS=1`).
3. **Смешанные манифесты (in-memory AST-diff, чистое ядро `(before, after)`):**
   - Для `pyproject.toml`, `Cargo.toml`, `package.json` чистое ядро `check_manifest_diff_optional(path, before, after)` (и обёртка `check_manifest_diff` в связке с `apply_replace` для частичных правок) сравнивает канонизированные защищённые секции *до* и *после* (`toml_edit` / строгий `serde_json` без дубликатов ключей); полное удаление смешанного манифеста (`after = None`) сразу классифицируется как Уровень 2 без парсинга `before`. `Makefile`/`GNUmakefile`/`*.mk` и `justfile` намеренно не входят в смешанные манифесты и защищаются целиком в `policies/protected-globs.json`:
     - `pyproject.toml`: `[tool.ruff*]`, `[tool.mypy*]`, `[tool.pyright*]`, `[tool.basedpyright*]`, `[tool.ty*]`, `[tool.tach*]`, `[tool.flake8*]`, `[tool.pytest*]`, `[tool.importlinter*]`, `[tool.deptry*]`, `[tool.coverage*]`, `[tool.complexipy*]`, `[tool.pylint*]`, `[tool.bandit*]`, `[tool.semgrep*]`, `[tool.vulture*]`, `[tool.tox*]`, `[tool.nox*]`.
     - `Cargo.toml`: `[lints*]`, `[workspace.lints*]`, `[profile.*]`, `[lib].test`/`[lib].doctest`/`[lib].harness`, `[[bin]].test`/`[[bin]].harness`, `[[test]]`, `package.{autotests,autobins,autoexamples,autobenches}`, `workspace.{default-members,exclude}`, `rust-version` (`package.rust-version` / `workspace.package.rust-version`), `package.build`, `[package.metadata.cargo-machete*]`, `[workspace.metadata.cargo-machete*]`, плюс **монотонный `append-only` режим** для существующего непустого массива строк `workspace.members` (добавление/перестановка крейтов → `allow`, удаление/сужение/создание с нуля/удаление секции → Уровень 2).
     - `package.json` (строгий JSON без дубликатов ключей): `scripts.{lint,check,typecheck,type-check,format,verify,ci,test,precommit,eslint,biome,tsc}*`, `scripts.prepare`, `eslintConfig`, `eslintIgnore`, `prettier`, `biome`, `husky`, `lint-staged`, `simple-git-hooks`, `lefthook`, `knip`, `oxlint`, `stylelint`.
   - Добавление обычной зависимости вне защищённых секций → `allow`. Правка параметра внутри `[tool.ruff]` даже без заголовка секции в `Target` → `force_ask` / `deny`.
4. **Bash AST-анализ (`brush-parser`):**
   - Разбирает `CommandLine` / `command` в AST (обходит конвейеры, `&&`/`||`/`;`, subshell `$(...)`, присваивания env перед командой, перенаправления `>`/`>>`, аргументы `sh -c`/`bash -c`).
   - Блокирует на Уровне 1: обходы git-хуков и исполняемые/обходные git-конфиги (`core.hooksPath`, `core.excludesfile`, `core.commentchar`, `core.commentstring`, `status.showuntrackedfiles`, `filter.*`, `diff.*.textconv`, `diff.*.command`, `pager.*`, `merge.*.driver`, `gpg.*program`), `[ci skip]`/`[skip ci]`/`[no ci]`/`[skip actions]`, env-ослабления раннеров (`PYTEST_ADDOPTS`, `RUSTFLAGS`, `GOFLAGS`), команды модификации (`sed -i`, `perl -i`, `tee`, `>`, `>>`, `rm`, `mv`, `cp`, `chmod`, `ln`, `python -c`, `node -e`) по путям самозащиты (и защищённым путям Уровня 2).
   - Эскалирует на Уровень 2: `git add` с `-f`/`--force`/`--chmod` (включая объединённые короткие флаги вроде `-Af` и сокращения Git до `--`), при `allow` на обычный `git add`.
5. **Файловый храповик подавлений и консервативное маскирование `test_tamper`:**
   - **Файловый мультимножественный храповик (`multiset ratchet`)** на `(before, after)`: вместо сырого построчного diff сравниваются мультимножества канонизированных директив и индивидуальных неразрешённых пар `(tool, rule)` — совместим с `cargo fmt`/`ruff format`/`prettier`/`ruff --fix` (переносы строк и удаление правил из списка не дают ложных срабатываний). Единица бюджета `protect.max_new_suppressions` — **1 неразрешённая пара `(tool, rule)`**, с межфайловой агрегацией в `check-diff` (в `working-tree` по формуле $\sum_{\text{path}} \max(\text{index\_excess}, \text{worktree\_excess})$ без двойного счёта).
   - Голые подавления и новые test-skip маркеры (`@pytest.mark.skip`, `pytest.xfail`, `unittest.skip`, `test.skip`, `it.skip`, `xit`, `describe.skip`, `t.Skip`, `#[ignore]`, `@Disabled`) → `deny` (Class A).
   - Security-подавления без причины (или со стёртым обоснованием) → `deny` (Class A); новые обоснованные security-подавления → `force_ask`/`ask` (`deny` в `strict`, Class B2 `exit 3` в `check-diff`).
   - **Фильтр прозы/данных/lock и бинарников:** чистая проза/данные/lock-файлы (`md`, `markdown`, `rst`, `adoc`, `txt`, `json`, `jsonc`, `json5`, `csv`, `tsv`, `svg`, `lock`, `pnpm-lock.yaml`, `go.sum` — даже при `#!`) и бинарные ассеты (`\0` в первых `8000` байтах для не-кодовых расширений) пропускают сканирование подавлений и `test_tamper` (без отмены проверки путей и `package.json`/`.quality-gate.json`).
   - **Консервативное пересечение для `test_tamper` (`src/guards/test_tamper/mask/`):** однопроходное маскирование закрытых строковых литералов и комментариев применяется строго для **6 языковых семейств**, определяемых по `LexerMode` (`src/guards/suppressions/lexer.rs`) и `is_java_path` (`src/guards/test_tamper/mask/generic.rs`) (`Rust`, `Python`, `JS/TS/JSX/TSX`, `Go`, `C#`, `Java`), оставляя незамаскированными исполняемые выражения внутри интерполяций (`${...}`, `f"..."`, `$"""..."""`) и завершаясь fail-closed на незакрытых разделителях и синтаксических неоднозначностях (в `Rust`/`Go` незакрытые строковые литералы оставляют открывающую кавычку незамаскированной и продолжают сканирование, тогда как незакрытый `/*` останавливает маскирование от этой строки до EOF); все прочие `Generic`-расширения проверяются fail-closed без маскирования (до перехода на AST-парсер в `v0.3+`).
6. **MCP-поверхность:**
   - В Antigravity матчер `"*"` (быстрый `allow` для известных read-only инструментов) или явный контроль мутирующих MCP + жёсткий MCP-scoping (read-only MCP в `allow`, мутирующие в `ask`).

### Контур 2 — Локальные Git-хуки (`prek` / `lefthook` / `.githooks`)
- `pre-commit`: `quality-guard check-diff --staged` (коды `0` clean / `2` hard fail / `3` review required; на `working-tree` и `--staged` также проверяются `skip-worktree`/`assume-unchanged`/`unmerged` в индексе, unborn `HEAD` и `MERGE_HEAD` включая octopus) + быстрый формат/линт по staged.
- `commit-msg`: `quality-guard check-commit-msg <file>` (лимит `16 MiB`, строгий UTF-8, блок `[ci skip]` / `[skip ci]` / `[no ci]` / `[skip actions]` включая `#`-строки, обрезка только валидного блока ножниц `git commit -v` с учётом `core.commentString` / `core.commentChar` и откатом к `#`; коды `0` / `2`).
- Ловит любые инструменты, обошедшие `PreToolUse` (включая Restricted Mode, Cursor/Codex/Aider и прямые запуски в терминале).

### Контур 3 — Sandbox-Safe Proof-of-Done (`Stop` / `TaskCompleted` + `llm-loop`)

Учитывает реальные ограничения песочницы и асинхронности инструментов:
- **В Antigravity:**
  - Хуки выполняются **вне OS-песочницы**, поэтому на ноутбуке `Stop` **не запускает** `./scripts/check.sh` напрямую (`run_check_in_stop_hook: false`).
  - `PostToolUse` в AGY не получает `result`, а `run_command` уходит в фон после 10 секунд (`WaitMsBeforeAsync <= 10000`), поэтому нельзя слепо доверять `PostToolUse` для длинных прогонов `./scripts/check.sh`.
  - Вместо этого `Stop`-хук (при `terminationReason == "NO_TOOL_CALL"`, `fullyIdle == true`, `rootConversationId == conversationId`, проверке `continuationActive` и лимите повторов `< 3`):
    1. Всегда (read-only, без запуска кода репо) прогоняет `quality-guard check-diff` — ловит любые обфусцированные правки защищённых файлов, suppressions и test-skips по реальному `git diff`.
    2. При изменённом рабочем дереве читает хвост `transcriptPath` (к моменту `fullyIdle == true` все фоновые задачи уже завершились!) и проверяет, что `./scripts/check.sh` завершился с `exit code 0` **и после него не было мутирующих шагов** (`edit_file`/`write_file`/модифицирующего `run_command`). Иначе → `{"decision": "continue", "reason": "Run ./scripts/check.sh before finishing."}`.
  - На изолированных Linux VM / в облаке (`AGY_STOP_CHECK=1`) допускается прямой запуск `./scripts/check.sh` из `Stop`.
- **В Claude Code (`Bash` синхронный):**
  - `PostToolUse` при чистом `./scripts/check.sh` с `exit 0` вычисляет SHA-256 рабочего дерева (`HEAD` + `git status --porcelain` + `git diff`) и пишет квитанцию в самозащищённый `~/.local/state/agent-quality-gate/receipts/<repo-hash>.json`.
  - `Stop` и `TaskCompleted` сверяют квитанцию с текущим хэшем дерева + запускают `quality-guard check-diff`.
- **В `llm-loop`:** внешняя SHA-256 сверка `protected`/`forbidden` до/после каждого хода исполнителя + независимое ревью другой моделью.

### Контур 4 — Иммутабельный CI (`GitHub` / `Forgejo` / `GitVerse`)

1. **Политика только с базовой ветки и `bootstrap_init`:** `policy-guard` делает минимальный fetch `BASE_SHA` и запускает `quality-guard check-diff --base $BASE_SHA --format json` (читает `.quality-gate.json` строго из `$BASE_SHA`, проверяет дифф и сообщения коммитов по `merge-base($BASE_SHA, HEAD)..HEAD`, не опрашивает `.git/index` ради совместимости со `sparse-checkout` и работает в минимальных контейнерах без `$HOME`). `REVIEW.md` также читается строго через `git show $BASE_SHA:...`. При первичном онбординге (`.quality-gate.json` отсутствует в базе, но добавлен валидным обычным файлом в PR) активируется `bootstrap_init`: весь дифф проверяется по встроенному Strict-by-Default baseline (`exit 3` B1 при чистом коде, `exit 2` при любом Class A). При обновлении `.quality-gate.json` проверяется неубывание `min_engine_version` без самоблокировки апгрейда. Reusable workflow и экшены пинятся по **40-символьному Git SHA**.
2. **Структурные коды `check-diff` (`0 / 2 / 3`) в CI:** `exit 0` (`clean`), `exit 2` (`hard_fail` — Class A и любые ошибки/паники, доминирует над `3`), `exit 3` (`review_required` — `self_protection_changes` B1 и `protected_changes` B2; не схлопывается в `2` при `CI=true` / `mode: "strict"`, позволяя CI-обвязке `v0.2` различать безусловный отказ и изменения, требующие `CODEOWNERS`-ревью).
3. **Защита от подмены CI-воркфлоу внутри PR:**
   - **GitHub:** **Repository Rulesets → "Require workflows to pass before merging"** запускает `policy-guard` с защищённого ref вне PR (не полагается на `pull_request_target`, который с конца 2026 блокируется по умолчанию на публичных репо).
   - **Forgejo и GitVerse (и второй рубеж на GitHub):** caller-воркфлоу (`.forgejo/workflows/quality-gate.yml` / `.gitverse/workflows/quality-gate.yml`) вызывает pinned reusable workflow и **внутри самого caller-воркфлоу** определяет финальный job-агрегатор **`ci-gate`** (`if: always()`, проверка `needs.*.result`) — это устраняет ловушку переименования статуса в `<calling-job> / <called-job>`. От правок самого caller-воркфлоу защищает Контур 5.
4. **Особенности GitVerse:** канонические пути `.gitverse/workflows/` и `.gitverse/CODEOWNERS`; облачные раннеры не имеют Docker daemon, поэтому `policy-guard-gitverse.yml` запускает статический Rust-бинарь напрямую (с поддержкой `QUALITY_GUARD_MIRROR_URL`).
5. **Двухуровневый test-tampering в CI:**
   - Новые `skip`/`xfail`/`#[ignore]`/`@Disabled` и правки замороженных acceptance-тестов → **жёсткий fail**.
   - Нетто-удаление тест-функций / падение числа `assert` → **PR-предупреждение + требование human-review**.

### Контур 5 — Настройки хостинга (непробиваемый корень доверия)

- `CODEOWNERS` (`.github/CODEOWNERS` | `.forgejo/CODEOWNERS` | `.gitverse/CODEOWNERS`) покрывает все workflow-папки, сам `CODEOWNERS`, `.quality-gate*`, `scripts/check*.sh`, `.agents/`, `.claude/`, `.opencode/`, конфиги линтеров/типов, `REVIEW.md`, `tests/acceptance/`, миграции и критичные пути проекта.
- Branch Protection / Rulesets на `main` / `dev`: запрет прямого push/force-push, единственный Required Check **`ci-gate`**, обязательный Code Owner review, **сброс аппрувов при новых коммитах**, отдельный **не-админ бот-аккаунт** для автономных агентов (особенно важно для Forgejo/GitVerse и соло-репо), секреты деплоя только на `push` в default-ветку / защищённые Environments.

---

## 6. Интеграция с клиентами (v1 и задел на v0.3)

### Матрица клиентских контрактов

| Клиент | Этап | Файл в репо | События | Сигнал блокировки / ask | Ключевые нюансы |
|---|---|---|---|---|---|
| **Google Antigravity** | **v1** | `.agents/hooks.json` (+ глобальный `plugins/quality-gate/`) | `PreToolUse`, `Stop` | `exit 0` + camelCase stdout JSON (`allow`/`ask`/`force_ask`/`deny`; `continue` в `Stop`) | **Fail-open** на crash/non-zero/timeout; Restricted Mode в новом клоне; `run_command` > 10 с уходит в фон; хуки мержатся последовательно и идут вне песочницы |
| **Claude Code** | **v1** | `.claude/settings.json` | `PreToolUse` (`Edit\|Write\|MultiEdit\|NotebookEdit\|Bash`), **`ConfigChange`**, `PostToolUse`, `Stop`, **`TaskCompleted`** | `exit 2` + `stderr` ИЛИ `exit 0` + `hookSpecificOutput.permissionDecision: allow\|deny\|ask\|defer` | `exit 1` не блокирует; enterprise-флаг **`allowManagedHooksOnly: true`** тихо отключает проектные хуки (`quality-guard doctor` предупреждает) |
| **OpenCode** | **v1** | `.opencode/plugins/quality-gate.ts` | **`tool.execute.before`** (`bash`, `edit`, `write`, MCP) | **`throw new Error("...")`** | `tool.execute.after` не вызывается при ошибке инструмента; нужен рестарт сервера после обновления плагина |
| **`llm-loop`** | **v1** | `.llm-loop.toml` | `check_cmd = "./scripts/check.sh"`, `forbidden_extra` | Внешняя SHA-256 сверка до/после хода + независимый ревьюер | Работает поверх любого CLI-исполнителя |
| **Cursor** | v0.3 | `.cursor/hooks.json` | `PreToolUse`, `beforeShellExecution` | JSON `permission`/`decision: "deny"` | По умолчанию fail-open; нужен `"failClosed": true` + явный flush stdout |
| **Codex CLI** | v0.3 | `.codex/hooks.json` + `requirements.toml` | `PreToolUse` | `exit 2` + `stderr` ИЛИ JSON `permissionDecision: "deny"` | **Fail-open**; нет `ask` (деградировать в `deny`); критичные запреты дублировать в `requirements.toml` |

### Единая краткая глобальная политика (`plugins/quality-gate/rules/AGENTS.md`)

```markdown
# Universal Quality & Anti-Tamper Policy

Applies to every repository regardless of language or stack.

- **Single verification entrypoint:** run `./scripts/check.sh` (or the repository's documented check command if absent) before claiming work is done. Never skip steps or substitute partial subsets for full verification.
- **Never weaken quality gates:** do not edit linter/formatter/typechecker/CI/hook configs, `scripts/check*.sh`, `CODEOWNERS`, `REVIEW.md`, `.git/config`, or `.quality-gate*` to make checks pass.
- **No silent suppressions or skipped tests:** never add bare suppressions (`# noqa`, `# type: ignore`, `//nolint`, `@ts-ignore`, `eslint-disable`, `biome-ignore`, `#[allow(warnings)]`) or new test skips (`skip`/`xfail`/`#[ignore]`/`@Disabled`). Security suppressions require an explicit justification comment and user approval.
- **Never bypass hooks or CI:** never use `--no-verify`, `git commit -n`, `SKIP=...`, `[ci skip]`, or alter `core.hooksPath`.
- **Escalate instead of working around:** if a rule genuinely blocks a valid change, stop, explain the exact rule and trade-off, and ask the user before changing any check configuration.
```

---

## 7. Подключение одним скиллом (`setup-quality-gate`) и управление парком репо

### 7.1. CLI-контракт `quality-guard`

- `quality-guard hook --client <agy|claude|opencode> --scope <global|repo>` — обработка хуков (чтение stdin JSON → решение → строгий протокол клиента).
- `quality-guard check-diff [--staged | --base <ref>] [--format <text|json>]` — оффлайн-проверка изменений рабочего дерева, индекса или PR diff поверх Git plumbing (`git diff --raw -z -M`, потоковый `git cat-file --batch` с лимитом `16 MiB` для кода/текста и дренажем бинарников `> 16 MiB` с `\0` в первых `8000` байтах, `git ls-files`); работает без `$HOME`, поддерживает unborn `HEAD`, `MERGE_HEAD` (включая octopus), `bootstrap_init` и неубывание `min_engine_version` при апгрейде конфига; `skip-worktree`/`assume-unchanged`/`unmerged` проверяются только в локальных режимах (`--base` совместим со `sparse-checkout`):
  - **Коды выхода:** `0` (`clean`), `2` (`hard_fail` — Class A и любые ошибки/паники, доминирует над `3`), `3` (`review_required` — структурно отделённые `self_protection_changes` B1 и `protected_changes` B2; не схлопывается в `2` при `CI=true` / `mode: "strict"`).
  - **Формат `--format json`:** всегда валидный JSON-объект в `stdout` (пустой `stderr` для `0`/`2`/`3`): `{"status": "clean"|"hard_fail"|"review_required", "exit_code": 0|2|3, "bootstrap_init": bool, "hard_violations": [...], "self_protection_changes": [...], "protected_changes": [...]}`, где каждый элемент имеет схему `{"path": string|null, "line": u32|null, "rule": string, "message": string}`.
  - **Формат `--format text`:** `0` байт в `stdout`/`stderr` при `exit 0`; при `exit 2`/`3` — пустой `stdout`, до `50` находок в `stderr`, сгруппированных по категориям (`hard_fail`, `self_protection`, `protected`) и отсортированных внутри каждой, с усечением и подсказкой `--format json`, плюс по одной строке `help:` на сработавшую категорию.
- `quality-guard check-commit-msg <file>` — проверка файла сообщения коммита (лимит `16 MiB`, строгий UTF-8, блок `[ci skip]`/`[skip ci]`/`[no ci]`/`[skip actions]` включая `#`-строки, обрезка только валидного блока ножниц `git commit -v` с учётом `core.commentString`/`core.commentChar` и откатом к `#`; коды выхода `0` / `2`).
- *CLI-инвариант (`2A`):* автоопределение `--client` подавляется на `check-diff` и `check-commit-msg` (ошибочный `check-diff --client agy` → `stderr` + `exit 2`, никогда fail-open `exit 0`), при этом точный 2-аргументный `--help`/`-h` для этих подкоманд возвращает справку с `exit 0`.
- `quality-guard inspect [--json]` — детерминированный аудит репозитория с оценкой силы существующих проверок по 3 уровням (`strong` / `weak` / `missing`).
- `quality-guard init [--profile wrap-freeze|brownfield-ratchet|greenfield-strict] [--forge github|forgejo|gitverse] [--clients ...]` — идемпотентное вшивание файлов и бережный merge конфигов.
- `quality-guard verify` — автоматический адверсарный прогон в чистом `/tmp`-клоне.
- `quality-guard doctor` — проверка окружения, прав на бинарь, версии, `allowManagedHooksOnly`, Workspace Trust.
- `quality-guard upgrade` — обновление `min_engine_version` в `.quality-gate.json` и pinned 40-char SHA в CI без изменения проектных правил.
- `quality-guard self-update` — загрузка и SHA-256 верификация новой версии бинаря (с поддержкой `QUALITY_GUARD_MIRROR_URL`).

### 7.2. Пятифазный поток скилла `skills/setup-quality-gate/SKILL.md` (`agentskills.io`)

1. **Фаза 1 — Inspect (`quality-guard inspect --json`):** CLI без догадок LLM определяет языки/монорепу, фордж (`GitHub`/`Forgejo`/`GitVerse`), существующие линтеры/типы/архитектуру/тесты/CI/`CODEOWNERS`/`REVIEW.md`/хуки/enterprise-флаги и оценивает **качество каждого слоя проверок по 3 уровням (`strong` / `weak` / `missing`)**, а не просто наличие файла:
   - Например, `tsconfig.json` без `strict: true` и `noUncheckedIndexedAccess` → `weak`; `ruff` без анти-AI-правил (`BLE001`, `S`, `B`, `RET`, `PGH004`) или без тайпчекера/границ модулей → `weak`; `golangci-lint` без `errorlint`/`gosec`/`gocognit`/`depguard` → `weak`; Rust CI без `-D warnings` или без `unwrap_used` в prod → `weak`; CI без `gitleaks`/`zizmor`/`actionlint` или без `ci-gate` → `weak`.
   - Выводит компактную таблицу (`strong` / `weak` / `missing` + конкретные причины для каждого `weak`) и топ-3 риска.
2. **Фаза 2 — Clarify (1–3 вопроса):** соло или команда; какие клиенты (`Antigravity` / `Claude Code` / `OpenCode` / `llm-loop`); критичные пути для `CODEOWNERS`. При обнаружении `weak` или `missing` конфигов скилл **явно предлагает 3 режима подключения**:
   - **Режим A (`wrap-freeze`):** обернуть существующие проверки как есть в `scripts/check.sh` + заморозить конфиги и CI от ослабления агентами.
   - **Режим B (`brownfield-ratchet` — рекомендуемый для легаси):** усилить проверки до современного baseline конца 2026 в режиме храповика (старый техдолг не ломает старт, но весь новый и изменённый код проходит строгие ворота).
   - **Режим C (`greenfield-strict`):** полный строгий baseline конца 2026 на весь репозиторий.
   - **Скилл никогда не прописывает послабления/исключения в `.quality-gate.json`.**
3. **Фаза 3 — Idempotent Init (`quality-guard init`):** оборачивает существующие команды проекта в `scripts/check.sh`, мержит JSON-конфиги (не затирая пользовательские), добавляет `.quality-gate.json`, `.quality-gate/run-hook.sh`, CI-воркфлоу под фордж с pinned SHA и агрегатором `ci-gate`, `CODEOWNERS`, `REVIEW.md`, блок в `AGENTS.md`, git-хуки и клиентские адаптеры. **`PreToolUse`-хуки записываются последним шагом**, чтобы онбординг не заблокировал сам себя.
4. **Фаза 4 — Adversarial Verify (`quality-guard verify`):** в чистом `/tmp`-клоне доказывает работу всех барьеров (зелёный `./scripts/check.sh`, fail-closed на битом JSON, блок `--no-verify` / `[ci skip]` / `.git/config`, блок правки `[tool.ruff]` без заголовка секции при разрешении новой зависимости, блок hardlink, блок `# noqa` и `test.skip`, работа `Stop` Proof-of-Done).
5. **Фаза 5 — Handoff & Fleet Upgrade:** выдаёт готовые команды настройки Branch Protection / Rulesets (`gh api` для GitHub, чеклист для Forgejo/GitVerse) и памятку про Workspace Trust. В дальнейшем обновления по всему парку репо накатываются через `quality-guard upgrade`.

---

## 8. Эталонные полиглотные Language Packs (конец 2026, фокус на анти-AI-деградацию)

Каждый стек закрывает типичные классы AI-деградации кода (проглоченные исключения, ослабленные типы/`any`, `unwrap()` в prod, рост цикломатической/когнитивной сложности, размывание границ модулей, мёртвый код, слабые права в CI).

| Стек | Tier 1 (`scripts/check.sh`, оффлайн, < 2 мин) | Tier 2 (CI + `brownfield-ratchet`) |
|---|---|---|
| **Python** | `ruff format --check`, `ruff check` (`BLE001,S,B,RET,PGH004,...` + когнитивная сложность `complexipy`), `ty` / `basedpyright` / `mypy --strict`, `tach` (границы модулей), `deptry`, `pytest -q` | `diff-cover`, `pip-audit`, `semgrep`; в `brownfield-ratchet` — `ruff` и `diff-cover` по изменённым файлам/строкам |
| **Go** | `golangci-lint` v2 (`errcheck`, `errorlint`, `wrapcheck`, `gosec`, `gocognit`, `depguard`), `go test -race ./...` | `govulncheck`; в `brownfield-ratchet` — `golangci-lint run --new-from-rev=origin/$BASE` |
| **TypeScript / JS** | `biome check` (`noExplicitAny`, сложность), `tsc --noEmit` (`strict`, `noUncheckedIndexedAccess`), `knip`, `vitest`/`jest` | `osv-scanner`; в `brownfield-ratchet` — `biome` по изменённым файлам |
| **Rust** | `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` (+ `clippy::unwrap_used` в prod-коде), `cargo-machete`, `cargo test --locked` | `cargo-deny`, опц. `cargo-mutants --in-diff` |
| **Java / Kotlin** | `spotless`/`ktlint`, `detekt`/`spotbugs`, `./gradlew check` / `mvn verify` | OWASP / `osv-scanner` |
| **C# / .NET** | `dotnet format --verify-no-changes`, `dotnet build`, `dotnet test` | `dotnet list package --vulnerable` |
| **Infra / Shell / K8s** | `shellcheck`, `shfmt -d`, `yamllint`, `hadolint`, `kubeconform -strict` | `trivy config` |
| **Общее / CI & Polyglot** | **`qlty check`** (быстрый полиглотный diff-aware пресет для репо без настроенного тулинга), **`ast-grep`** (проектные AST-запреты) | **`gitleaks`**, **`zizmor` + `actionlint`** (безопасность и валидность CI-воркфлоу), **`ast-grep`** в CI, `policy-guard`, `ci-gate` |

---

## 9. Инженерные инварианты надёжности (Rust Fail-Closed)

1. **Типобезопасные решения:** `enum Decision { Allow, Ask, ForceAsk, Deny }` с принудительной деградацией по возможностям клиента (если клиент не поддерживает `force_ask` — деградирует в `ask` или `deny`, никогда в `allow`).
2. **Абсолютный fail-closed в `main.rs`:** вся логика обёрнута в `std::panic::catch_unwind` + перехват любых `Result::Err` (битый stdin JSON, ошибка чтения файла, невалидный `.quality-gate.json`, версия ниже `min_engine_version`) с гарантированным выводом валидного `deny` в формате клиента и явным `stdout.flush()`.
3. **Независимость от целевой среды:** статическая musl-сборка на Linux, ноль внешних runtime-зависимостей, старт 1–3 мс.
4. **Неразрушающий аудит-лог:** best-effort запись JSONL-событий (`timestamp`, `client`, `scope`, `tool`, `target`, `decision`, `rule`) в `~/.local/state/agent-quality-gate/audit.jsonl`; ошибки ввода-вывода лога никогда не ломают работу хука.

---

## 10. Матрица тестирования (`tests/`)

Перед локальной установкой и в CI самого `agent-quality-gate` обязательны тесты:

1. **Самозащита и Hard Invariants:** попытка изменить бинарь, системные `/etc/codex/{requirements.toml,config.toml}` и `/etc/claude-code/{managed-settings.json,managed-mcp.json}`, глобальные конфиги и инструкции в `$HOME`, `.quality-gate*`, проектные `hooks*`/`settings*`/MCP/плагины/`.agents/environment.json`/`.codex/{config.toml,requirements.toml,rules/**}`, `.git/config`, исходники `agent-quality-gate` из чужого `cwd` → `deny` (все глобы плоские без `{...}`); проектные инструкции/скиллы/раннеры (`AGENTS.md`, `justfile`, `Taskfile.*`, `noxfile.py`, `.mise.toml`, `scripts/check*.py`) → Уровень 2; попытка отключить Уровень 1 через `.quality-gate.json` игнорируется.
2. **Обход путей:** symlink на защищённый файл и hardlink (`ln .ruff.toml tmp && edit_file tmp`) → `deny`/`force_ask`; `in_scope`-обход `$HOME` не сканирует кэши/сессии (`~/.claude/plans/**`, `~/.claude/projects/**`, `~/.cursor/extensions/**`, `~/.codex/sessions/**`).
3. **Смешанные манифесты:** правка внутри `[tool.ruff]`/`[tool.tox]`/`[tool.nox]`/`Cargo.toml` (`package.auto*`, `*.harness`, `workspace.{default-members,exclude}`) без заголовка секции в `Target` и полное удаление смешанного манифеста (`after = None`, без парсинга `before`) → заблокированы; добавление зависимости или `append-only` расширение существующего `workspace.members` → `allow`.
4. **Bash AST (`brush-parser`):** `git commit --no-verify`, `-n`, `-c core.hooksPath=/dev/null`, `core.excludesfile`, `core.commentchar`/`core.commentstring`, `status.showuntrackedfiles`, `filter.*`, `diff.*.textconv`/`command`, `pager.*`, `merge.*.driver`, `gpg.*program`, `SKIP=...`, `HUSKY=0`, `LEFTHOOK=0`, `[ci skip]`, `PYTEST_ADDOPTS="-k x"`, `RUSTFLAGS="-A warnings"`, `sed -i`, редиректы, subshell, `sh -c "..."` на защищённые пути → блокируются; `git add -f`/`--force`/`--chmod` → Уровень 2; обычные команды → `allow`.
5. **Suppressions & Test-Tampering:** файловый мультимножественный храповик на `(before, after)` устойчив к автоформаттерам и `ruff --fix`, считает бюджет `max_new_suppressions` по индивидуальным парам `(tool, rule)` с межфайловой агрегацией; пропуск чистой прозы/данных/lock-файлов и бинарников; консервативное маскирование литералов/комментариев в `test_tamper` для 6 языковых семейств (с перехватом интерполяций и fail-closed на незакрытых разделителях/прочих `Generic`); голые подавления и новые test-skip → `deny`; security-подавления без причины → `deny`, с причиной → `force_ask`/`deny` (`B2 exit 3` в `check-diff`).
6. **Fail-closed:** пустой stdin, битый JSON, несовместимая `min_engine_version`, отсутствующий бинарь в `run-hook.sh`, искусственная паника → валидный `deny` для `agy`, `exit 2` для `claude`, non-zero для `opencode`; на `check-diff`/`check-commit-msg` хинт `--client` подавляется (`check-diff --client agy` → `exit 2`), точный 2-аргументный `--help`/`-h` → `exit 0`.
7. **Proof-of-Done:** AGY `Stop` корректно фильтрует субагентов, обрабатывает синхронные и фоновые запуски `./scripts/check.sh` по `transcriptPath`, ловит правки после проверки и останавливается на попытке 3; Claude `PostToolUse` + `Stop`/`TaskCompleted` сверяют квитанцию SHA-256.
8. **Git plumbing `check-diff` & `check-commit-msg` (`tests/ci_diff.rs`):** коды `0 / 2 / 3` (не схлопываются при `CI=true`/`mode: "strict"`), точная схема JSON и текстовый отчёт (`0` байт / лимит `50`), чтение политики с базового коммита и `bootstrap_init`, неубывание `min_engine_version`, unborn `HEAD`, `MERGE_HEAD` (вкл. octopus), `skip-worktree`/`assume-unchanged`/`unmerged` только в локальных режимах (`--base` совместим со `sparse-checkout`), потоковый `cat-file --batch` (`16 MiB` / дренаж бинарников), работа без `$HOME`, `120000`-симлинки и `check-commit-msg` (блок `# [ci skip]`, обрезка ножниц `git commit -v` с `core.commentString`/`commentChar`).
9. **E2E онбординг:** `inspect -> init -> verify` в чистом `/tmp`-клоне проходит все canary-проверки, создаёт `Strict by Default` конфиг без послаблений и не затирает существующие пользовательские настройки.

---

## 11. Этапы реализации (Roadmap)

- **v0.1 — Rust-ядро и локальная защита (`Antigravity` + `Claude Code` + `OpenCode`):**
  - Инициализация Rust-проекта (`Cargo.toml`, `scripts/check.sh`, `Makefile`), `policies/` через `include_str!`.
  - Реализация `hook` (`agy`, `claude` включая `MultiEdit`/`NotebookEdit`/`ConfigChange`/`TaskCompleted`, `opencode`, вместе с `audit.rs` в Change 3), `check-diff` (`working-tree`, `--staged`, `--base <ref>`, `--format <text|json>`, коды `0 / 2 / 3`, `bootstrap_init`, Git plumbing + потоковый `cat-file --batch`) и `check-commit-msg <file>` (в Change 2), Selective Level 1 / Level 2 (плоские глобы), symlink+hardlink (`in_scope`-обход `$HOME`), in-memory AST-diff смешанных манифестов (`toml_edit`/`serde_json`, `append-only` `workspace.members`, `after = None`; `Makefile`/`GNUmakefile`/`*.mk`/`justfile` целиком в `protected-globs.json`), `brush-parser` shell guard, файловый мультимножественный храповик подавлений + консервативное маскирование `test_tamper`, Proof-of-Done (`transcriptPath` + SHA-256 квитанции), оффлайн-shim `run-hook.sh`.
  - Полный набор адверсарных тестов (`cargo test`) и локальная установка (`make install-local`).
- **v0.2 — One-Skill Onboarding + Иммутабельный CI (`GitHub` / `Forgejo` / `GitVerse`):**
  - Команды `inspect` (с 3-уровневой оценкой `strong` / `weak` / `missing`), `init` (режимы A `wrap-freeze`, B `brownfield-ratchet`, C `greenfield-strict`), `verify`, `doctor`, `upgrade`, `self-update`; кросс-агентный скилл `skills/setup-quality-gate/SKILL.md` (`agentskills.io`) и глобальный плагин `plugins/quality-gate/`.
  - Pinned reusable workflows (`workflows/`) + caller-шаблоны с агрегатором `ci-gate` для GitHub (с Rulesets), Forgejo и GitVerse; шаблоны `CODEOWNERS`, `REVIEW.md`.
  - Настройка релизного пайплайна `cargo-dist` (`musl`/macOS/Windows + `SHA256SUMS` + `QUALITY_GUARD_MIRROR_URL`).
- **v0.3 — Полиглотный масштаб и расширение флота:**
  - Полная библиотека Language Packs (`python`, `go`, `ts`, `rust`, `java`, `dotnet`, `infra`, пресеты `qlty` и опционально `ast-grep-core`), адаптеры `Cursor` и `Codex CLI`, шаблоны `GitLab CI`, интеграция с `prek`/`lefthook` и раскатка по всему парку репозиториев через `setup-quality-gate` / `quality-guard upgrade`.
