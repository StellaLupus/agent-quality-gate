# Repo Onboarding Init Specification

## Purpose

Определяет идемпотентную оффлайн-инициализацию защиты в целевом Git-репозитории (`quality-guard init`), создающую и по согласию пользователя объединяющую `.quality-gate.json` (`0.2.0`, Strict by Default), оффлайн-шим, детерминированный профильный `scripts/check.sh`, 3 нативных формата `CODEOWNERS`, `REVIEW.md`, `AGENTS.md`, git-хуки и клиентские адаптеры последним шагом.

## Requirements

### Requirement: Идемпотентная Strict-by-Default генерация `.quality-gate.json` и оффлайн-шима
Команда `quality-guard init` MUST принимать опциональные `--profile`, `--forge`, `--clients`, `--codeowners` и `--merge-governance`, при отсутствии `.quality-gate.json` создавать его без послаблений (`min_engine_version` бинаря, `max_new_suppressions: 0`, пустые исключения, `test_tamper_guard: "strict"`, `proof_of_done.require_fresh_check: true`), сохранять совместимый конфиг, отказывать при `min_engine_version` выше бинаря и ставить `.quality-gate/run-hook.sh` (`0755` независимо от `umask`).

#### Scenario: Первичная инициализация Strict-by-Default с включённым Proof-of-Done и повторный запуск
- **WHEN** `quality-guard init --profile brownfield-ratchet --forge forgejo --clients agy,claude` запускается в чистом репозитории (в том числе при `umask 0077` и наличии каталога `openspec/`, для которого в `protect.extra_globs` предлагаются только `openspec/config.yaml`, `openspec/config.yml` и `openspec/schemas/**`, но не `openspec/specs/**`), а затем запускается повторно с теми же флагами
- **THEN** первый запуск создаёт валидный `.quality-gate.json` с текущей `min_engine_version`, `require_fresh_check: true`, `check_cmd_patterns: ["./scripts/check.sh", "bash scripts/check.sh"]` и нулём послаблений плюс `.quality-gate/run-hook.sh` с правами `0755`, а повторный запуск завершается с кодом `0` и нулевым диффом

#### Scenario: Сохранение совместимого конфига и fail-closed отказ на битом конфиге, даунгрейде или невалидном `--codeowners`
- **WHEN** `quality-guard init` запускается в репозитории с совместимым валидным `.quality-gate.json`, либо где существующий `.quality-gate.json` повреждён, дублирует ключи или требует `min_engine_version` выше текущего бинаря, либо передан невалидный `--codeowners` (с пробелами, `#`, `*`, `?`, пустым сегментом или без `@` для не-email токена)
- **THEN** совместимый валидный `.quality-gate.json` сохраняется без затирания пользовательских полей (`exit 0`), а при ошибке схемы, попытке даунгрейда старым бинарём или невалидном `--codeowners` команда завершается fail-closed с кодом `2` до записи файлов

### Requirement: Детерминированная профильная генерация `scripts/check.sh` и настройка `.githooks`
При отсутствии `scripts/check.sh` `init` MUST генерировать его (`0755`) детерминированно по файлам репо и `--profile` (с runtime-резолвером `.venv/bin`/`uv run --no-sync`/`./node_modules/.bin`/`./gradlew`, пропуском линтера на `0` файлов в `brownfield-ratchet` и `exit 0` заглушкой для пустого репо) без перезаписи своего скрипта; `.githooks/*` ставятся с POSIX-поиском бинаря, где `pre-commit` всегда блокирует код `2`, блокирует код `3` в `strict`/автономном режиме и предупреждает в `interactive`.

#### Scenario: Детерминированный `scripts/check.sh` по профилям, пустой репо и чистый пропуск на `0` файлов в `brownfield-ratchet`
- **WHEN** `quality-guard init --profile brownfield-ratchet` (или `wrap-freeze` / `greenfield-strict`) запускается в репозитории без `scripts/check.sh` (со сконфигурированным стеком, с пустым репозиторием без стеков, либо со своим пользовательским `scripts/check.sh`)
- **THEN** для стекового проекта скрипт включает все сконфигурированные проверки с экранированием путей и runtime-раннерами (в `brownfield-ratchet` фильтруя `--diff-filter=ACMRT` относительно `stack.root` и не вызывая линтер с `0` аргументов), для пустого репо генерирует проходящую заглушку (`exit 0` с маркером предупреждения), `init` предупреждает о неустановленных локально бинарях, а существующий `scripts/check.sh` никогда не перезаписывается

#### Scenario: Совместимость с активными менеджерами git-хуков, `core.hooksPath` и linked worktrees
- **WHEN** `quality-guard init` запускается в репозитории с `prek.toml`, `lefthook*.yml`/`yaml`, `.pre-commit-config.yaml`/`yml`, `hk.pkl`, непустым сторонним эффективным `core.hooksPath` или в linked worktree без `extensions.worktreeConfig`, в отличие от обычного репозитория без них
- **THEN** в первом случае `core.hooksPath` не перезаписывается и печатается инструкция интеграции, а в обычном репозитории создаются чистые POSIX `.githooks/pre-commit` (`check-diff --staged`) и `.githooks/commit-msg` (`check-commit-msg "$1"`) (`0755`) с цепочкой поиска `quality-guard` и `core.hooksPath = .githooks`

#### Scenario: Обработка кодов `0 / 2 / 3` в управляемом `.githooks/pre-commit`
- **WHEN** в репозитории с управляемыми `.githooks/*` через реальный `git commit` коммитятся: (а) нарушение Class A (`# noqa`) или `[ci skip]`, (б) первичный онбординг `bootstrap_init` или правка защищённого конфига (`Makefile`) в локальном интерактивном окружении, либо (в) правка защищённого конфига при `QUALITY_GATE_FAIL_ON_PROTECTED=1|true|yes|on`, не-`interactive` `QUALITY_GUARD_MODE` или истинном `CI`/`LLM_LOOP_RUN`/`AGY_AUTONOMOUS`
- **THEN** в случае (а) коммит безусловно отклоняется с кодом `2`; в случае (б) `pre-commit` печатает отчёт `check-diff` и предупреждение в `stderr` и завершается с кодом `0` (позволяя закоммитить онбординг или конфиг без `--no-verify`); в случае (в) коммит отклоняется с кодом `3`

### Requirement: Нативный синтаксис `CODEOWNERS` трёх форджей, `REVIEW.md`/`AGENTS.md` и флаг `--merge-governance`
Отсутствующие `CODEOWNERS` (`github` — `/` в корне и `**/` вглубь, не перекрывая корневой/`docs/CODEOWNERS`; `forgejo` — Go-regex без `/`; `gitverse` — пути без `/`; владелец из `--codeowners`, иначе `@CHANGE-ME-OWNER` + хинт `origin`), `REVIEW.md` и `AGENTS.md` MUST создаваться с маркерами `quality-gate` (включая `scripts/install.sh`, `build.gradle*` и раннеры/хуки Уровня 2); чужие файлы сохраняются без `--merge-governance` и дополняются блоком (`exit 2` на битых маркерах) с ним.

#### Scenario: Нативный Go-regex `CODEOWNERS` для Forgejo, подсказка из `origin`, повторный `--codeowners` и шаблон `REVIEW.md`
- **WHEN** `quality-guard init --forge forgejo` запускается без `--codeowners` в UI-репозитории без `CODEOWNERS`, `REVIEW.md` и `AGENTS.md` при `remote.origin.url = ssh://git@forgejo.local:2222/my-org/web.git`, а затем запускается `quality-guard init --forge forgejo --codeowners @my-org/core`
- **THEN** первый запуск создаёт `.forgejo/CODEOWNERS` с якорёнными Go-регулярками без `/` (`^\.forgejo/`, `(^|/)scripts/check[^/]*\.sh$`, `(^|/)scripts/install\.sh$`, `(^|/)build\.gradle(\.kts)?$`, standalone-раннеры и конфиги хуков/линтеров Уровня 2), `@CHANGE-ME-OWNER`, подсказкой `@my-org` и маркерами `# BEGIN/END quality-gate`, плюс `AGENTS.md` и `REVIEW.md` (`Nit <= 5`, `file:line`, 5 гейтов Уровня 4 и `ui-design`), а второй запуск идемпотентно заменяет `@CHANGE-ME-OWNER` на `@my-org/core` внутри собственного блока без требования `--merge-governance`

#### Scenario: Уважение чужих `REVIEW.md`, `AGENTS.md`, `CODEOWNERS` (включая корневой на GitHub) и отказ на битых маркерах
- **WHEN** в репозитории уже существуют пользовательские `REVIEW.md`, `AGENTS.md` и `CODEOWNERS` (включая корневой `CODEOWNERS` на `github`) без маркеров `quality-gate` (либо с незакрытым/дублирующимся маркером `BEGIN quality-gate`), и запускается `quality-guard init` без `--merge-governance`, а затем с `--merge-governance`
- **THEN** без `--merge-governance` чужие файлы остаются побайтово нетронутыми (и `.github/CODEOWNERS` не создаётся поверх существующего корневого `CODEOWNERS`); с `--merge-governance` валидные файлы дополняются блоком (`<!-- BEGIN/END quality-gate -->` в Markdown, `# BEGIN/END quality-gate` в конец `CODEOWNERS`), а при битых маркерах команда завершается с кодом `2`

### Requirement: Финальный merge именованной группы `.agents/hooks.json` и `Edit(/...)` в `.claude/settings.json`
Команда `init` MUST записывать клиентские конфиги выбранных `--clients` строго последним шагом атомарно: в `.agents/hooks.json` — верхнеуровневую именованную группу `"quality-gate"` (`PreToolUse` с `"matcher": "*"` и плоский массив `Stop` с `"timeout": 135`, команда `"../.quality-gate/run-hook.sh --client agy --scope repo"`), в `.claude/settings.json` — события хуков и корневые `Edit(/...)` в `permissions.deny` (без мёртвых `Write(...)`), для `opencode` — `.opencode/plugins/quality-gate.ts`.

#### Scenario: Слияние именованных групп `.agents/hooks.json` и `.claude/settings.json` без потери пользовательских правил
- **WHEN** в репозитории уже есть `.agents/hooks.json` с группой `"lint-checker"` и `.claude/settings.json` с пользовательскими хуками и `permissions`, и запускается `quality-guard init --clients agy,claude,opencode`
- **THEN** группа `"lint-checker"` и пользовательские правила Claude сохраняются, в `.agents/hooks.json` записывается группа `"quality-gate"` (`PreToolUse` `"matcher": "*"`, плоский `Stop` `"timeout": 135`, путь `../.quality-gate/run-hook.sh`), в `.claude/settings.json` добавляются хуки и корневые `Edit(/...)` по путям самозащиты Уровня 1 без дублирования при повторах, а `.opencode/plugins/quality-gate.ts` создаётся рядом с прочими плагинами

#### Scenario: Fail-closed отказ на симлинках, битом JSON, несовместимых типах полей или невалидном `--clients`
- **WHEN** `quality-guard init` вызывается вне Git-репозитория, с неизвестным клиентом в `--clients`, целевой путь или его предок внутри репозитория является симлинком, либо существующий `.agents/hooks.json` / `.claude/settings.json` содержит синтаксическую ошибку, дублирующиеся ключи или неверный тип полей (`"permissions": []`, `"Stop": {}`)
- **THEN** команда завершается fail-closed с кодом `2` и причиной в stderr на фазе preflight до записи файлов и не затирает существующие пользовательские конфиги

### Requirement: Идемпотентная генерация самодостаточного CI-воркфлоу форджа и защита от дублирования `ci-gate`
Команда `quality-guard init` MUST генерировать до записи клиентских хуков самодостаточный `<forge>/workflows/quality-gate.yml` с маркером `# managed-by: quality-guard` (`policy-guard` + `ci-security` + агрегатор `ci-gate` без вызова `scripts/check.sh`), переименовывая ключ и `name:` агрегатора в `quality-gate` с предупреждением при наличии `ci-gate` в другом workflow репо и сохраняя побайтово существующий пользовательский `quality-gate.yml` без этого маркера.

#### Scenario: Первичная генерация `quality-gate.yml` для трёх форджей до клиентских хуков и идемпотентный повторный запуск
- **WHEN** `quality-guard init` запускается в репозитории без существующих CI-воркфлоу с `--forge github`, `--forge forgejo` или `--forge gitverse`, а затем вызывается повторно с теми же параметрами
- **THEN** первый запуск создаёт соответственно `.github/workflows/quality-gate.yml`, `.forgejo/workflows/quality-gate.yml` или `.gitverse/workflows/quality-gate.yml` (`0644`, первая строка `# managed-by: quality-guard`, `QUALITY_GUARD_VERSION` версии бинаря, jobs `policy-guard`, `ci-security` и `ci-gate`, без вызова `./scripts/check.sh`) строго до записи `.agents/hooks.json`, `.claude/settings.json` и `.opencode/plugins/quality-gate.ts`, после чего `quality-guard inspect` оценивает `ci_security` как `strong`, а повторный `init` не переименовывает собственный `ci-gate` и завершается с кодом `0` и нулевым диффом

#### Scenario: Сосуществование с существующим `ci-gate` (по ключу или `name:`) в чужом workflow, уважение чужого `quality-gate.yml` и отказ на симлинках
- **WHEN** в репозитории уже есть `.github/workflows/ci.yml` (или `.forgejo/workflows/ci.yml`) с job `ci-gate` либо `name: ci-gate`, либо уже существует пользовательский `<forge>/workflows/quality-gate.yml` без заголовка `# managed-by: quality-guard` (включая `CRLF` переводы строк), либо путь `<forge>/workflows/quality-gate.yml` (или его родительский каталог) является симлинком или хардлинком (`nlink > 1`)
- **THEN** при внешнем `ci-gate` создаётся `quality-gate.yml` с ключом и `name:` агрегатора `quality-gate` вместо дублирующегося `ci-gate` и печатается предупреждение-инструкция по Required Checks; пользовательский `quality-gate.yml` без маркера сохраняется побайтово нетронутым с предупреждением; а при симлинке или хардлинке `init` завершается fail-closed с кодом `2` на preflight-фазе до записи любых файлов
