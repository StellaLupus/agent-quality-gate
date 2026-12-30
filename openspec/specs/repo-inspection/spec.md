# Repo Inspection Specification

## Purpose

Определяет детерминированный read-only оффлайн-аудит целевого Git-репозитория (`quality-guard inspect [--json]`), распознающий хостинг, полиглотные и монорепо-стеки, UI-слой и оценивающий силу существующих проверок и защиты от AI-деградации по трём уровням (`strong`, `weak`, `missing`) с причинами и топ-3 рисками.

## Requirements

### Requirement: Детерминированное оффлайн-обнаружение форджа, стеков монорепо и JSON-схемы репозитория
Команда `quality-guard inspect [--json]` MUST выполняться оффлайн и read-only внутри Git-репозитория (включая linked worktrees), определять `forge` (`github`|`forgejo`|`gitverse`), `stacks` (`{lang, root}` со свёрткой workspaces и пропуском `fixtures`/`testdata`/`templates`/`examples`), `has_ui`, карту `existing`, массив `layers`, `top_risks` и `recommended_profile` с кодом `0`, а вне Git или при ошибке CLI возвращать код `2` (с `--json` — `{"status":"error","exit_code":2,"error":"..."}`).

#### Scenario: Аудит полиглотного монорепозитория со свёрткой workspaces, UI-слоем и точной JSON-схемой
- **WHEN** `quality-guard inspect --json` вызывается в репозитории (в том числе из linked worktree) с `.forgejo/workflows/ci.yml` (или remote `gitverse.ru`), подпроектами (`backend/go.mod`, `web/package.json` с UI-фреймворком/компонентами `.tsx`/`.vue`/`.svelte`, `crates/*` в Cargo workspace), каталогом `tests/fixtures/` и `lefthook.yml`
- **THEN** процесс не выполняет скриптов и сетевых запросов, игнорирует `tests/fixtures/` и не дублирует дочерние пакеты корневого workspace (`"root": "."`), не включает `has_ui` на одиночном `.css` в `docs/` и возвращает в stdout с кодом `0` и пустым stderr JSON-объект с ключами `status: "ok"`, `forge`, `stacks`, `has_ui`, `existing` (`quality_gate_json`, `run_hook_sh`, `check_sh`, `task_runners`, `git_hook_manager`, `codeowners`, `review_md`, `agents_md`, `client_hooks`, `qlty_optional`), `layers` (`{layer, scope, grade, tools, reasons}`), `top_risks` и `recommended_profile`

#### Scenario: Отказ при запуске вне Git-репозитория в текстовом и JSON-режимах
- **WHEN** `quality-guard inspect` или `quality-guard inspect --json` вызывается в каталоге, не принадлежащем Git-репозиторию
- **THEN** без `--json` процесс выводит причину отказа в stderr при пустом stdout и завершается с кодом `2`, а с `--json` выводит в stdout JSON-объект ошибки `{"status":"error","exit_code":2,"error":"..."}` при пустом stderr и коде `2`

### Requirement: Структурная трёхуровневая оценка слоёв анти-AI-деградации (`strong` / `weak` / `missing`)
Команда `inspect` MUST оценивать слои проверок по уровням `strong`, `weak` и `missing` на основе структурного разбора конфигов (игнорируя комментарии, разрешая относительный `extends` в `tsconfig.json`, схемы `golangci-lint` v1/v2, `<!DOCTYPE>` в `checkstyle.xml`, `uses:`/`run:` в CI), помечать устаревший `tach` как `weak`, не навязывать `qlty`, `jscpd` вне JS/TS, `dupl` в Go и `stylelint` для Tailwind-проектов и выдавать причины и до 3 рисков.

#### Scenario: Различение активных строгих правил, `tsconfig extends` и закомментированных или устаревших настроек
- **WHEN** проверяются `web/tsconfig.json` (наследующий `strict` из `../tsconfig.base.json`, но с закомментированным `// "noUncheckedIndexedAccess": true`), `pyproject.toml` с `ruff` без анти-AI-правил (`BLE`/`S`/`B`/`RET`/`PGH004`) и с устаревшим `tach.toml`, либо `.NET`-проект без `TreatWarningsAsErrors` и `Nullable`
- **THEN** `inspect` учитывает настройки базового `tsconfig.base.json`, классифицирует неполные слои как `weak` (а отсутствующие слои мёртвого кода, модульных границ или `ci-gate` — как `missing`), перечисляет точные причины и депрекацию `tach`, формирует `top_risks` (до 3 пунктов) и `recommended_profile`

#### Scenario: Оценка полного строгого стека без ложного занижения за отсутствие qlty, jscpd или stylelint в Tailwind
- **WHEN** Python-, Go- или Rust-репозиторий имеет полную строгую конфигурацию форматирования, линтинга/сложности, типизации, поиска мёртвого кода, границ модулей, тестов, CI (`gitleaks`, `zizmor`, `actionlint`, `ci-gate`) и governance без Node-утилиты `jscpd`, без `dupl` в Go и без `.qlty/qlty.toml` (либо Tailwind-only UI-проект без `stylelint`), а также Java-проект со стандартным `<!DOCTYPE>` в `checkstyle.xml`
- **THEN** `checkstyle.xml` разбирается без ошибки, а все соответствующие слои получают оценку `strong` без навязывания чужеродных для стека инструментов

### Requirement: Безопасное чтение недоверенного рабочего дерева и защита от YAML/XML бомб
При обходе и разборе файлов целевого репозитория `inspect` MUST не разыменовывать симлинки, пропускать кэши сборки/зависимостей (`node_modules`, `.venv`, `venv`, `.next`, `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.pytest_cache`, `.tox`, `.nox`, `target` с `CACHEDIR.TAG`), отклонять симлинки наружу и `FIFO`/устройства, ограничивать глубину/число записей обхода, размер `16 MiB`, узлы XML и материализованный объём YAML-алиасов, переводя проблемные конфиги в `weak` без OOM и краша.

#### Scenario: Симлинк наружу, именованный канал FIFO, вложенная YAML Billion Laughs бомба и битый конфиг
- **WHEN** в проверяемом репозитории `.golangci.yml` содержит многоуровневую экспоненциальную цепочку YAML-якорей (`&a` -> `&b [*a, ...]` с малым числом алиасов, но миллионами материализуемых узлов) или является симлинком на `/etc/passwd`, `tsconfig.json` заменён на `FIFO` или превышает `16 MiB`, `checkstyle.xml` превышает лимит узлов XML, а `pyproject.toml` синтаксически повреждён
- **THEN** `inspect` не открывает `FIFO` и файл вне корня репозитория, обрывает разбор YAML/XML бомбы по бюджету узлов до клонирования без исчерпания памяти, помечает затронутые слои как `weak` с диагностической причиной и штатно завершает отчёт с кодом `0`

#### Scenario: Отсечение тяжёлых каталогов сборки и зависимостей без ложного усечения обхода
- **WHEN** в проверяемом репозитории присутствуют `target/` с маркером `CACHEDIR.TAG`, `node_modules/` или `.venv/` с десятками тысяч файлов (превышающими бюджет обхода), тогда как пользовательский подкаталог `src/target/config.toml` без `CACHEDIR.TAG` является частью исходников
- **THEN** `inspect` отсекает кэш-каталоги сборки и зависимостей до счёта лимита записей, не выставляет флаг усечения обхода, сохраняет оценку `strong` на настроенных слоях и при этом штатно обходит обычный каталог `src/target/` без `CACHEDIR.TAG`
