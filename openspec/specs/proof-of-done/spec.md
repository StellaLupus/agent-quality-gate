# Proof-of-Done Specification

## Purpose

Определяет sandbox-safe проверку завершения работы агента на событиях `Stop` и `TaskCompleted` (Контур 3): stateless-гейт по фактическому Git-диффу, защиту от бесконечных циклов, верификацию свежего прогона проверок по журналу сессии Antigravity и SHA-256 квитанциям рабочего дерева Claude Code.

## Requirements

### Requirement: Stateless-проверка Git-диффа на событиях Stop и TaskCompleted
В области `repo` события `Stop` (`agy`, `claude`, до лимита повторов) и `TaskCompleted` (`claude`) MUST запускать оффлайн-проверку рабочего дерева `check-diff`: нарушения Class A (код `2`) и изменения самозащиты Class B1 MUST блокировать завершение в `interactive` и в `strict`, а изменения защищённых конфигов Class B2 MUST блокировать завершение в `strict` и пропускаться в `interactive`; в области `global` `Stop`, `PostToolUse` и `TaskCompleted` MUST быть no-op.

#### Scenario: Блокировка Class A и Class B1 в любом режиме и Class B2 в режиме strict
- **WHEN** на событии `Stop` (при не исчерпанном лимите повторов) или `TaskCompleted` в рабочем дереве присутствует нарушение Class A (`# noqa`, `#[ignore]`, битый манифест), изменение пути самозащиты Class B1 (`.quality-gate.json`, `.agents/hooks.json`) либо — при активном режиме `strict` — изменение защищённого конфига/секции Class B2 (`Makefile`, `[lints]`)
- **THEN** завершение блокируется с возвратом агента в цикл (`{"decision":"continue","reason":"..."}` для `agy`, код `2` + stderr для `claude`) и перечислением обнаруженных нарушений

#### Scenario: Пропуск изменений Class B2 на Stop в режиме interactive без ложного цикла на правках человека
- **WHEN** в режиме `interactive` разработчик сам изменил `Makefile` или `.ruff.toml` в редакторе (либо одобрил интерактивный запрос в сессии), нарушений Class A и Class B1 нет, а проверка свежего запуска тестов пройдена (или отключена)
- **THEN** `Stop` и `TaskCompleted` не блокируют завершение хода агента из-за присутствия изменений Class B2 в рабочем дереве, а в области `--scope global` завершаются без проверки репозитория

### Requirement: Фильтрация остановок и лимит повторов в Antigravity и Claude Code
Фильтры остановки и лимит повторов MUST проверяться до загрузки политики репо: в `agy` `Stop` MUST сразу выдавать `{}` для субагентов (`rootConversationId != conversationId`), при `terminationReason != "NO_TOOL_CALL"`, `fullyIdle != true` и при 3 продолжениях (`executionNum >= 3` или счётчик `>= 3`), а ошибки политики/Git оформлять как `{"decision":"continue"}`; в `claude` `Stop` MUST снимать блокировку после 3 повторов в ходе (или при `stop_hook_active` без каталога состояния).

#### Scenario: Игнорирование субагентов, отмены пользователем и незавершённых фоновых задач в agy Stop
- **WHEN** `quality-guard hook --client agy` получает событие `Stop`, в котором `rootConversationId` присутствует и отличается от `conversationId`, либо `terminationReason` равен `"USER_CANCELED"` / `"ERROR"` / `"MAX_INVOCATIONS"`, либо `fullyIdle` равен `false` или отсутствует
- **THEN** процесс немедленно выводит `{}` с кодом `0` и не блокирует остановку (даже если `.quality-gate.json` отсутствует или повреждён)

#### Scenario: Ограничение принудительных продолжений тремя попытками и защита от сбоя политики
- **WHEN** `Stop` вызывается повторно в рамках одного хода (в том числе при `continuationActive: true` и `executionNum: 0` или при удалённом/повреждённом `.quality-gate.json`, где в `agy` возвращается `{"decision":"continue"}`, а в `claude` — код `2`), достигает 3 принудительных продолжений (либо в `claude` при недоступном `$HOME` получает `stop_hook_active: true`), а затем начинается новый ход (`continuationActive: false` в `agy`, `stop_hook_active: false` в `claude`)
- **THEN** счётчик не сбрасывается посреди активного продолжения, на четвёртой попытке в том же ходе `Stop` прекращает блокировку и позволяет сессии остановиться, а на новом пользовательском ходе счётчик сбрасывается

### Requirement: Верификация свежего прогона проверок в Antigravity Stop
После `check-diff` при `require_fresh_check: true` в `agy` `Stop` система MUST проверять изменения репо (`git status --untracked-files=all` и `MERGE_HEAD`, с отказом при ошибке `git`): если дерево чистое либо без `MERGE_HEAD` затронуты только обычные незащищённые файлы чистой прозы (`.md`, `.markdown`, `.txt` кроме манифестов сборки/зависимостей, `.rst`, `.adoc`) и `openspec/changes/{,archive/}<a>/.openspec.yaml`, выдавать `{}`, иначе требовать свежую проверку.

#### Scenario: Успешная верификация синхронного, фонового или &&-цепочечного запуска и чистый ход после коммита
- **WHEN** при чистом рабочем дереве без `MERGE_HEAD` (Q&A-ход или ход после чистого `git commit`) срабатывает `Stop`, либо при требующем проверки грязном дереве хвост `transcriptPath` содержит успешный (`exit 0`) синхронный или привязанный по ID к точке запуска фоновый вызов `./scripts/check.sh` (либо однострочной `&&`-цепочки `quality-guard doctor && quality-guard verify --skip-check && ./scripts/check.sh` или `make openspec-validate && ./scripts/check.sh && git status -sb` из корня репозитория) без последующих не-read-only вызовов
- **THEN** `Stop` возвращает `{}` с кодом выхода `0` без повторного требования прогона на уже чистом дереве

#### Scenario: Отказ при маскировке кода возврата, смене каталога, env-подмене или правке после запуска проверки
- **WHEN** рабочее дерево содержит требующие проверки изменения (или активен `MERGE_HEAD`) при `require_fresh_check: true`, но агент запускал `./scripts/check.sh || true`, многострочный скрипт, пайп, команду с `cd /tmp`, префиксным `PATH=...`/`RUN_TESTS=0`, редиректом или с `Cwd` вне корня репо, внёс мутирующий шаг после запуска фоновой/синхронной проверки, либо `transcriptPath` отсутствует, является FIFO или повреждён
- **THEN** `Stop` (до исчерпания лимита `< 3` попыток) возвращает `{"decision":"continue","reason":"..."}` с требованием выполнить чистый прогон команды проверки

#### Scenario: Прямой запуск команды проверки в изолированной среде при AGY_STOP_CHECK=1
- **WHEN** при требующем проверки грязном рабочем дереве и `require_fresh_check: true` установлена переменная `AGY_STOP_CHECK=1` (или `proof_of_done.run_check_in_stop_hook: true`) и срабатывает штатный верхнеуровневый `Stop`
- **THEN** `quality-guard` напрямую выполняет команду проверки в корне репозитория с ограничением времени выполнения и возвращает `{}` при коде `0` либо `{"decision":"continue","reason":"..."}` с усечённым выводом ошибки/таймаута при сбое

#### Scenario: Пропуск требования проверки на черновиках незащищённой прозы и OpenSpec и блокировка на защищённых файлах, `T` и сабмодулях
- **WHEN** при `require_fresh_check: true` и отсутствии `MERGE_HEAD` изменены, удалены, переименованы или добавлены только обычные незащищённые файлы чистой прозы и метаданных change (`openspec/changes/v03-plan/.openspec.yaml`, `openspec/changes/v03-plan/proposal.md`, `openspec/changes/archive/2026-12-30-v03/.openspec.yaml`, `README.md`, `docs/notes.txt`), либо напротив затронут защищённый файл (`AGENTS.md`, `REVIEW.md`, `SKILL.md`, `CLAUDE.md`, `GEMINI.md`, `openspec/config.yaml`, путь из `protect.extra_globs`), `.txt`-манифест сборки/зависимостей (`requirements.txt`, `requirements-dev.txt`, `constraints.txt`, `runtime.txt`, `CMakeLists.txt`), произвольный `.yaml`, смена типа `T` (`120000 -> 100644`), удалённый симлинк `120000` или сабмодуль `160000`, `.md`-симлинк, `docs/config.json` или `new_dir/lib.rs`
- **THEN** в первом случае `Stop` возвращает `{}` с кодом `0` без требования запуска команды проверки, а во всех остальных случаях без свежего успешного прогона возвращает `{"decision":"continue","reason":"..."}`

### Requirement: SHA-256 квитанции состояния рабочего дерева в Claude Code
В `claude` `PostToolUse` для успешного `Bash`-вызова из `check_cmd_patterns` (без `cd`, env, редиректов и мутаторов в хвосте) MUST писать SHA-256 квитанцию репо в `<$HOME>/.local/state/agent-quality-gate/receipts/`; при `require_fresh_check: true` `Stop` и `TaskCompleted` MUST пропускать сверку квитанции на чистом дереве и на одних незащищённых файлах прозы (`.md`, `.markdown`, `.txt` кроме манифестов, `.rst`, `.adoc`) и `openspec/changes/{,archive/}<a>/.openspec.yaml` без `MERGE_HEAD`.

#### Scenario: Выдача квитанции в PostToolUse и прохождение Stop и TaskCompleted на грязном и чистом дереве
- **WHEN** в `claude` успешно завершается `PostToolUse` для `Bash` с командой `./scripts/check.sh` (с присутствующим ответом инструмента без признаков ошибки) и далее без новых правок вызываются `Stop` и `TaskCompleted` (а также когда дерево полностью чисто и без `MERGE_HEAD` после коммита или при read-only задаче)
- **THEN** `PostToolUse` атомарно сохраняет SHA-256 квитанцию в каталог явного `$HOME` и завершается с кодом `0`, а `Stop` и `TaskCompleted` завершаются с кодом `0`

#### Scenario: Инвалидация квитанции при правке файла, обходе команды, FIFO или активном MERGE_HEAD
- **WHEN** агент запускает `./scripts/check.sh || true`, `cd /tmp && ./scripts/check.sh`, `RUN_TESTS=0 ./scripts/check.sh` или получает ошибку в ответе `Bash` (квитанция не выписывается), либо после валидного `./scripts/check.sh` меняет 1 байт в отслеживаемом или неотслеживаемом файле кода/конфига, создаёт FIFO или оставляет незавершённый `MERGE_HEAD`, после чего срабатывает `Stop` или `TaskCompleted` при `require_fresh_check: true`
- **THEN** текущий отпечаток грязного дерева не совпадает с квитанцией (либо расчёт отклоняет FIFO / отсутствует квитанция), и `Stop` / `TaskCompleted` блокируют завершение с кодом выхода `2` и причиной в stderr

#### Scenario: Пропуск сверки квитанции на незащищённой прозе и `.openspec.yaml` и блокировка на защищённых файлах, `T` и коде
- **WHEN** при `require_fresh_check: true` без актуальной квитанции и без `MERGE_HEAD` все грязные пути (`--untracked-files=all`) являются обычными незащищёнными файлами чистой прозы (`.md`, `.markdown`, `.txt` кроме манифестов, `.rst`, `.adoc`) и `openspec/changes/{,archive/}<a>/.openspec.yaml`, либо напротив среди них есть `AGENTS.md`, `REVIEW.md`, `SKILL.md`, `CLAUDE.md`, `openspec/config.yaml`, `requirements.txt`, `CMakeLists.txt`, путь из `protect.extra_globs`, смена типа `T` (`120000`/`160000`), `.md`-симлинк, `config.json` или `new_mod/main.rs`
- **THEN** на одних незащищённых файлах прозы и `.openspec.yaml` `Stop` и `TaskCompleted` завершаются с кодом `0`, а при наличии защищённого файла, не-regular режима, файла данных или кода блокируют завершение с кодом `2` и причиной в stderr
