# Proof-of-Done Specification

## Purpose

Определяет sandbox-safe проверку завершения работы агента на событиях `Stop` и `TaskCompleted` (Контур 3): stateless-гейт по фактическому Git-диффу, защиту от бесконечных циклов, верификацию свежего прогона проверок по журналу сессии Antigravity и SHA-256 квитанциям рабочего дерева Claude Code.

## Requirements

### Requirement: Stateless-проверка Git-диффа на событиях Stop и TaskCompleted
При `proof_of_done.mode == "off"` (дефолт) и в области `global` `Stop` и `TaskCompleted` MUST немедленно завершаться no-op без `git`. При `diff-only` или `receipt` (после фильтров, лимита `< 3` повторов и Hybrid Baseline) `Stop`/`TaskCompleted` MUST запускать `check-diff`: в `interactive` из `protected_changes` пропускаются строго `governance_files` и обоснованные `security_suppression`; прочее (вкл. `quality_configs`, манифесты, `submodule_gitlink` `160000`) блокирует всегда.

#### Scenario: Блокировка Class A и Class B1 в любом режиме и Class B2 в режиме strict
- **WHEN** при `proof_of_done.mode` в `diff-only` или `receipt` и зафиксированном изменении Hybrid Baseline (либо при `state_home == None` / отсутствии ключа сессии) рабочее дерево содержит Class A (`# noqa`, `#[ignore]`), Tier 1A, `quality_configs`/защищённую секцию манифеста (в любом режиме) либо `governance_files` / обоснованное security-подавление в режиме `strict`
- **THEN** завершение блокируется (`{"decision":"continue","reason":"..."}` для `agy`, код `2` + stderr для `claude`) с перечислением находок, а Hybrid Baseline сохраняется до завершения хода (не сбрасываясь на `continuationActive: false` / `stop_hook_active: false`)

#### Scenario: Пропуск изменений Class B2 на Stop в режиме interactive без ложного цикла на правках человека
- **WHEN** при `proof_of_done.mode == "off"` (включая чужое грязное дерево на диске), либо в `--scope global`, либо при `mode == "diff-only"` в `interactive`, когда изменены только `governance_files` (`AGENTS.md`) или обоснованные security-подавления
- **THEN** `Stop` и `TaskCompleted` немедленно разрешают остановку без ложного цикла

### Requirement: Фильтрация остановок и лимит повторов в Antigravity и Claude Code
Фильтры остановки и лимит повторов MUST проверяться до загрузки политики репо: в `agy` `Stop` MUST сразу выдавать `{}` для субагентов (`rootConversationId != conversationId`), при `terminationReason != "NO_TOOL_CALL"`, `fullyIdle != true` и при 3 продолжениях (`executionNum >= 3` или счётчик `>= 3`), а ошибки политики/Git оформлять как `{"decision":"continue"}`; в `claude` `Stop` MUST снимать блокировку после 3 повторов в ходе (или при `stop_hook_active` без каталога состояния).

#### Scenario: Игнорирование субагентов, отмены пользователем и незавершённых фоновых задач в agy Stop
- **WHEN** `quality-guard hook --client agy` получает событие `Stop`, в котором `rootConversationId` присутствует и отличается от `conversationId`, либо `terminationReason` равен `"USER_CANCELED"` / `"ERROR"` / `"MAX_INVOCATIONS"`, либо `fullyIdle` равен `false` или отсутствует
- **THEN** процесс немедленно выводит `{}` с кодом `0` и не блокирует остановку (даже если `.quality-gate.json` отсутствует или повреждён)

#### Scenario: Ограничение принудительных продолжений тремя попытками и защита от сбоя политики
- **WHEN** `Stop` вызывается повторно в рамках одного хода (в том числе при `continuationActive: true` и `executionNum: 0` или при удалённом/повреждённом `.quality-gate.json`, где в `agy` возвращается `{"decision":"continue"}`, а в `claude` — код `2`), достигает 3 принудительных продолжений (либо в `claude` при недоступном `$HOME` получает `stop_hook_active: true`), а затем начинается новый ход (`continuationActive: false` в `agy`, `stop_hook_active: false` в `claude`)
- **THEN** счётчик не сбрасывается посреди активного продолжения, на четвёртой попытке в том же ходе `Stop` прекращает блокировку и позволяет сессии остановиться, а на новом пользовательском ходе счётчик сбрасывается

### Requirement: Верифицированный прогон проверок (`quality-guard run-check`) и Hybrid Baseline для opt-in Stop
Команда `quality-guard run-check` MUST запускать `check_cmd_patterns[0]` через `/bin/sh` на Unix (без подмены аргументами) со стримингом, очисткой runner-hijack env, фильтрацией `PATH` и сверкой SHA-256 *до* и *после*, завершаясь `exit 2` при ошибке, мутации или сбое записи квитанции. При `stop_mode != "off"` первый не-`deny` мутирующий `PreToolUse` MUST писать SHA-256 Hybrid Baseline (без `$HOME`/ключа сессии — no-op, на `Err` — `deny`); сброс baseline — только при выходе из хода.

#### Scenario: Кросс-клиентский `quality-guard run-check` (включая фоновый запуск `> 10` с) и прохождение `Stop: receipt`
- **WHEN** при `proof_of_done.mode: "receipt"` агент правит исходный файл (фиксируется Hybrid Baseline `{"fingerprint":"<sha256>"}`), запускает `quality-guard run-check` (синхронно или в фоне `> 10` с в `agy`/`claude`/`opencode`), команда завершается с кодом `0` без мутации дерева, и срабатывает `Stop` или `TaskCompleted`
- **THEN** `run-check` стримит вывод, подтверждает `sha_before == sha_after`, атомарно пишет SHA-256 квитанцию в `state_dir/receipts/` и возвращает код `0`; последующий `Stop`/`TaskCompleted` сверяет квитанцию, разрешает остановку и удаляет baseline

#### Scenario: Инвалидация квитанции при правке `+1` байта, FIFO, `MERGE_HEAD`, инъекции `PATH`/env или отсутствии `$HOME`
- **WHEN** команда в `run-check` падает или изменяет git-видимый файл, переданы runtime-инъекции (`RUSTFLAGS`, `CARGO_HOME`, `CARGO_TARGET_*_RUNNER`, `CARGO_BUILD_RUSTC*`, `RUSTC`, `CLIPPY_CONF_DIR`, `PYTEST_ADDOPTS`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD`, `GNUMAKEFLAGS`, `MFLAGS`, `GIT_INDEX_FILE`, `LD_PRELOAD`, `/tmp` или `.` в `PATH`), отсутствует `$HOME` (`write_receipt` не может сохранить квитанцию), либо после валидного `run-check` меняется 1 байт в файле, создаётся FIFO или остаётся `MERGE_HEAD`
- **THEN** `run-check` очищает инъекции и небезопасные сегменты `PATH`, не записывает квитанцию при ошибке/мутации и завершается fail-closed `exit 2` (включая отсутствие `$HOME`), а при последующем изменении `+1` байта, FIFO или `MERGE_HEAD` `Stop`/`TaskCompleted` отклоняют устаревшую квитанцию

#### Scenario: Пропуск требования квитанции на незащищённой прозе и `.openspec.yaml`, read-only `/btw`, сохранение baseline между ретраями и fail-closed
- **WHEN** при `proof_of_done.mode` в `diff-only` или `receipt`: (а) в read-only `/btw` (вкл. `rg`/`cat`) на чужом грязном дереве при валидном `$HOME` и ключе сессии baseline отсутствует или совпадает по `compute_receipt_fingerprint`, (б) при `receipt` без `MERGE_HEAD` изменены только чистая незащищённая проза и `openspec/changes/{,archive/}<a>/.openspec.yaml` (без `T`/`120000`/`160000`), (в) после блокировки `Stop #1` (пришедшего с `continuationActive: false`/`stop_hook_active: false`) агент отвечает текстом и приходит `Stop #2`, либо (г) файл baseline повреждён/симлинк или `$HOME` отсутствует
- **THEN** в случаях (а) и (б) `Stop`/`TaskCompleted` разрешают остановку и удаляют baseline; в случае (в) baseline НЕ сброшен на `Stop #1` и `Stop #2` продолжает блокировать до прохождения проверки или лимита `< 3` повторов (при исчерпании или `USER_CANCELED` baseline удаляется); в случае (г) срабатывает fail-closed без пропуска гейта

### Requirement: Fail-fast pre-flight проверка записываемости каталога квитанций в `quality-guard run-check`
Команда `quality-guard run-check` MUST после проверки `$HOME` и до вычисления SHA-256 / запуска `check_cmd_patterns[0]` проверять записываемость каталога квитанций и заменяемость целевого файла квитанции (отказ на симлинках, не-каталогах, hardlink, FIFO, read-only ФС и ошибках прав). При сбое команда MUST завершаться fail-closed `exit 2` без запуска проверки, а при read-only ФС или ошибке прав — выводить в stderr подсказку для пользователя.

#### Scenario: Fail-fast отказ до запуска команды проверки при read-only ФС или ошибке прав записи
- **WHEN** `quality-guard run-check` запускается при read-only каталоге или отсутствии прав записи на `$HOME/.local` либо `$HOME/.local/state/agent-quality-gate/receipts`, при этом `check_cmd_patterns[0]` создаёт маркерный файл
- **THEN** `run-check` завершается fail-closed с кодом `2` **до** вычисления SHA-256 и запуска `check_cmd_patterns[0]` (маркерный файл не создаётся), а stderr содержит путь проблемного каталога и подсказку попросить пользователя разрешить запись в `~/.local/state/agent-quality-gate` или запустить `quality-guard run-check` вне песочницы

#### Scenario: Fail-fast отказ до запуска команды проверки при симлинке, не-каталоге, FIFO или подменённом файле квитанции
- **WHEN** `quality-guard run-check` запускается при симлинке, обычном файле или FIFO на сегменте пути квитанций, либо при предсуществующем целевом файле квитанции `receipts/<sha256(repo_root)>.json`, являющемся симлинком, hardlink (`nlink > 1`) или FIFO, при этом `check_cmd_patterns[0]` создаёт маркерный файл
- **THEN** `run-check` завершается fail-closed с кодом `2` **до** вычисления SHA-256 и запуска `check_cmd_patterns[0]` (маркерный файл не создаётся), stderr содержит проблемный путь и **не** выводит подсказку про песочницу

#### Scenario: Успешный pre-flight не оставляет временных файлов в каталоге квитанций
- **WHEN** `quality-guard run-check` запускается при валидном записываемом `$HOME/.local/state/agent-quality-gate/receipts` и зелёном `check_cmd_patterns[0]`
- **THEN** команда завершается с кодом `0`, а в каталоге квитанций сохраняется только валидный файл квитанции `<sha256(repo_root)>.json` без остаточных временных файлов
