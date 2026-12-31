## MODIFIED Requirements

### Requirement: Stateless-проверка Git-диффа на событиях Stop и TaskCompleted
При `proof_of_done.mode == "off"` (дефолт) и в области `global` `Stop` и `TaskCompleted` MUST немедленно завершаться no-op без вызовов `git`. При `mode` в `diff-only` или `receipt` (после фильтров, лимита `< 3` повторов и проверки Hybrid Baseline) `Stop`/`TaskCompleted` MUST запускать `check-diff`: Class A, Class B1 и `quality_configs`/`extra_globs`/смешанные манифесты блокируют всегда, а `governance_files` и обоснованные security-подавления — только в `strict`.

#### Scenario: Блокировка Class A и Class B1 в любом режиме и Class B2 в режиме strict
- **WHEN** при `proof_of_done.mode` в `diff-only` или `receipt` и зафиксированном изменении Hybrid Baseline рабочее дерево содержит Class A (`# noqa`, `#[ignore]`), Tier 1A, `quality_configs`/защищённую секцию манифеста (в любом режиме) либо `governance_files` / обоснованное security-подавление в режиме `strict`
- **THEN** завершение блокируется (`{"decision":"continue","reason":"..."}` для `agy`, код `2` + stderr для `claude`) с перечислением находок

#### Scenario: Пропуск изменений Class B2 на Stop в режиме interactive без ложного цикла на правках человека
- **WHEN** при `proof_of_done.mode == "off"` (включая чужое грязное дерево на диске), либо в `--scope global`, либо при `mode == "diff-only"` в `interactive`, когда изменены только `governance_files` (`AGENTS.md`) или обоснованные security-подавления
- **THEN** `Stop` и `TaskCompleted` немедленно разрешают остановку без ложного цикла

## ADDED Requirements

### Requirement: Верифицированный прогон проверок (`quality-guard run-check`) и Hybrid Baseline для opt-in Stop
Подкоманда `quality-guard run-check` MUST запускать команду из `check_cmd_patterns` (без подмены аргументами) со стримингом вывода, очисткой runtime-инъекций, фильтрацией небезопасного `PATH` и сверкой SHA-256 дерева *до* и *после*, записывая квитанцию только при `exit 0` и `sha_before == sha_after`. При `stop_mode != "off"` первый не-read-only `PreToolUse` MUST сохранять Hybrid Baseline, а `Stop` при отсутствии baseline или совпадении отпечатка MUST сразу возвращать `allow`.

#### Scenario: Кросс-клиентский `quality-guard run-check` (включая фоновый запуск `> 10` с) и прохождение `Stop: receipt`
- **WHEN** при `proof_of_done.mode: "receipt"` агент правит исходный файл (фиксируется Hybrid Baseline), запускает `quality-guard run-check` (синхронно или в фоне `> 10` с в `agy`/`claude`/`opencode`), команда завершается с кодом `0` без мутации дерева, и срабатывает `Stop`
- **THEN** `run-check` стримит вывод, подтверждает `sha_before == sha_after`, атомарно пишет SHA-256 квитанцию в `state_dir/receipts/` и возвращает код `0`; `Stop` сверяет квитанцию и разрешает остановку без парсинга транскрипта

#### Scenario: Отказ в квитанции `run-check` при мутации дерева, инъекции `PATH`/env или ошибке команды
- **WHEN** команда в `run-check` падает или изменяет git-видимый файл во время прогона, либо в среде переданы runtime-инъекции (`RUSTFLAGS`, `PYTEST_ADDOPTS`, `GIT_INDEX_FILE`, `LD_PRELOAD`, `/tmp` или `.` в `PATH`), либо передан лишний аргумент
- **THEN** `run-check` очищает инъекции и фильтрует небезопасные сегменты `PATH`, не записывает квитанцию при ошибке или `sha_before != sha_after` и завершается fail-closed с кодом `2`

#### Scenario: Нулевые ложные срабатывания в `/btw` и read-only чатах на чужом грязном дереве при активном `Stop`
- **WHEN** при `proof_of_done.mode` в `diff-only` или `receipt` на диске уже есть чужое грязное дерево, а пользователь ведёт read-only чат `/btw` (включая `read_file` и read-only `rg`/`cat`, не меняющие дерево)
- **THEN** при отсутствии baseline или совпадении Hybrid Baseline (`HEAD` OID + `git status -z` + stat грязных файлов) `Stop` мгновенно разрешает остановку и сбрасывает baseline на границе хода

## REMOVED Requirements

### Requirement: Верификация свежего прогона проверок в Antigravity Stop
**Reason**: Парсинг недокументированного внутреннего `transcriptPath` Antigravity несовместим с фоновыми `run_command > 10s` и вызывает ложные блокировки в `/btw` и read-only чатах.
**Migration**: Заменяется кросс-клиентской подкомандой `quality-guard run-check` с SHA-256 квитанцией и Hybrid Baseline при opt-in `proof_of_done.mode: "receipt"` (дефолт `"off"`).

### Requirement: SHA-256 квитанции состояния рабочего дерева в Claude Code
**Reason**: Запись квитанций через Claude `PostToolUse` дублировала клиентскую логику и не работала кросс-клиентски; регистрация Claude `PostToolUse` убирается из `init`/`upgrade`/`doctor` (сам CLI-обработчик остаётся no-op для совместимости).
**Migration**: Заменяется единой кросс-клиентской подкомандой `quality-guard run-check` для всех клиентов (`agy`, `claude`, `opencode`).
