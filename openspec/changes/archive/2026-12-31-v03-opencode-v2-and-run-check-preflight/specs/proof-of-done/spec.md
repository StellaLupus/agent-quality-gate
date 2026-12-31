## ADDED Requirements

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
