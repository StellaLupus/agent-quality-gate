# Hook CLI Protocol Specification (Delta)

## MODIFIED Requirements

### Requirement: Информационные флаги версии и справки
CLI SHALL поддерживать одиночные флаги `--version` / `-V` (вывод `quality-guard <version>`) и `--help` / `-h`, а также точные двухаргументные вызовы `<subcommand> --help` / `-h` для `check-diff`, `check-commit-msg`, `inspect`, `init`, `doctor`, `verify`, `upgrade` и `self-update` с выводом строки использования в stdout, пустым stderr, явным сбросом буфера и кодом выхода `0`.

#### Scenario: Запрос версии бинаря
- **WHEN** бинарь вызывается с единственным аргументом `--version` или `-V`
- **THEN** процесс выводит строку `quality-guard <version>` в stdout и завершается с кодом `0`

#### Scenario: Запрос краткой справки
- **WHEN** бинарь вызывается с единственным аргументом `--help` / `-h` либо ровно с двумя аргументами `<subcommand> --help` / `<subcommand> -h` для любой из подкоманд `check-diff`, `check-commit-msg`, `inspect`, `init`, `doctor`, `verify`, `upgrade` или `self-update`
- **THEN** процесс выводит строку использования в stdout, оставляет stderr пустым и завершается с кодом `0`

#### Scenario: Запрет --help и --version внутри подкоманды hook или с лишними флагами
- **WHEN** бинарь вызывается с `hook --client agy --help`, `hook --client agy --version`, `check-diff --client agy --help`, `init --profile wrap-freeze --help`, `inspect --json --help`, `upgrade --json --help` или `self-update --json --help`
- **THEN** для `hook` возвращается fail-closed отказ в протоколе клиента `agy`, для `inspect --json --help` (а также `doctor --json --help`, `upgrade --json --help`, `self-update --json --help` и `check-diff --format json --help`) — JSON-ответ об ошибке в stdout с пустым stderr и кодом `2`, а для остальных не-`hook` вызовов — ошибка в stderr с кодом выхода `2`

### Requirement: Строгий fail-closed разбор CLI-аргументов
CLI MUST принимать только `hook` (`--client`, `--scope`), `check-diff` (взаимоисключающие `--staged`/`--base`, `--format`), `check-commit-msg <file>`, `inspect` (`--json`), `init` (`--profile`, `--forge`, `--clients`, `--codeowners`, `--merge-governance`), `doctor` (`--json`), `verify` (`--skip-check`), `upgrade` (`--dry-run`, `--json`) и `self-update` (`--check`, `--version`, `--json`), отклоняя лишние флаги, дубликаты, `--` и не-UTF-8; хинт `--client` отключён вне `hook`.

#### Scenario: Невалидный флаг при однозначно указанном клиенте agy
- **WHEN** бинарь вызывается с `hook --client agy --unknown-flag`, дублирующимся `--client agy` или `--scope`, невалидным `--scope` либо с опечаткой в вызове хука (`hooks --client agy`, `--scope repo hook --client agy`)
- **THEN** процесс завершается в протоколе `agy` с кодом выхода `0`, пустым stderr и JSON-объектом `{"decision":"deny","reason":"..."}` в stdout

#### Scenario: Отсутствующий, неизвестный или противоречивый клиент
- **WHEN** бинарь вызывается без аргументов, с `hook` на неподдерживаемом `--client` или с конфликтующими флагами `hook --client agy --client claude`
- **THEN** процесс выводит непустую причину отказа в stderr, оставляет stdout пустым и завершается с кодом `2`

#### Scenario: Защита от fail-open подстановки --client agy в check-diff и check-commit-msg
- **WHEN** бинарь вызывается как `check-diff --client agy`, `check-commit-msg --client agy msg.txt`, `inspect --client agy`, `init --client agy`, `doctor --client agy`, `verify --client agy`, `upgrade --client agy`, `self-update --client agy`, `doctor --json --client agy`, `upgrade --json --client agy`, `self-update --json --client agy` либо `check-diff --staged --base main`
- **THEN** хинт клиента не активируется, причина ошибки фиксируется без протокола `agy` (в stderr при пустом stdout, либо JSON-объектом ошибки в stdout при пустом stderr для `check-diff --format json`, `inspect --json`, `doctor --json`, `upgrade --json` и `self-update --json`), и процесс завершается с non-zero кодом выхода `2`

#### Scenario: Не-UTF-8 аргумент командной строки
- **WHEN** среди аргументов командной строки присутствует не-UTF-8 последовательность байт
- **THEN** процесс отказывает в режиме fail-closed в протоколе распознанного клиента (если первый аргумент не является одной из не-`hook` подкоманд `check-diff`, `check-commit-msg`, `inspect`, `init`, `doctor`, `verify`, `upgrade`, `self-update`) либо с кодом выхода `2`
