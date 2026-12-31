## MODIFIED Requirements

### Requirement: Информационные флаги версии и справки
CLI SHALL поддерживать одиночные флаги `--version` / `-V` и `--help` / `-h`, а также точные двухаргументные вызовы `<subcommand> --help` / `-h` для всех 10 не-`hook` подкоманд (`check-diff`, `check-commit-msg`, `inspect`, `init`, `configure`, `run-check`, `doctor`, `verify`, `upgrade`, `self-update`) с выводом в stdout, пустым stderr, явным сбросом буфера и кодом `0`.

#### Scenario: Запрос версии бинаря
- **WHEN** бинарь вызывается с единственным аргументом `--version` или `-V`
- **THEN** процесс выводит строку `quality-guard <version>` в stdout и завершается с кодом `0`

#### Scenario: Запрос краткой справки
- **WHEN** бинарь вызывается с единственным `--help`/`-h` либо ровно с двумя аргументами `<subcommand> --help`/`-h` для любой из 10 не-`hook` подкоманд (`check-diff`, `check-commit-msg`, `inspect`, `init`, `configure`, `run-check`, `doctor`, `verify`, `upgrade`, `self-update`)
- **THEN** процесс выводит строку использования в stdout, оставляет stderr пустым и завершается с кодом `0`

#### Scenario: Запрет --help и --version внутри подкоманды hook или с лишними флагами
- **WHEN** бинарь вызывается с `hook --client agy --help`, `configure --json --help`, `run-check --extra --help`, `init --profile wrap-freeze --help` или `inspect --json --help`
- **THEN** для `hook` возвращается fail-closed отказ в протоколе `agy`, для `--json --help` — JSON-ошибка в stdout с пустым stderr и кодом `2`, а для остальных — ошибка в stderr с кодом `2`

### Requirement: Строгий fail-closed разбор CLI-аргументов
CLI MUST принимать только `hook`, `check-diff`, `check-commit-msg <file>`, `inspect`, `init` (`--profile`, `--forge`, `--clients`, `--codeowners`, `--merge-governance`, `--perimeter`, `--proof-of-done`), `configure` (`--global`, `--perimeter`, `--proof-of-done`, `--sync`, `--json`), `run-check` (без позиционных аргументов), `doctor`, `verify`, `upgrade` и `self-update`, отклоняя лишние/дублирующиеся флаги, `--` и не-UTF-8; хинт `--client` отключён вне `hook`.

#### Scenario: Невалидный флаг при однозначно указанном клиенте agy
- **WHEN** бинарь вызывается с `hook --client agy --unknown-flag`, дублирующимся `--client`/`--scope` либо невалидным `--scope`
- **THEN** процесс завершается в протоколе `agy` с кодом `0`, пустым stderr и однострочным JSON `{"decision":"deny","reason":"..."}` в stdout

#### Scenario: Отсутствующий, неизвестный или противоречивый клиент
- **WHEN** бинарь вызывается без аргументов, с неподдерживаемым `--client` или с конфликтующими флагами `--client`
- **THEN** процесс выводит причину в stderr, оставляет stdout пустым и завершается с кодом `2`

#### Scenario: Защита от fail-open подстановки --client agy в check-diff и check-commit-msg
- **WHEN** бинарь вызывается с `--client agy` в любой из 10 не-`hook` подкоманд (`check-diff`, `check-commit-msg`, `inspect`, `init`, `configure`, `run-check`, `doctor`, `verify`, `upgrade`, `self-update`) либо с `run-check ./custom.sh`
- **THEN** хинт клиента не активируется, ошибка выводится без протокола `agy` (в stderr либо JSON-ошибкой в stdout для `--json`), и процесс завершается с кодом `2`

#### Scenario: Не-UTF-8 аргумент командной строки
- **WHEN** среди аргументов командной строки присутствует не-UTF-8 последовательность байт
- **THEN** процесс отказывает fail-closed в протоколе распознанного клиента (вне 10 не-`hook` подкоманд) либо с кодом `2`
