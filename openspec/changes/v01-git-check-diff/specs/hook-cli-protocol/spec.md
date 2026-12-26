# Hook CLI Protocol Specification Delta

## MODIFIED Requirements

### Requirement: Информационные флаги версии и справки
CLI SHALL поддерживать одиночные флаги `--version` / `-V` (вывод `quality-guard <version>`) и `--help` / `-h`, а также точные двухаргументные вызовы `check-diff --help` / `-h` и `check-commit-msg --help` / `-h` с выводом строки использования в stdout, пустым stderr, явным сбросом буфера и кодом выхода `0`.

#### Scenario: Запрос версии бинаря
- **WHEN** бинарь вызывается с единственным аргументом `--version` или `-V`
- **THEN** процесс выводит строку `quality-guard <version>` в stdout и завершается с кодом `0`

#### Scenario: Запрос краткой справки
- **WHEN** бинарь вызывается с единственным аргументом `--help` / `-h` либо ровно с двумя аргументами `check-diff --help` / `check-diff -h` / `check-commit-msg --help` / `check-commit-msg -h`
- **THEN** процесс выводит строку использования в stdout, оставляет stderr пустым и завершается с кодом `0`

#### Scenario: Запрет --help и --version внутри подкоманды hook или с лишними флагами
- **WHEN** бинарь вызывается с `hook --client agy --help`, `hook --client agy --version` или `check-diff --client agy --help`
- **THEN** для `hook` возвращается fail-closed отказ в протоколе клиента `agy`, а для `check-diff` — ошибка в stderr с кодом выхода `2`

### Requirement: Строгий fail-closed разбор CLI-аргументов
CLI MUST принимать только подкоманды `hook` (`--client <agy|claude|opencode>` или `--client=<value>`, опционально `--scope <global|repo>` или `--scope=<value>`), `check-diff` (взаимоисключающие `--staged` и `--base <ref>`, опционально `--format <text|json>`) и `check-commit-msg <file>`, отклоняя неизвестные команды/флаги, дубликаты, `--` и не-UTF-8 аргументы; хинт клиента отключается только при первом аргументе `check-diff` или `check-commit-msg`.

#### Scenario: Невалидный флаг при однозначно указанном клиенте agy
- **WHEN** бинарь вызывается с `hook --client agy --unknown-flag`, дублирующимся `--client agy` или `--scope`, невалидным `--scope` либо с опечаткой в вызове хука (`hooks --client agy`, `--scope repo hook --client agy`)
- **THEN** процесс завершается в протоколе `agy` с кодом выхода `0`, пустым stderr и JSON-объектом `{"decision":"deny","reason":"..."}` в stdout

#### Scenario: Отсутствующий, неизвестный или противоречивый клиент
- **WHEN** бинарь вызывается без аргументов, с `hook` на неподдерживаемом `--client` или с конфликтующими флагами `hook --client agy --client claude`
- **THEN** процесс выводит непустую причину отказа в stderr, оставляет stdout пустым и завершается с кодом `2`

#### Scenario: Защита от fail-open подстановки --client agy в check-diff и check-commit-msg
- **WHEN** бинарь вызывается как `check-diff --client agy`, `check-commit-msg --client agy msg.txt` либо `check-diff --staged --base main`
- **THEN** хинт клиента не активируется, stdout остаётся пустым, причина ошибки выводится в stderr и процесс завершается с non-zero кодом выхода `2`

#### Scenario: Не-UTF-8 аргумент командной строки
- **WHEN** среди аргументов командной строки присутствует не-UTF-8 последовательность байт
- **THEN** процесс отказывает в режиме fail-closed в протоколе распознанного клиента (если первый аргумент не `check-diff` и не `check-commit-msg`) либо через stderr с кодом выхода `2`
