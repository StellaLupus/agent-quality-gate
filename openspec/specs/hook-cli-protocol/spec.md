# Hook CLI Protocol Specification

## Purpose

Определяет fail-closed CLI-точку входа `quality-guard`, разбор и валидацию аргументов, ограниченное чтение stdin и строгие протоколы вывода вердиктов для клиентов Antigravity (`agy`), Claude Code (`claude`) и OpenCode (`opencode`).

## Requirements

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

### Requirement: Ограниченное чтение и базовая валидация stdin
При обработке `hook` CLI MUST читать stdin с верхним лимитом `16 MiB` (`16 777 216` байт), разбирать UTF-8 JSON-объект строго без дублирующихся ключей на любом уровне вложенности, передавать валидный объект события в адаптер выбранного клиента (`--scope repo` по умолчанию или `--scope global`) и fail-closed отклонять пустой/пробельный ввод, превышение лимита, невалидный UTF-8, не-объект JSON, дубликаты ключей и пустой/неизвестный конверт события (`{}`).

#### Scenario: Пустой или пробельный stdin
- **WHEN** в `quality-guard hook --client <client>` передаётся пустой stdin или только пробельные символы
- **THEN** процесс возвращает fail-closed отказ в протоколе указанного клиента с непустой причиной

#### Scenario: Превышение лимита размера stdin
- **WHEN** объём данных на stdin превышает `16 MiB` (`16 777 216` байт)
- **THEN** чтение обрывается и процесс возвращает fail-closed отказ с указанием превышения максимального размера

#### Scenario: Невалидный UTF-8 или не-объект JSON на stdin
- **WHEN** в stdin передаются невалидные UTF-8 байты, обрезанный JSON или JSON-массив `[]`
- **THEN** процесс возвращает fail-closed отказ в протоколе указанного клиента

#### Scenario: Дублирующиеся ключи JSON или пустой объект события
- **WHEN** в stdin передаётся пустой объект `{}` без полей события/инструмента либо JSON-объект с дублирующимися ключами (например, двумя полями `tool_name` или `Path`)
- **THEN** процесс возвращает fail-closed отказ в протоколе указанного клиента

### Requirement: Протокол вывода для Google Antigravity (agy)
Для клиента `agy` CLI MUST всегда завершаться с кодом выхода `0`, оставлять stderr пустым и выводить в stdout ровно одну JSON-строку с завершающим `\n` и экранированием спецсимволов: для `PreToolUse` (и любых ошибок разбора/валидации/паники) — `{"decision":"allow"}` либо `{"decision":"<ask|force_ask|deny>","reason":"..."}`, для `PostToolUse` — `{}`, для `Stop` — `{}` при разрешении остановки либо `{"decision":"continue","reason":"..."}` при возврате агента в цикл.

#### Scenario: Отказ в протоколе agy
- **WHEN** `quality-guard hook --client agy` формирует вердикт `deny` на `PreToolUse` либо сталкивается с ошибкой CLI, политики, чтения stdin или паникой (вне опознанного события `Stop`, где ошибки оформляются как `continue`)
- **THEN** процесс завершается с кодом `0`, stderr пуст, а stdout содержит ровно одну валидную JSON-строку `{"decision":"deny","reason":"..."}` с `\n` в конце

#### Scenario: Экранирование спецсимволов в причине для agy
- **WHEN** текст причины в `PreToolUse` или `Stop` содержит кавычки, обратные слэши, переводы строк, табуляции или управляющие символы (`0x00..=0x1f`)
- **THEN** форматирование экранирует их по стандарту JSON, сохраняя однострочный формат вывода с `\n` в конце

#### Scenario: Ответы событий PostToolUse и Stop в протоколе agy
- **WHEN** `quality-guard hook --client agy` успешно обрабатывает валидный `PostToolUse` либо событие `Stop` (с разрешением остановки или с требованием продолжить работу)
- **THEN** процесс завершается с кодом `0` и пустым stderr, выводя `{}\n` для `PostToolUse` и разрешённого `Stop` либо `{"decision":"continue","reason":"..."}\n` при блокировке остановки

### Requirement: Протоколы вывода для Claude Code (claude) и OpenCode (opencode)
Для `claude` разрешающий исход всех событий MUST давать код `0` и пустые stdout/stderr (без `permissionDecision: "allow"`), вердикт `ask` в `PreToolUse` MUST давать код `0`, пустой stderr и JSON `hookSpecificOutput` (`permissionDecision: "ask"`, `permissionDecisionReason`) в stdout, а любой `deny`, блокировка или ошибка — код `2`, пустой stdout и причину в stderr; для `opencode` `allow` MUST давать код `0` и пустые потоки, а `deny`/ошибка — код `1` и причину в stderr.

#### Scenario: Fail-closed отказ для claude
- **WHEN** `quality-guard hook --client claude` формирует отклоняющий вердикт в `PreToolUse`, `ConfigChange`, `Stop`, `TaskCompleted` либо получает битый, пустой или неподдержанный ввод
- **THEN** процесс оставляет stdout пустым, выводит непустую причину в stderr и завершается с кодом `2`

#### Scenario: Fail-closed отказ для opencode
- **WHEN** `quality-guard hook --client opencode` формирует отклоняющий (в том числе деградированный из `ask`/`force_ask`) вердикт либо получает битый, пустой или неподдержанный ввод
- **THEN** процесс оставляет stdout пустым, выводит непустую причину в stderr и завершается с кодом `1`

#### Scenario: Разрешение и запрос подтверждения ask для claude без авто-одобрения
- **WHEN** `quality-guard hook --client claude` обрабатывает `PreToolUse` и выносит вердикт `allow` либо интерактивный вердикт `ask` (включая деградацию из `force_ask`)
- **THEN** при `allow` процесс завершается с кодом `0` и полностью пустыми stdout и stderr (не обходя собственные правила разрешений пользователя в Claude Code), а при `ask` — с кодом `0`, пустым stderr и однострочным JSON `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"..."}}` в stdout

#### Scenario: Разрешение безопасного вызова инструмента для opencode
- **WHEN** `quality-guard hook --client opencode` обрабатывает валидный вызов `tool.execute.before`, не нарушающий правил политики
- **THEN** процесс завершается с кодом `0` и пустыми stdout и stderr

### Requirement: Строго оффлайн-выполнение хуков
CLI MUST выполнять подкоманду `hook` строго оффлайн и детерминированно, не совершая никаких сетевых запросов, загрузок бинарей или обращений к внешним сервисам.

#### Scenario: Выполнение hook без сетевого доступа
- **WHEN** `quality-guard hook --client <agy|claude|opencode>` запускается в полностью изолированной от сети среде
- **THEN** процесс завершает оценку и выдаёт вердикт в протоколе клиента без сетевых обращений и без ожидания внешних ресурсов
