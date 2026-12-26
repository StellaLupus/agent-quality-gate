# Hook CLI Protocol Specification

## Purpose

Определяет fail-closed CLI-точку входа `quality-guard`, разбор и валидацию аргументов, ограниченное чтение stdin и строгие протоколы вывода вердиктов для клиентов Antigravity (`agy`), Claude Code (`claude`) и OpenCode (`opencode`).

## Requirements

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

### Requirement: Ограниченное чтение и базовая валидация stdin
При обработке `hook` CLI MUST читать stdin с верхним лимитом 16 MiB (16 777 216 байт) и fail-closed отклонять пустой/пробельный ввод, превышение лимита, невалидный UTF-8 и ввод, не имеющий формы JSON-объекта, а также отклонять валидный по форме ввод до реализации правил движка политик.

#### Scenario: Пустой или пробельный stdin
- **WHEN** в `quality-guard hook --client <client>` передаётся пустой stdin или только пробельные символы
- **THEN** процесс возвращает fail-closed отказ в протоколе указанного клиента с непустой причиной

#### Scenario: Превышение лимита размера stdin
- **WHEN** объём данных на stdin превышает 16 MiB (16 777 216 байт)
- **THEN** чтение обрывается и процесс возвращает fail-closed отказ с указанием превышения максимального размера

#### Scenario: Невалидный UTF-8 или не-объект JSON на stdin
- **WHEN** в stdin передаются невалидные UTF-8 байты, обрезанный JSON или JSON-массив `[]`
- **THEN** процесс возвращает fail-closed отказ в протоколе указанного клиента

### Requirement: Протокол вывода для Google Antigravity (agy)
Для клиента `agy` CLI MUST завершаться с кодом выхода `0`, оставлять stderr пустым и выводить в stdout ровно одну JSON-строку с завершающим `\n` и корректным экранированием строк (`{"decision":"allow"}` либо `{"decision":"<ask|force_ask|deny>","reason":"..."}`).

#### Scenario: Отказ в протоколе agy
- **WHEN** `quality-guard hook --client agy` формирует вердикт `deny`
- **THEN** процесс завершается с кодом `0`, stderr пуст, а stdout содержит ровно одну валидную JSON-строку `{"decision":"deny","reason":"..."}` с `\n` в конце

#### Scenario: Экранирование спецсимволов в причине для agy
- **WHEN** текст причины содержит кавычки, обратные слэши, переводы строк, табуляции или управляющие символы (`0x00..=0x1f`)
- **THEN** форматирование экранирует их по стандарту JSON, сохраняя однострочный формат вывода

### Requirement: Протоколы вывода для Claude Code (claude) и OpenCode (opencode)
Для клиента `claude` отклоняющий вердикт MUST завершаться с кодом выхода `2`, пустым stdout и непустой причиной в stderr; для клиента `opencode` отклоняющий вердикт MUST завершаться с кодом выхода `1`, пустым stdout и непустой причиной в stderr.

#### Scenario: Fail-closed отказ для claude
- **WHEN** `quality-guard hook --client claude` получает битый, пустой или неподдержанный ввод
- **THEN** процесс оставляет stdout пустым, выводит причину в stderr и завершается с кодом `2`

#### Scenario: Fail-closed отказ для opencode
- **WHEN** `quality-guard hook --client opencode` получает битый, пустой или неподдержанный ввод
- **THEN** процесс оставляет stdout пустым, выводит причину в stderr и завершается с кодом `1`

### Requirement: Строго оффлайн-выполнение хуков
CLI MUST выполнять подкоманду `hook` строго оффлайн и детерминированно, не совершая никаких сетевых запросов, загрузок бинарей или обращений к внешним сервисам.

#### Scenario: Выполнение hook без сетевого доступа
- **WHEN** `quality-guard hook --client <agy|claude|opencode>` запускается в полностью изолированной от сети среде
- **THEN** процесс завершает оценку и выдаёт вердикт в протоколе клиента без сетевых обращений и без ожидания внешних ресурсов
