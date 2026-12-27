# Hook CLI Protocol Specification Delta

## MODIFIED Requirements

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
