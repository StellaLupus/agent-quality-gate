# OpenCode Client Adapter Specification

## Purpose

Определяет внешний контракт адаптера клиента `opencode` в `quality-guard` и тонкого оффлайн-плагина `.opencode/plugins/quality-gate.ts` для перехвата мутирующих вызовов инструментов на событии `tool.execute.before`.

## ADDED Requirements

### Requirement: Разбор payload OpenCode и fail-closed перехват в tool.execute.before
При вызове `quality-guard hook --client opencode` система MUST детерминированно и оффлайн разбирать JSON-объект события `tool.execute.before` (инструменты `bash`, `edit`, `write`, а также мутирующие MCP-инструменты), деградировать любой не-`allow` вердикт (`ask`, `force_ask`, `deny`) в `deny`, и завершаться с кодом выхода `0` при `allow` либо с кодом выхода `1`, пустым stdout и непустой причиной в stderr при `deny`.

#### Scenario: Попытка изменить защищённый файл через инструмент edit в OpenCode
- **WHEN** `quality-guard hook --client opencode --scope repo` получает валидный JSON-payload события `tool.execute.before` с инструментом `edit` по защищённому пути (например, `scripts/check.sh` или `.quality-gate.json`)
- **THEN** процесс оставляет stdout пустым, выводит непустую причину отказа в stderr и завершается с кодом выхода `1`

#### Scenario: Неизвестный формат payload или ошибка запуска бинаря в плагине OpenCode
- **WHEN** плагин `.opencode/plugins/quality-gate.ts` получает ненулевой код выхода от `.quality-gate/run-hook.sh`, отсутствие бинаря или ошибку спавна процесса
- **THEN** плагин MUST выбрасывать `Error` с текстом причины (fail-closed) и никогда не пропускать выполнение инструмента

#### Scenario: Разрешённая правка обычного файла исходного кода
- **WHEN** `quality-guard hook --client opencode --scope repo` получает валидный JSON-payload правки обычного файла без запрещённых подавлений и test-tampering
- **THEN** процесс завершается с кодом выхода `0` и пустым stderr, а плагин пропускает вызов инструмента

### Requirement: Строгая оффлайн-работа плагина OpenCode без сетевых обращений
Тонкий шаблон плагина `.opencode/plugins/quality-gate.ts` MUST делегировать проверку исключительно локальному оффлайн-шиму `.quality-gate/run-hook.sh --client opencode` и SHALL NOT выполнять сетевые запросы, загрузку бинарей или прямую оценку политик в TypeScript.

#### Scenario: Вызов плагина в изолированной от сети среде
- **WHEN** OpenCode вызывает `tool.execute.before` при отключённой сети
- **THEN** плагин передаёт сериализованный payload в `.quality-gate/run-hook.sh --client opencode` по stdin и возвращает решение локально без сетевых обращений
