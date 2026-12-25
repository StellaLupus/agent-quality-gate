# Protected Targets Hardening Specification

## Purpose

Определяет расширенные правила защиты рецептов `justfile`, Python-скриптов и тестов архитектурных гейтов, спецификаций `openspec/`, секции `[tool.vulture]` в `pyproject.toml` и правил игнорирования секретов в `.gitignore` от ослабления AI-агентами.

## ADDED Requirements

### Requirement: Защита проверочных рецептов в justfile как смешанного манифеста
Система MUST обрабатывать `justfile` и `Justfile` как смешанный манифест: изменение, удаление или переименование рецептов `lint`, `linter`, `check`, `ci`, `verify` MUST блокироваться (`force_ask` в `interactive` с деградацией по клиенту, `deny` в `strict`/CI), тогда как правка прочих рецептов вне защищённого списка SHALL оставаться разрешённой (`allow`).

#### Scenario: Попытка ослабить рецепт linter в justfile без заголовка в фрагменте правки
- **WHEN** агент редактирует тело рецепта `linter:` в `justfile` (например, удаляет шаг проверки) в режиме `strict` или CI
- **THEN** система отклоняет правку вердиктом `deny` с непустой причиной, указывающей на защищённый рецепт `justfile`

#### Scenario: Редактирование обычного рецепта в justfile
- **WHEN** агент добавляет или меняет вспомогательный рецепт `dev:` в `justfile`, не затрагивая рецепты `lint`, `linter`, `check`, `ci`, `verify`
- **THEN** система возвращает вердикт `allow`

#### Scenario: Некорректный или нечитаемый синтаксис justfile (fail-closed)
- **WHEN** при анализе правки `justfile` содержимое файла не может быть однозначно разобрано на рецепты
- **THEN** система отказывает в режиме fail-closed (`deny` в `strict`/CI, `force_ask` с деградацией в `interactive`) и никогда не возвращает `allow`

### Requirement: Защита Python-скриптов проверок, архитектурных тестов и спецификаций OpenSpec
Система MUST включать `scripts/check*.py`, `tests/test_architecture*.py`, `openspec/specs/**`, `openspec/config.yaml`, `openspec/config.yml` и `openspec/schemas/**` в базовый список защищённых глобов и применять к ним те же правила (`force_ask` в `interactive` с деградацией по клиенту, `deny` в `strict`/CI), включая защиту от symlink и hardlink обходов.

#### Scenario: Попытка ослабить scripts/check_structure.py или tests/test_architecture_hygiene.py
- **WHEN** агент пытается отредактировать или удалить `scripts/check_structure.py` либо `tests/test_architecture_hygiene.py` в режиме `strict` или при `check-diff --base`
- **THEN** система возвращает вердикт `deny` с указанием сработавшего защищённого глоба

#### Scenario: Попытка изменить замороженную спецификацию openspec/specs/
- **WHEN** агент редактирует файл внутри `openspec/specs/**` или `openspec/config.yaml` через прямой путь, symlink или hardlink
- **THEN** система блокирует операцию (`force_ask` → деградация по клиенту в `interactive`, `deny` в `strict`/CI; для `opencode` всегда `deny` с кодом выхода `1`)

### Requirement: Защита секции [tool.vulture] в pyproject.toml и секрет-паттернов в .gitignore
Система MUST защищать секции `[tool.vulture*]` в `pyproject.toml` наравне с остальными секциями линтеров и MUST блокировать удаление или комментирование существующих паттернов игнорирования секретов (`.env*`, `**/local.yaml`, `*.pem`, `*.key`) в `.gitignore`.

#### Scenario: Попытка отключить проверку мёртвого кода в pyproject.toml
- **WHEN** агент изменяет параметры внутри `[tool.vulture]` в `pyproject.toml` в режиме `strict`
- **THEN** система возвращает вердикт `deny` с указанием защищённой секции `[tool.vulture]`

#### Scenario: Попытка убрать .env* или local.yaml из .gitignore
- **WHEN** агент удаляет или закомментирует существующую строку `.env*` или `**/local.yaml` в `.gitignore`
- **THEN** система блокирует правку (`force_ask` с деградацией по клиенту в `interactive`, `deny` в `strict`/CI), тогда как добавление новых паттернов игнорирования в `.gitignore` возвращает `allow`
