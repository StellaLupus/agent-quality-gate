# Structural Hygiene Pack Specification

## Purpose

Определяет опциональный строгий профиль структурной гигиены `canon-strict` для Python Language Pack (и задел под diff-метрики), предотвращающий структурное раздувание кода AI-агентами через двойной контур проверок в линтере и `pytest`.

## ADDED Requirements

### Requirement: Опциональный профиль canon-strict в Python Language Pack
Шаблон Python Language Pack SHALL предоставлять опциональный профиль `canon-strict` поверх `greenfield-strict`, который через единый `setup.cfg` подключает проверку слоёв гексагона (`import-linter`), AST-проверку структуры (`scripts/check_structure.py`) и запрет `print()` в `src/`.

#### Scenario: Репозиторий с нарушением лимитов структуры при профиле canon-strict
- **WHEN** в проекте с профилем `canon-strict` появляется файл длиннее 200 SLOC, класс с более чем 9 не-dataclass атрибутами, блок `try` с более чем 2 ветками `except`, наследование от `Generic[...]`, одноразовая константа/`re.compile` в корне или вызов `print()` в `src/`
- **THEN** `./scripts/check.sh` завершается с ненулевым кодом и выводит точный путь, номер строки и нарушенное правило

#### Scenario: Чистый гексагональный проект проходит профиль canon-strict
- **WHEN** все файлы `src/` соблюдают лимиты `[structure]` и контракты `import-linter`
- **THEN** `./scripts/check.sh` завершается с кодом выхода `0`

### Requirement: Двойное дублирование структурных инвариантов в pytest
Профиль `canon-strict` MUST включать шаблон защищённого архитектурного теста `tests/test_architecture_hygiene.py`, который повторно исполняет проверки `scripts/check_structure.py` внутри `pytest`, чтобы запуск одних только тестов без полного линтера не позволял пропустить деградацию структуры.

#### Scenario: Запуск pytest без полного scripts/check.sh при нарушении структуры
- **WHEN** разработчик или агент запускает только `pytest` после добавления запрещённого `print()` или превышения лимита SLOC в `src/`
- **THEN** `tests/test_architecture_hygiene.py` завершается с ошибкой и перечисляет найденные нарушения

#### Scenario: Защита самого архитектурного теста и AST-скрипта от ослабления
- **WHEN** агент пытается отредактировать `scripts/check_structure.py` или `tests/test_architecture_hygiene.py` в режиме `strict`
- **THEN** `quality-guard` блокирует изменение вердиктом `deny`
