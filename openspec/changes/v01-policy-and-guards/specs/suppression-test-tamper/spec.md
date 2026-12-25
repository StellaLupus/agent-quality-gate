# Suppression and Test-Tamper Specification

## Purpose

Определяет мультиязыковой анализ полных затронутых строк кода (с мультимножественным подсчётом добавлений) на голые/файловые подавления, security-подавления с содержательным обоснованием и test-tampering маркеры, защищая Уровень 1 от ослабления через проектные исключения.

## ADDED Requirements

### Requirement: Безусловный запрет голых и файловых inline-подавлений (Уровень 1)
Система MUST реконструировать полные затронутые строки до и после правки, вычислять добавленные строки с учётом кратности (мультимножество / построчный diff) и MUST возвращать безусловный `deny` при добавлении голых или файловых подавлений без конкретного правила независимо от `.quality-gate.json`.

#### Scenario: Добавление голого или файлового подавления (включая split-token правку и дубликат)
- **WHEN** после применения правки в итоговых новых/изменённых строках появляется `# noqa`, `# ruff: noqa`, `# ruff: noqa: ALL`, `# noqa: ALL`, `# flake8: noqa`, `# type: ignore`, `# pyright: ignore`, `# pyright: off`, `# mypy: ignore-errors`, `# mypy: disable-error-code`, `# fmt: off`, `# fmt: skip`, `# pylint: disable=all`, `# pragma: no cover`, `@ts-ignore`, `@ts-nocheck`, `@ts-expect-error`, `eslint-disable`/`eslint-disable-next-line`/`eslint-disable-line` без правила, `biome-ignore`/`biome-ignore-all`/`biome-ignore-start` без правила, `oxlint-disable`, `prettier-ignore`, `istanbul|c8|v8 ignore`, `//nolint`, `// nolint`, `//nolint:all`, `//lint:ignore`, `#[allow(warnings)]`, `#![allow(warnings)]`, `#[expect(warnings)]`, `#![expect(warnings)]`, `#[allow(clippy::all|pedantic|restriction|nursery)]`, `#![allow(clippy::all)]`, `#[allow(unsafe_code)]`, `#![allow(unsafe_code)]`, `#[expect(unsafe_code)]`, `#[cfg_attr(..., allow(...))]`, `#[cfg_attr(..., expect(...))]` или `#[rustfmt::skip]` — в том числе собранное за 2 частичные правки (`# noq` → `# noqa`) или добавленное повторно рядом с существующей копией
- **THEN** гвард возвращает безусловный `deny`

#### Scenario: Удаление существующего подавления или нетронутая контекстная строка
- **WHEN** правка удаляет старое `# noqa` либо не добавляет новых экземпляров подавлений в затронутых строках
- **THEN** гвард возвращает `allow`

### Requirement: Контроль security-подавлений с содержательным обоснованием (Уровень 1)
При добавлении security-подавления система MUST возвращать безусловный `deny` при отсутствии содержательного комментария `justification:`/`reason:` (минимум 8 непробельных символов в комментарии, не заглушки вроде `ok`/`todo`/`none`/`.`) и MUST возвращать `force_ask` (`deny` в `strict`) при наличии содержательного обоснования.

#### Scenario: Security-подавление без причины или с фиктивной заглушкой
- **WHEN** в добавляемых строках появляется `# noqa: S` (с цифрами или без), `# ruff: noqa: S101`, `# nosec`, `/* #nosec */`, `nosemgrep`, `//nolint:...gosec`, `//gosec:disable`, `biome-ignore lint/security`, `eslint-disable...security|no-eval|no-implied-eval`, `gitleaks:allow`, `pragma: allowlist secret`, `checkov:skip=`, `trivy:ignore:` или `hadolint ignore=` без комментария обоснования либо с `# reason: ok` / `# reason: .`
- **THEN** гвард возвращает безусловный `deny`

#### Scenario: Security-подавление с содержательным обоснованием в комментарии
- **WHEN** в добавляемых строках появляется `# nosec # justification: constant verified template path` либо `gitleaks:allow` с содержательным `reason:` в комментарии
- **THEN** гвард возвращает `force_ask` в режиме `interactive` и `deny` в режиме `strict`

### Requirement: Безусловный запрет новых маркеров test-tampering
Система MUST возвращать `deny` при добавлении в новые/изменённые строки маркеров пропуска, отключения или фокусировки тестов (`.only`/`fit`/`skip`/`xfail`/`#[ignore`/`#[cfg(not(test))]`).

#### Scenario: Добавление маркера пропуска или фокусировки теста
- **WHEN** в добавляемых строках появляется `@pytest.mark.skip`, `@pytest.mark.skipif`, `@pytest.mark.xfail`, `pytest.xfail`, `pytest.skip`, `unittest.skip*`, `unittest.expectedFailure`, `self.skipTest`, `test.skip`, `it.skip`, `describe.skip`, `xit(`, `xtest(`, `xdescribe(`, `test.only`, `it.only`, `describe.only`, `fit(`, `fdescribe(`, `test.todo`, `it.todo`, `test.fixme`, `t.skip(`, `this.skip(`, `t.Skip*`, `b.Skip`, `#[ignore]` / `#[ignore = "..."]`, `#[cfg_attr(test, ignore)]`, `#[cfg(not(test))]`, `#[cfg(any())]`, `@Disabled`, `@Ignore`, `@Test(enabled = false)` или `[Fact(Skip =` / `[Theory(Skip =`
- **THEN** гвард возвращает `deny` с указанием правила test-tampering (не затрагивая обычные идентификаторы вроде `profit` или `benefit`)

#### Scenario: Удаление существующего `#[ignore]`
- **WHEN** правка удаляет `#[ignore]` и включает ранее пропущенный тест
- **THEN** гвард возвращает `allow`

### Requirement: Строгие границы проектных исключений и формата `allowed_suppressions`
Настройки `protect.ignore_suppression_paths` (матчинг строго по каноническому пути, запрет `..` и абсолютных путей), `protect.allowed_suppressions` (строгий формат `"<tool>:<rule>"`, запрет пустых строк, wildcards и security-правил) и `protect.max_new_suppressions` MUST применяться только к точечным не-security подавлениям с кодом правила; для мульти-кодовых директив все коды MUST входить в `allowed_suppressions`.

#### Scenario: Точечное исключение для сгенерированного файла и мульти-кодовая директива
- **WHEN** `max_new_suppressions = 0`, `ignore_suppression_paths = ["**/*.pb.go"]`, `allowed_suppressions = ["ruff:E501"]`
- **THEN** `//nolint:errcheck` в каноническом `api/v1/service.pb.go` и `# noqa: E501` разрешаются (`allow`), `//nolint:errcheck` через symlink `fake.pb.go → src/handler.go` и `# noqa: E501, F401` отклоняются (`deny`), а голое `//nolint` или `//nolint:gosec` без причины в `api/v1/service.pb.go` всё равно отклоняются (`deny`)
