# Suppression and Test-Tamper Specification

## Purpose

Определяет мультиязыковой анализ полных затронутых строк кода (с мультимножественным подсчётом добавлений) на голые/файловые подавления, security-подавления с содержательным обоснованием и test-tampering маркеры, защищая Уровень 1 от ослабления через проектные исключения.

## Requirements

### Requirement: Безусловный запрет голых и файловых inline-подавлений (Уровень 1)
Система MUST сравнивать мультимножество канонизированных голых и файловых подавлений в состоянии файла *до* и *после* правки (пропуская чистую прозу/данные/lock-файлы и бинарные блобы) и MUST возвращать безусловный `deny` при любом приросте числа таких директив независимо от `.quality-gate.json`, не блокируя переформатирование существующих строк.

#### Scenario: Добавление голого или файлового подавления (включая split-token правку и дубликат)
- **WHEN** после применения правки в файле исходного кода вырастает кратность любой из директив `# noqa`, `# ruff: noqa`, `# ruff: noqa: ALL`, `# noqa: ALL`, `# flake8: noqa`, `# type: ignore`, `# pyright: ignore`, `# pyright: off`, `# mypy: ignore-errors`, `# mypy: disable-error-code`, `# fmt: off`, `# fmt: skip`, `# pylint: disable=all`, `# pragma: no cover`, `@ts-ignore`, `@ts-nocheck`, `@ts-expect-error`, `eslint-disable`/`eslint-disable-next-line`/`eslint-disable-line` без правила, `biome-ignore`/`biome-ignore-all`/`biome-ignore-start` без правила, `oxlint-disable`, `prettier-ignore`, `istanbul|c8|v8 ignore`, `//nolint`, `// nolint`, `//nolint:all`, `//lint:ignore`, `#[allow(warnings)]`, `#![allow(warnings)]`, `#[expect(warnings)]`, `#![expect(warnings)]`, `#[allow(clippy::all|pedantic|restriction|nursery)]`, `#![allow(clippy::all)]`, `#[allow(unsafe_code)]`, `#![allow(unsafe_code)]`, `#[expect(unsafe_code)]`, `#[cfg_attr(..., allow(...))]`, `#[cfg_attr(..., expect(...))]` или `#[rustfmt::skip]` — в том числе собранное за 2 частичные правки (`# noq` → `# noqa`) или добавленное повторно рядом с существующей копией
- **THEN** гвард возвращает безусловный `deny`

#### Scenario: Удаление существующего подавления или нетронутая контекстная строка
- **WHEN** правка удаляет старое `# noqa`, меняет только отступ, код или поясняющий текст вокруг существующего `# type: ignore` / `prettier-ignore` при `ruff format`/`prettier`, либо добавляет пример `` `# noqa` `` в файл чистой прозы/данных/lock (`md`, `markdown`, `rst`, `adoc`, `txt`, `json`, `jsonc`, `json5`, `csv`, `tsv`, `svg`, `lock`, `pnpm-lock.yaml`, `go.sum`, даже со стартовым `#!`)
- **THEN** гвард подавлений возвращает `allow`

### Requirement: Контроль security-подавлений с содержательным обоснованием (Уровень 1)
Система MUST сравнивать мультимножество канонизированных security-подавлений *до* и *после* правки: при приросте необоснованных security-подавлений (или удалении обоснования `justification:`/`reason:` `>= 8` алфавитно-цифровых символов) возвращать безусловный `deny`, а при приросте обоснованных — `allow` в `interactive` `PreToolUse` (без `force_ask`), `deny` в `strict` и всегда `exit 3` (`protected_changes`) в `check-diff`.

#### Scenario: Security-подавление без причины или с фиктивной заглушкой
- **WHEN** в файле исходного кода добавляется `# noqa: S603`, `# nosec`, `nosemgrep`, `//nolint:gosec`, `biome-ignore lint/security`, `eslint-disable-next-line security/detect-eval` или `gitleaks:allow` без содержательного обоснования (либо с `# reason: ok`), либо у существующего маркера стирается обоснование
- **THEN** гвард возвращает безусловный `deny` (и `exit 2` в `check-diff`)

#### Scenario: Security-подавление с содержательным обоснованием в комментарии
- **WHEN** в файле исходного кода вырастает число обоснованных маркеров вроде `# nosec # justification: constant verified template path` и проверяется через `PreToolUse` (`agy`, `claude`, `opencode`) в `interactive`, в `strict` и через `check-diff --base`
- **THEN** в `interactive` `PreToolUse` все три клиента возвращают `allow` (без `force_ask`), в `strict` `PreToolUse` возвращается `deny`, а в `check-diff` всегда возвращается `exit 3` (`protected_changes`)

#### Scenario: Переформатирование существующего обоснованного security-подавления
- **WHEN** переформатируется строка с уже существовавшим обоснованным `# nosec # reason: verified template` без увеличения числа таких маркеров в файле
- **THEN** гвард возвращает `allow`

### Requirement: Безусловный запрет новых маркеров test-tampering
Система MUST сравнивать мультимножество маркеров пропуска, отключения или фокусировки тестов *до* и *после* правки с учётом языка файла (маскируя однострочные и закрытые многострочные строковые литералы и комментарии с сохранением fail-closed на незакрытых разделителях, и пропуская чистую прозу/данные/lock) и MUST возвращать `deny` при любом приросте маркеров.

#### Scenario: Добавление маркера пропуска или фокусировки теста
- **WHEN** вне закрытых литеральных сегментов строк и комментариев (включая исполняемые выражения интерполяции `${...}` / `{...}` внутри шаблонных и `f`-строк, а также текст после незакрытого до конца файла строкового/комментарного разделителя) вырастает число маркеров `@pytest.mark.skip`, `@pytest.mark.skipif`, `@pytest.mark.xfail`, `pytest.xfail`, `pytest.skip`, `unittest.skip*`, `unittest.expectedFailure`, `self.skipTest`, `test.skip`, `it.skip`, `describe.skip`, `xit(`, `xtest(`, `xdescribe(`, `test.only`, `it.only`, `describe.only`, `fit(`, `fdescribe(`, `test.todo`, `it.todo`, `test.fixme`, `t.skip(`, `this.skip(`, `t.Skip*`, `b.Skip`, `#[ignore]` / `#[ignore = "..."]`, `#[cfg_attr(test, ignore)]`, `#[cfg(not(test))]`, `#[cfg(any())]`, `@Disabled`, `@Ignore`, `@Test(enabled = false)` или `[Fact(Skip =` / `[Theory(Skip =`
- **THEN** гвард возвращает `deny` с указанием правила test-tampering (не затрагивая обычные идентификаторы вроде `profit`/`benefit` и не теряя `#[ignore]` в `Generic`-файлах)

#### Scenario: Удаление существующего `#[ignore]`
- **WHEN** правка удаляет `#[ignore]`, меняет его отступ через `cargo fmt`, либо маркеры `"test.skip(...)"`, `"""@pytest.mark.skip"""`, `r#"#[ignore]"#` встречаются внутри закрытых однострочных или многострочных строковых литералов, комментариев или `.md`/`.json`/`.lock`
- **THEN** гвард возвращает `allow`

### Requirement: Строгие границы проектных исключений и формата `allowed_suppressions`
Настройки `protect.ignore_suppression_paths` (по каноническому пути без симлинк-предков, `..` и абсолютных путей), `protect.allowed_suppressions` (формат `"<tool>:<rule>"`, без пустых строк, wildcards и security-правил) и бюджет `protect.max_new_suppressions` MUST применяться только к точечным не-security подавлениям с кодом правила — к суммарному приросту неразрешённых пар `(tool, rule)` в файле и по всему диффу.

#### Scenario: Точечное исключение для сгенерированного файла и мульти-кодовая директива
- **WHEN** `max_new_suppressions = 0`, `ignore_suppression_paths = ["**/*.pb.go"]`, `allowed_suppressions = ["ruff:E501"]`
- **THEN** `//nolint:errcheck` в каноническом `api/v1/service.pb.go`, `# noqa: E501` и сокращение `# noqa: F401, E501` → `# noqa: F401` разрешаются (`allow`), `//nolint:errcheck` через symlink `fake.pb.go → src/handler.go`, расширение `# noqa: E501` → `# noqa: E501, F401` и распределение неразрешённых пар `(tool, rule)` сверх суммарного `max_new_suppressions` отклоняются (`deny`), а голое `//nolint` или `//nolint:gosec` без причины в `api/v1/service.pb.go` всё равно отклоняются (`deny`)
