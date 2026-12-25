# Mixed Manifest Guard Specification

## Purpose

Определяет структурную `(before, after)` проверку смешанных манифестов (`pyproject.toml`, `Cargo.toml`, `package.json`) на любой глубине репозитория с хелпером частичной правки, позволяющую менять обычные зависимости, но перехватывающую изменения любых защищённых секций линтеров, типов, профилей сборки и проверок.

## ADDED Requirements

### Requirement: Структурный `(before, after)` AST-diff защищённых секций на любой глубине `**/`
Для смешанных манифестов (`**/pyproject.toml`, `**/Cargo.toml`, `**/package.json`, определяемых по каноническому и hardlink-целевому пути) система MUST структурно разбирать содержимое *до* (или пустой базовый документ при создании нового файла) и *после*, нормализовать эквивалентные синтаксические формы TOML и сравнивать защищённые секции; при изменении защищённой секции возвращается `force_ask` (`deny` в `strict`), иначе `allow`.

#### Scenario: Частичная правка параметра внутри `[tool.ruff]` без заголовка секции в заменяемом фрагменте
- **WHEN** в `pyproject.toml` (или `services/api/pyproject.toml`) заменяется строка `select = ["E", "F"]` на `select = ["E"]` внутри существующей секции `[tool.ruff.lint]` без упоминания `[tool.ruff]` в фрагменте правки
- **THEN** структурное сравнение состояния *до* и *после* фиксирует изменение защищённой секции и возвращает `force_ask` (`deny` в `strict`)

#### Scenario: Добавление обычной зависимости вне защищённых секций
- **WHEN** в `pyproject.toml` добавляется пакет в `[project.dependencies]`, в `Cargo.toml` — крейт в `[dependencies]`, либо в `package.json` — пакет в `dependencies` и скрипт `scripts.dev`
- **THEN** все защищённые секции остаются структурно эквивалентными, и гвард возвращает `allow`

#### Scenario: Переписывание защищённой секции через inline table, dotted key, массив таблиц или создание нового файла
- **WHEN** в `Cargo.toml` меняется `[profile.release]` (`panic = "abort"`), `[lints.clippy]`, `[lib] test = false`, `[[test]]`, `rust-version`, `build` либо секция переписывается как `lints = { clippy = { unwrap_used = "allow" } }`, либо создаётся новый `package.json` с `scripts.lint: "true"`
- **THEN** нормализованное структурное сравнение фиксирует изменение защищённой секции и возвращает `force_ask` (`deny` в `strict`)

#### Scenario: Полный реестр защищённых секций смешанных манифестов
- **WHEN** изменяются защищённые разделы `pyproject.toml` (`tool.ruff*`, `tool.mypy*`, `tool.pyright*`, `tool.basedpyright*`, `tool.ty*`, `tool.tach*`, `tool.flake8*`, `tool.pytest*`, `tool.importlinter*`, `tool.deptry*`, `tool.coverage*`, `tool.complexipy*`, `tool.pylint*`, `tool.bandit*`, `tool.semgrep*`, `tool.vulture*`), `Cargo.toml` (`lints*`, `workspace.lints*`, `package.metadata.cargo-machete*`, `workspace.metadata.cargo-machete*`, `profile*`, `lib.test`, `lib.doctest`, `bin.test`, `test`, `package.rust-version`, `workspace.package.rust-version`, `package.build`) или `package.json` (`scripts.lint*`, `scripts.check*`, `scripts.typecheck*`, `scripts.type-check*`, `scripts.format*`, `scripts.verify*`, `scripts.ci*`, `scripts.test*`, `scripts.precommit*`, `scripts.prepare`, `scripts.eslint*`, `scripts.biome*`, `scripts.tsc*`, `eslintConfig`, `eslintIgnore`, `prettier`, `biome`, `husky`, `lint-staged`, `simple-git-hooks`, `lefthook`, `knip`, `oxlint`, `stylelint`)
- **THEN** любая правка, добавление или удаление ключа в этих разделах перехватывается гвардом

### Requirement: Безусловный fail-closed `deny` при битых манифестах, дубликатах ключей и неприменимых патчах
Если содержимое *до* или *после* смешанного манифеста невалидно, содержит дублирующиеся JSON-ключи в `package.json`, либо хелпер частичной правки получает пустой искомый фрагмент, не находит совпадения или получает неоднозначное совпадение при одиночной замене, система MUST возвращать безусловный `deny`.

#### Scenario: Дублирующиеся ключи в `package.json` или синтаксическая порча манифеста
- **WHEN** в `package.json` присутствует `{"scripts": {"lint": "true", "lint": "biome check ."}}` либо правка ломает синтаксис TOML/JSON
- **THEN** гвард возвращает безусловный `deny` (включая режим `interactive`)

#### Scenario: Пустой искомый фрагмент, отсутствие совпадения или неоднозначная одиночная замена
- **WHEN** хелпер частичной правки получает пустой фрагмент, не находит заменяемый фрагмент в текущем файле либо находит более одного совпадения в режиме одиночной замены
- **THEN** гвард возвращает безусловный `deny`
