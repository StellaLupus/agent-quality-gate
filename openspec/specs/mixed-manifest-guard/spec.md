# Mixed Manifest Guard Specification

## Purpose

Определяет структурную `(before, after)` проверку смешанных манифестов (`pyproject.toml`, `Cargo.toml`, `package.json`) на любой глубине репозитория с хелпером частичной правки, позволяющую менять обычные зависимости, но перехватывающую изменения любых защищённых секций линтеров, типов, профилей сборки и проверок.

## Requirements

### Requirement: Структурный `(before, after)` AST-diff защищённых секций на любой глубине `**/`
Для смешанных манифестов (`**/pyproject.toml`, `**/Cargo.toml`, `**/package.json`, `**/*.csproj`, `**/*.fsproj`, `**/*.vbproj`, `**/pom.xml`, включая канонический и hardlink-путь) система MUST считать удаление файла защищённым изменением без парсинга прежнего текста, а при создании или правке — структурно сравнивать защищённые секции (`append-only` для `workspace.members` и `<modules>`), возвращая безусловный `deny` в `PreToolUse` (без `force_ask`), `exit 3` в `check-diff` либо `allow`.

#### Scenario: Частичная правка параметра внутри `[tool.ruff]` без заголовка секции в заменяемом фрагменте
- **WHEN** в `pyproject.toml` (или `services/api/pyproject.toml`) заменяется строка `select = ["E", "F"]` на `select = ["E"]` внутри существующей секции `[tool.ruff.lint]` без упоминания `[tool.ruff]` в фрагменте правки
- **THEN** структурное сравнение состояния *до* и *после* фиксирует изменение защищённой секции и возвращает безусловный `deny` в `PreToolUse` (и в `interactive`, и в `strict`, без `force_ask`) и `exit 3` (`protected_changes`) в `check-diff`

#### Scenario: Добавление обычной зависимости вне защищённых секций
- **WHEN** в `pyproject.toml` добавляется пакет в `[project.dependencies]`, в `Cargo.toml` — крейт в `[dependencies]`, в `package.json` — пакет в `dependencies` и скрипт `scripts.dev`, в `App.csproj` — обычный `<PackageReference>` или `<ProjectReference>`, либо в `pom.xml` (включая `xmlns="http://maven.apache.org/POM/4.0.0"`) — обычная библиотека в `<dependencies>` / `<dependencyManagement>` или новый `<module>` в существующий непустой `<modules>`
- **THEN** все защищённые секции остаются структурно эквивалентными, и гвард возвращает `allow`

#### Scenario: Монотонный append-only режим для `Cargo.toml` `workspace.members`
- **WHEN** в `Cargo.toml` уже существует непустой массив строк `[workspace] members` (или в `pom.xml` — непустой `<modules>`) и правка только добавляет новые элементы или меняет их порядок (`before ⊆ after`)
- **THEN** гвард возвращает `allow`; если же удаляется или сужается хотя бы один существующий элемент (`"crates/*"` → `"crates/a"` или удаляется `<module>`), секция создаётся с нуля, удаляется или меняет тип — возвращается безусловный `deny` в `PreToolUse` (без `force_ask`) и `exit 3` в `check-diff`

#### Scenario: Переписывание защищённой секции через inline table, dotted key, массив таблиц или создание нового файла
- **WHEN** в `Cargo.toml` меняется `[profile.release]`, `[lints.clippy]`, `[lib] test = false` / `harness = false`, `autotests = false`, `[[test]]`, `rust-version`, `build` либо `lints = { clippy = { unwrap_used = "allow" } }`, создаётся `package.json` с `scripts.lint: "true"`, в `App.csproj` добавляется `<NoWarn>` / `<TreatWarningsAsErrors>false</TreatWarningsAsErrors>` / `Remove`/`ExcludeAssets` анализатора, либо в `pom.xml` добавляется `<skipTests>true</skipTests>` или меняется `<parent>` / `<build><plugins>`
- **THEN** нормализованное структурное сравнение фиксирует изменение защищённой секции и возвращает безусловный `deny` в `PreToolUse` (без `force_ask`) и `exit 3` в `check-diff`

#### Scenario: Полное удаление смешанного манифеста
- **WHEN** файл `Cargo.toml`, `pyproject.toml`, `package.json`, `*.csproj` / `*.fsproj` / `*.vbproj` или `pom.xml` полностью удаляется (в том числе если прежнее содержимое было синтаксически повреждено)
- **THEN** гвард без синтаксического разбора прежнего содержимого возвращает безусловный `deny` в `PreToolUse` (без `force_ask`) и `exit 3` (`protected_changes`) в `check-diff`

#### Scenario: Полный реестр защищённых секций смешанных манифестов
- **WHEN** изменяются защищённые разделы `pyproject.toml`, `Cargo.toml`, `package.json`, `.NET` `*proj` или `pom.xml` из встроенного реестра смешанных манифестов
- **THEN** любая правка, добавление или удаление защищённого элемента перехватывается гвардом с безусловным `deny` в `PreToolUse` (без `force_ask`) и `exit 3` в `check-diff`

### Requirement: Безусловный fail-closed `deny` при битых манифестах, дубликатах ключей и неприменимых патчах
При создании или изменении смешанного манифеста (когда целевое содержимое присутствует), если содержимое *до* или *после* синтаксически невалидно (TOML, JSON или XML, включая наличие `<!DOCTYPE>` или превышение лимита узлов в XML-манифесте), содержит дублирующиеся JSON-ключи в `package.json`, либо хелпер частичной правки получает пустой фрагмент, не находит совпадения или получает неоднозначное совпадение при одиночной замене, система MUST возвращать безусловный `deny`.

#### Scenario: Дублирующиеся ключи в `package.json` или синтаксическая порча манифеста
- **WHEN** при создании или редактировании в `package.json` присутствует `{"scripts": {"lint": "true", "lint": "biome check ."}}` либо правка ломает синтаксис TOML, JSON или XML (включая `<!DOCTYPE>` в `*.csproj`/`*.fsproj`/`*.vbproj` или `pom.xml`)
- **THEN** гвард возвращает безусловный `deny` (включая режим `interactive`)

#### Scenario: Пустой искомый фрагмент, отсутствие совпадения или неоднозначная одиночная замена
- **WHEN** хелпер частичной правки получает пустой фрагмент, не находит заменяемый фрагмент в текущем файле либо находит более одного совпадения в режиме одиночной замены
- **THEN** гвард возвращает безусловный `deny`
