## MODIFIED Requirements

### Requirement: Структурный `(before, after)` AST-diff защищённых секций на любой глубине `**/`
Для смешанных манифестов (`**/pyproject.toml`, `**/Cargo.toml`, `**/package.json`, `**/*.csproj`, `**/*.fsproj`, `**/*.vbproj`, `**/pom.xml`) система MUST считать удаление защищённым изменением без парсинга, а при правке сравнивать защищённые секции (`append-only` для `workspace.members` и `<modules>`), возвращая `deny` в `PreToolUse` (кроме защищённых изменений пути, явно разблокированного `LLM_LOOP_UNLOCK`, без ослабления синтаксических ошибок), `exit 3` в `check-diff` либо `allow`.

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

#### Scenario: Разблокировка защищённых секций в `PreToolUse` через `LLM_LOOP_UNLOCK` при сохранении синтаксических отказов, симлинк-проверки и `check-diff`
- **WHEN** на ходе исполнителя активен `LLM_LOOP_UNLOCK='["Cargo.toml"]'` и через `PreToolUse` (файловый инструмент, `apply_patch`, MCP или shell без `ln`/hardlink) в корневом `Cargo.toml` меняется `[lints.clippy]` или `rust-version` — в отличие от (а) синтаксически битого `Cargo.toml` / `<!DOCTYPE>` в разблокированном XML-манифесте / дублирующихся ключей в разблокированном `package.json`, (б) правки `[lints]` в неразблокированном `crates/sub/Cargo.toml` или через симлинк `Cargo.toml -> crates/sub/Cargo.toml` и (в) вызова `quality-guard check-diff`
- **THEN** валидная правка защищённой секции корневого `Cargo.toml` получает `allow` в `PreToolUse`; синтаксические/XML ошибки, неразблокированный вложенный манифест и симлинк на неразблокированный манифест получают безусловный `deny`; `quality-guard check-diff` по-прежнему возвращает `exit 3` (`protected_changes`)
