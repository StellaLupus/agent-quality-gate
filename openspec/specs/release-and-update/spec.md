# Release & Update Specification

## Purpose

Определяет детерминированный релизный пайплайн кроссплатформенных бинарей `quality-guard` с манифестами `SHA256SUMS` и `VERSION`, репозиторный POSIX-инсталлятор `scripts/install.sh`, верифицированное самообновление бинаря (`quality-guard self-update`) с поддержкой `QUALITY_GUARD_MIRROR_URL` и строго оффлайн-обновление механики в подключённых репозиториях (`quality-guard upgrade`).

## Requirements

### Requirement: Детерминированный релизный пайплайн статических архивов, манифеста `VERSION` и POSIX `install.sh`
Workflow `.github/workflows/release.yml` MUST сверять тег `vX.Y.Z` с версией пакета и публиковать 5 архивов `.tar.gz`, `VERSION`, `SHA256SUMS` и `install.sh`; при `--global` под не-root `install.sh` MUST проверять `$HOME/.config`/`config.json` до `mv` и `backup-swap` (не требуя `hooks.json` в архиве) и при наличии `config.json` запускать `configure --global --sync` через staging-бинарь (или совпадающий `/usr/local/bin/quality-guard` при `skip_binary=1`) до `mv` и фиксации успеха.

#### Scenario: Сборка релиза по тегу `vX.Y.Z`, подсказки Dual-Mode и установка через POSIX `install.sh` с дефолтного URL или LAN-зеркала `QUALITY_GUARD_MIRROR_URL`
- **WHEN** пушится тег `vX.Y.Z`, совпадающий с версией пакета, и запускается `scripts/install.sh` без `--global` (с дефолтного URL или `QUALITY_GUARD_MIRROR_URL`, при `umask 0077`)
- **THEN** релиз публикует 5 архивов, `VERSION`, `SHA256SUMS` и `install.sh`, а инсталлятор без `--global` сверяет `SHA256SUMS` и `--version </dev/null` и атомарно ставит бинарь (`0555` user / `0755` root)

#### Scenario: Fail-closed отказ при невалидном теге/версии/`$HOME`, несовпадении SHA-256, симлинке/каталоге на месте цели или затенении `/usr/local/bin/quality-guard`
- **WHEN** тег расходится с версией пакета либо в `install.sh` переданы невалидные флаги/`$HOME`, битый `SHA256SUMS`, симлинк на цели, на `$HOME/.config`, на `$HOME/.config/agent-quality-gate` или на `config.json`, либо битый/FIFO `config.json`, либо затенение `/usr/local/bin/quality-guard`
- **THEN** процесс завершается fail-closed с `exit 2`, очищая временные файлы без перезаписи существующего бинаря и без молчаливого удаления активного `hooks.json`

#### Scenario: Верифицированная установка и переустановка скилла и плагина через `install.sh --global` с предпроверкой `tar` и backup-swap
- **WHEN** не-root пользователь запускает `scripts/install.sh --global` с `quality-guard-assets.tar.gz` без `plugins/quality-gate/hooks.json` — (а) при отсутствии `config.json` или `"global_perimeter": "off"` поверх старой установки v0.2 с `hooks.json`, либо (б) при валидном `"global_perimeter": "agent-configs"`/`"strict-home"` (в т.ч. многострочно отформатированном JSON)
- **THEN** предпроверка `tar` проходит без требования `hooks.json` (отклоняя traversal/симлинки/хардлинки/спецфайлы), `$HOME/.config`/`config.json` проверяются до `mv` и `backup-swap`, `backup-swap` убирает устаревший `hooks.json`, а при наличии `config.json` до `mv` бинаря и фиксации успеха запускается `configure --global --sync` через проверенный staging-бинарь (или совпадающий `/usr/local/bin/quality-guard` при `skip_binary=1`): при `off` `hooks.json` отсутствует, при `agent-configs`/`strict-home` создаётся канонический `hooks.json`, при битом JSON/симлинке/FIFO происходит откат без перезаписи бинаря и без стирания активного `hooks.json` с `exit 2`

### Requirement: Верифицированное самообновление бинаря без даунгрейда и затенения (`quality-guard self-update`)
Команда `quality-guard self-update [--check] [--version <SEMVER>] [--json]` MUST резолвить версию по статическому `<BASE>/latest/download/VERSION` (нормализуя `QUALITY_GUARD_MIRROR_URL`, допуская `http://` с `warning:`), отклонять даунгрейд (`<` текущей -> код `2`; `==` -> код `0`), при обновлении проверять `SHA256SUMS` до распаковки и `--version` до замены (`0555` user / `0755` root; `.old` на Windows) и отказывать под не-root при наличии `/usr/local/bin/quality-guard`.

#### Scenario: Проверка `--check`, идемпотентность на актуальной версии и атомарное обновление на Linux, macOS, Windows и в root-контейнере
- **WHEN** запускается `quality-guard self-update --check [--json]` (в том числе без `root` при установленном `/usr/local/bin/quality-guard` или из `target/`), либо `quality-guard self-update [--version [v]X.Y.Z] [--json]` на уже актуальной версии, либо при наличии более новой версии на дефолтном HTTPS-хосте или `http://` LAN-зеркале из `QUALITY_GUARD_MIRROR_URL` (включая локальную Linux `-gnu` сборку, `root`-контейнер с `root`-owned бинарём в `/opt/bin` и Windows при параллельно удерживаемом старом `.exe.old`)
- **THEN** `--check` без модификации диска возвращает код `0` (с `--json` — `{"status": "update_available"|"up_to_date", "exit_code": 0, "current_version": "...", "target_version": "...", "updated": false}`); запуск на равной версии завершается с кодом `0` (`"status": "up_to_date"`, `"updated": false`) без повторной загрузки архива; при фактическом обновлении проверяется SHA-256 архива по `SHA256SUMS` (включая `CRLF` и маркер `*`) до распаковки и точный ответ `<tmp_bin> --version` до атомарной замены текущего бинаря (`0555` для не-root, `0755` для `root`-owned установки на Unix, двухшаговый `.exe.old` / `.exe.old.<pid>` swap на Windows) с кодом `0` (с `--json` — `"status": "updated"`, `"updated": true`)

#### Scenario: Fail-closed отказ на даунгрейде, битом `SHA256SUMS`, неподдерживаемой платформе, затенении `/usr/local/bin/quality-guard`, `target/` и `/nix/store`
- **WHEN** зеркало или флаг `--version` указывает версию меньше текущей или невалидный `MAJOR.MINOR.PATCH`, платформа `(OS, arch)` не поддерживается, `SHA256SUMS` повреждён/дублирует записи/не сходится с архивом, распакованный бинарь является симлинком или не проходит `--version`, URL зеркала содержит запрещённую схему/учётные данные/параметры запроса, либо мутирующий `self-update` (без `--check`) запущен из `target/{debug,release}` (включая `target/<triple>/{debug,release}`), `/nix/store`, под `root` для файла/каталога не-root пользователя или под не-root при наличии `/usr/local/bin/quality-guard`
- **THEN** процесс оставляет установленный бинарь нетронутым, очищает временный каталог и завершается fail-closed с кодом `2` (в текстовом режиме — причина в `stderr` при пустом `stdout`, с `--json` — `{"status":"error","exit_code":2,"error":"..."}` в `stdout` при пустом `stderr`)

### Requirement: Строго оффлайн-обновление механики движка в подключённом репозитории (`quality-guard upgrade`)
Команда `quality-guard upgrade [--dry-run] [--json]` MUST работать оффлайн в Git-репо, сохраняя эффективный режим (`receipt` при legacy `require_fresh_check: true`), обновлять `min_engine_version`, `run-hook.sh`, `quality-gate.yml` и подключённые хуки (удаляя Claude `PostToolUse` всегда, `Stop`/`TaskCompleted` при `mode == "off"` и Tier 1B `Edit(/...)` при `perimeter: off`), не трогая `check.sh`/`CODEOWNERS`/`REVIEW.md`/`AGENTS.md`.

#### Scenario: Оффлайн-апгрейд подключённого репозитория без пересортировки ключей `.quality-gate.json`, режим `--dry-run`, вывод `--json` и нулевой дифф для `doctor`
- **WHEN** в репозитории v0.2 запускаются `upgrade --dry-run --json`, `upgrade` и `doctor`: (а) при legacy `require_fresh_check: true` (эффективный `receipt`), либо (б) после `configure --proof-of-done off` / при `proof_of_done.mode: "off"` и `perimeter: "off"`
- **THEN** `--dry-run` не пишет на диск; в случае (а) `Stop` сохраняется, а legacy Claude `PostToolUse`, выведенные v0.2-правила (`Edit(/.claude/settings*)`, `Edit(/.git/info/**)`) и устаревшие Tier 1B `Edit(/...)` удаляются; в случае (б) удаляются и `Stop`/`TaskCompleted`, и `PostToolUse`, и выведенные v0.2 / Tier 1B `Edit(/...)`; в обоих случаях обновляются `min_engine_version`, `run-hook.sh`, `quality-gate.ts`, `quality-gate.yml` и `.githooks/*` без правки `check.sh`/`CODEOWNERS`/`REVIEW.md`/`AGENTS.md`, а повторный `upgrade` даёт нулевой дифф и зелёный `doctor`

#### Scenario: Сохранение неподключённых клиентов, кастомных `.githooks/*`, чужого `quality-gate.yml` и проектных файлов и fail-closed отказ на битых конфигах или даунгрейде
- **WHEN** в репозитории подключён только один клиент, `.githooks/*` или `quality-gate.yml` кастомизированы пользователем — либо `upgrade` вызван вне Git, при симлинке/битом JSON или при `min_engine_version` выше бинаря
- **THEN** неподключённые клиенты и кастомные файлы сохраняются побайтово, а при ошибке/даунгрейде `upgrade` завершается fail-closed с кодом `2` до первой записи
