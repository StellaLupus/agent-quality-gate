## MODIFIED Requirements

### Requirement: Детерминированный релизный пайплайн статических архивов, манифеста `VERSION` и POSIX `install.sh`
Релизный workflow `.github/workflows/release.yml` MUST сверять тег `vX.Y.Z` с версией пакета и публиковать 5 архивов `.tar.gz` (4 платформы + `quality-guard-assets.tar.gz`), `VERSION`, `SHA256SUMS` и POSIX `install.sh`; при `--global` под не-root `install.sh` MUST NOT требовать `hooks.json` в архиве и при обновлении MUST синхронизировать установленный глобальный `hooks.json` с `$HOME/.config/agent-quality-gate/config.json` (удаляя при `off`/отсутствии конфига, сохраняя при активном пресете).

#### Scenario: Сборка релиза по тегу `vX.Y.Z`, подсказки Dual-Mode и установка через POSIX `install.sh` с дефолтного URL или LAN-зеркала `QUALITY_GUARD_MIRROR_URL`
- **WHEN** пушится тег `vX.Y.Z`, совпадающий с версией пакета, и запускается `scripts/install.sh` без `--global` (с дефолтного URL или `QUALITY_GUARD_MIRROR_URL`, при `umask 0077`)
- **THEN** релиз публикует 5 архивов, `VERSION`, `SHA256SUMS` и `install.sh`, а инсталлятор без `--global` сверяет `SHA256SUMS` и `--version </dev/null` и атомарно ставит бинарь (`0555` user / `0755` root)

#### Scenario: Fail-closed отказ при невалидном теге/версии/`$HOME`, несовпадении SHA-256, симлинке/каталоге на месте цели или затенении `/usr/local/bin/quality-guard`
- **WHEN** тег расходится с версией пакета либо в `install.sh` переданы невалидные флаги/`$HOME`, битый `SHA256SUMS`, симлинк на цели или затенение `/usr/local/bin/quality-guard`
- **THEN** процесс завершается fail-closed с `exit 2`, очищая временные файлы без перезаписи существующего бинаря

#### Scenario: Верифицированная установка и переустановка скилла и плагина через `install.sh --global` с предпроверкой `tar` и backup-swap
- **WHEN** не-root пользователь запускает `scripts/install.sh --global` с `quality-guard-assets.tar.gz` без `plugins/quality-gate/hooks.json` — (а) при отсутствии `~/.config/agent-quality-gate/config.json` или `"global_perimeter": "off"` поверх старой установки v0.2 с `hooks.json`, либо (б) при валидном `"global_perimeter": "agent-configs"`/`"strict-home"`
- **THEN** предпроверка `tar` проходит без требования `hooks.json` (отклоняя traversal/симлинки/хардлинки/спецфайлы); в случае (а) устаревший `hooks.json` удаляется из установленного плагина; в случае (б) глобальный `hooks.json` сохраняется/синхронизируется; при ошибке или `uid == 0` выполняется откат с кодом `2`

### Requirement: Строго оффлайн-обновление механики движка в подключённом репозитории (`quality-guard upgrade`)
Команда `quality-guard upgrade [--dry-run] [--json]` MUST работать оффлайн в Git-репозитории с валидным `.quality-gate.json`, обновлять `min_engine_version`, `.quality-gate/run-hook.sh`, управляемый `quality-gate.yml` и подключённые git/клиентские хуки (очищая устаревшие managed-записи Tier 1B из Claude `permissions.deny` при `perimeter: off` и удаляя legacy `Stop`/`PostToolUse` при `proof_of_done.mode == "off"`), никогда не изменяя `scripts/check.sh`, `CODEOWNERS`, `REVIEW.md` и `AGENTS.md`.

#### Scenario: Оффлайн-апгрейд подключённого репозитория без пересортировки ключей `.quality-gate.json`, режим `--dry-run`, вывод `--json` и нулевой дифф для `doctor`
- **WHEN** в репозитории v0.2 (с `.agents/hooks.json` со `Stop` и `.claude/settings.json` с `PostToolUse`/`Stop`/`TaskCompleted` и Tier 1B `Edit(/...)`) при `perimeter: "off"` и `proof_of_done.mode: "off"` запускаются `upgrade --dry-run --json`, `upgrade` и `doctor`
- **THEN** `--dry-run` не пишет на диск; боевой `upgrade` точечно обновляет `min_engine_version`, очищает устаревшие managed Tier 1B `Edit(/...)` и legacy `Stop`/`PostToolUse`/`TaskCompleted`, обновляет `run-hook.sh`/`quality-gate.ts`/`quality-gate.yml`/`.githooks/*` без правки `check.sh`/`CODEOWNERS`/`REVIEW.md`/`AGENTS.md`, а повторный `upgrade` даёт нулевой дифф и зелёный `doctor`

#### Scenario: Сохранение неподключённых клиентов, кастомных `.githooks/*`, чужого `quality-gate.yml` и проектных файлов и fail-closed отказ на битых конфигах или даунгрейде
- **WHEN** в репозитории подключён только один клиент, `.githooks/*` или `quality-gate.yml` кастомизированы пользователем — либо `upgrade` вызван вне Git, при симлинке/битом JSON или при `min_engine_version` выше бинаря
- **THEN** неподключённые клиенты и кастомные файлы сохраняются побайтово, а при ошибке/даунгрейде `upgrade` завершается fail-closed с кодом `2` до первой записи
