# Onboarding Doctor & Verify Specification

## Purpose

Определяет оффлайн-самодиагностику окружения и политик (`quality-guard doctor [--json]`) и двухконтурную адверсарную верификацию подключённого репозитория (`quality-guard verify [--skip-check]`): неизменяющий прогон команды проверки в реальном рабочем дереве и прогон мутирующих канареек в изолированном `/tmp`-снимке.

## Requirements

### Requirement: Оффлайн-диагностика бинаря, конфига, шима, `CODEOWNERS`, хуков и enterprise-флагов (`quality-guard doctor`)
Команда `quality-guard doctor [--json]` MUST выполняться оффлайн и read-only в Git-репозитории (вне Git или при ошибке CLI — код `2`, с `--json` — JSON-ошибка), проверяя `binary`, `config`, `shim`, `codeowners`, `claude_managed_flags`, config-aware `client_hooks` (`warn` при `0` клиентских хуков и на неполные/устаревшие `Edit(/...)` при валидном `PreToolUse`; `Stop` `timeout > 120` только при `mode != "off"`; без требования `PostToolUse`), `git_hooks` и `workspace_trust`.

#### Scenario: Статус `fail` на `allowManagedHooksOnly`, старом `/usr/local/bin/quality-guard`, битой схеме `.agents/hooks.json` и вне Git
- **WHEN** `doctor` вызывается вне Git, либо активен `"allowManagedHooksOnly": true` при `.claude/settings.json`, либо `/usr/local/bin/quality-guard` старее `min_engine_version`, либо в подключённом `.agents/hooks.json`/`.claude/settings.json` отсутствует/повреждён `PreToolUse`, либо при `proof_of_done.mode != "off"` отсутствует `Stop` или `timeout <= 120`
- **THEN** вне Git команда возвращает код `2` (`{"status":"error","exit_code":2,"error":"..."}` при `--json`), а внутри репозитория помечает нарушенную проверку `"fail"` и завершается с кодом `2`

#### Scenario: Чистый `ok` на `root:root 0755` и `warn` на `~/.local/bin`, равноверсионном `/usr/local/bin`, `@CHANGE-ME-OWNER` или заглушке `check.sh`
- **WHEN** в репо с `proof_of_done.mode: "off"` отсутствуют `Stop` и Claude `PostToolUse`, либо в пустом репо после `init` без `--clients` установлено `0` файлов клиентских хуков, либо в `.claude/settings.json` при валидном `PreToolUse` список `Edit(/...)` неполный/устаревший (вкл. переход v0.2 → v0.3 до `upgrade`), либо сработал `warn` на `~/.local/bin`/`@CHANGE-ME-OWNER`/заглушку `check.sh`
- **THEN** отсутствие `Stop`/`PostToolUse` при `mode: "off"` даёт `"ok"`, `0` файлов клиентских хуков и неполные/устаревшие `Edit(/...)` при валидном `PreToolUse` дают `"warn"` с подсказкой `init --clients` / `upgrade`, и итоговый код равен `0`

### Requirement: Неизменяющий прогон команды проверки в `repo_root` и изолированный `/tmp`-снимок `git init` для канареек `verify`
Команда `quality-guard verify [--skip-check]` MUST определять корень репо чистым обходом ФС (без `git -c`), передавать все настройки изолированного `git` в `/tmp` через `GIT_CONFIG_COUNT` (без `-c`), отказывать (`exit 2`) при затенении `/usr/local/bin/quality-guard`, запускать проверку в `repo_root` (без `--skip-check`) со сверкой SHA-256 *до* и *после*, а для канареек создавать `/tmp`-снимок `git init` в паритете `16 MiB` с `check-diff` и удалять `/tmp`.

#### Scenario: Верификация на незакоммиченном репо с `.venv`/`node_modules`, `.env`, крупными lock/бинарными файлами и разными топологиями Git
- **WHEN** запускается `quality-guard verify` в обычном репо, shallow-клоне, detached `HEAD`, linked worktree или при unborn `HEAD` (в т.ч. с `.env`, `.venv/` и файлами `> 16 MiB`)
- **THEN** корень репо определяется чистым обходом ФС, все изолированные вызовы `git` в `/tmp` (вкл. `core.autocrlf` и параметры `git commit`) используют `GIT_CONFIG_COUNT` без `-c`, команда проверки проходит без мутации SHA-256, `/tmp`-снимок собирается в паритете `16 MiB` и безусловно удаляется

#### Scenario: Fail-closed отказ при мутирующем `check.sh`, затенении `/usr/local/bin/quality-guard`, внешнем симлинке или `FIFO`
- **WHEN** команда проверки мутирует git-видимый файл, либо установлен затеняющий `/usr/local/bin/quality-guard`, либо в дереве обнаружены внешний симлинк / `FIFO` / кодовый файл `> 16 MiB` / отсутствие `.quality-gate.json`
- **THEN** `quality-guard verify` завершается fail-closed с кодом `2`, очищая временный каталог

### Requirement: Полный набор адверсарных канареек в изолированном `/tmp`-снимке `quality-guard verify`
В `/tmp`-снимке `verify` MUST прогонять config-aware канарейки по `mode`, `perimeter` и `proof_of_done.mode` (без `transcriptPath` и без запуска `check_cmd_patterns[0]` в `/tmp`): битый JSON, `--no-verify`/`[ci skip]`/`.git/config`, AST-diff манифеста (`deny`), hardlink `.quality-gate.json`, подавления/`test-skip`/`check-diff`, двусторонний периметр (`off`/`repo-hardened`/`full`) и `Stop` (`off` → no-op; `diff-only`/`receipt` 6a → Class A; `receipt` 6b → квитанция).

#### Scenario: Успешное прохождение `check.sh` и всех 6 групп канареек на любом стеке и валидных настройках `.quality-gate.json`
- **WHEN** `quality-guard verify` (с `--skip-check` или без) запускается при любой комбинации `mode` (`interactive`/`strict`), `perimeter` (`off`/`repo-hardened`/`full`) и `proof_of_done.mode` (`off`/`diff-only`/`receipt`)
- **THEN** двусторонняя канарейка периметра подтверждает `deny` на Tier 1A и соответствие вердиктов Tier 1B/1C значению `perimeter`, канарейка `Stop` проверяет: при `off` — no-op; при `diff-only` и `receipt` (Part 6a) — фиксацию Hybrid Baseline мутирующим `PreToolUse` и блокировку `Stop` на Class A нарушении (`bare_suppression`); и **строго при `receipt`** (Part 6b) — блокировку `Stop` на чистом грязном файле без квитанции и прохождение после программного `write_receipt` без запуска проектного `check.sh`, завершаясь с кодом `0`

#### Scenario: Провал команды проверки или любой адверсарной канарейки
- **WHEN** команда проверки падает/превышает таймаут либо повреждённый `.quality-gate/run-hook.sh` пропускает хотя бы одну канарейку
- **THEN** `quality-guard verify` удаляет `/tmp`-каталог, выводит имя провалившейся канарейки в stderr и завершается с кодом `2`

### Requirement: Проверка соответствия `.opencode/plugins/quality-gate.ts` каноническому OpenCode v2 шаблону в `quality-guard doctor`
При наличии `.opencode/plugins/quality-gate.ts` команда `quality-guard doctor` MUST read-only проверять его побайтовое соответствие каноническому OpenCode v2 шаблону. Любое несовпадение (включая устаревший OpenCode v1 плагин или изменённую/повреждённую копию) MUST давать статус `fail` (`exit 2`) с подсказкой `quality-guard upgrade`, а точное совпадение — статус `ok`.

#### Scenario: Статус `fail` на устаревшем v1-плагине или любом отклонении от канонического OpenCode v2 шаблона
- **WHEN** `quality-guard doctor [--json]` запускается в репозитории с `.opencode/plugins/quality-gate.ts`, содержащим устаревший v1-шаблон (`export default QualityGatePlugin`), no-op заглушку либо любое иное отличие от канонического OpenCode v2 шаблона
- **THEN** проверка выполняется строго read-only без запуска Node/Bun, помечает `client_hooks` как `"fail"` (итоговый `exit 2`) и выводит подсказку `` `quality-guard upgrade` ``

#### Scenario: Статус `ok` на каноническом OpenCode v2 шаблоне
- **WHEN** `quality-guard doctor [--json]` запускается в репозитории с `.opencode/plugins/quality-gate.ts`, побайтово совпадающим с каноническим OpenCode v2 шаблоном
- **THEN** проверка плагина OpenCode проходит со статусом `"ok"`
