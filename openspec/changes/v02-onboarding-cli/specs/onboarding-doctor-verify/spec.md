# Onboarding Doctor & Verify Specification

## Purpose

Определяет оффлайн-самодиагностику окружения и политик (`quality-guard doctor [--json]`) и двухконтурную адверсарную верификацию подключённого репозитория (`quality-guard verify [--skip-check]`): неизменяющий прогон команды проверки в реальном рабочем дереве и прогон мутирующих канареек в изолированном `/tmp`-снимке.

## ADDED Requirements

### Requirement: Оффлайн-диагностика бинаря, конфига, шима, `CODEOWNERS`, хуков и enterprise-флагов (`quality-guard doctor`)
Команда `quality-guard doctor [--json]` MUST выполняться оффлайн и read-only внутри Git-репозитория (вне Git или при ошибке CLI — код `2`, с `--json` — `{"status":"error","exit_code":2,"error":"..."}`), проверяя `binary`, `config` (и скрипт из `check_cmd_patterns`), `shim`, `codeowners`, `claude_managed_flags`, `client_hooks` (`Stop` `timeout > 120`), `git_hooks` и `workspace_trust` (`0` на `ok`|`warn`, `2` на `fail`; схема JSON `{status, exit_code, checks:[{id,status,path,message}]}`).

#### Scenario: Статус `fail` на `allowManagedHooksOnly`, старом `/usr/local/bin/quality-guard`, битой схеме `.agents/hooks.json` и вне Git
- **WHEN** `doctor` вызывается вне Git-репозитория, либо внутри репозитория активен `"allowManagedHooksOnly": true` / `"disableAllHooks": true` при наличии `.claude/settings.json`, либо исполняемый `/usr/local/bin/quality-guard` старее `min_engine_version` или повреждён, либо в `.agents/hooks.json` отсутствует именованная группа с путём `../.quality-gate/run-hook.sh` и плоским `Stop` с `timeout > 120`
- **THEN** вне Git команда возвращает ошибку с кодом `2` (с `--json` — `{"status":"error","exit_code":2,"error":"..."}`), а внутри репозитория помечает нарушенную проверку в `checks` статусом `"fail"` и завершается с итоговым `"status": "fail"` и кодом `2`

#### Scenario: Чистый `ok` на `root:root 0755` и `warn` на `~/.local/bin`, равноверсионном `/usr/local/bin`, `@CHANGE-ME-OWNER` или заглушке `check.sh`
- **WHEN** все артефакты валидны и `/usr/local/bin/quality-guard` принадлежит `root` (`0755`), в отличие от случаев, когда бинарь принадлежит текущему не-root UID или лежит в доступном на запись `~/.local/bin` (даже с `0555`), затенён другой копией `/usr/local/bin/quality-guard` версии `>= min_engine_version`, в `CODEOWNERS` остаётся `@CHANGE-ME-OWNER` или `scripts/check.sh` содержит placeholder-заглушку пустого репо
- **THEN** в первом случае `doctor --json` возвращает `"status": "ok"` (с инфо-заметкой `workspace_trust` без `warn`) и код `0`, а во втором — `"status": "warn"`, ноль `"fail"`, пустой stderr и код `0`

### Requirement: Неизменяющий прогон команды проверки в `repo_root` и изолированный `/tmp`-снимок `git init` для канареек `verify`
Команда `quality-guard verify [--skip-check]` MUST отказывать (`exit 2`) при затенении другим исполняемым `/usr/local/bin/quality-guard`, запускать настроенную команду проверки (без `--skip-check`) в реальном корне репозитория с реальным `HOME` и сверкой SHA-256 дерева *до* и *после* (`exit 2` при мутации), а для канареек создавать в `/tmp` чистый `git init`-снимок git-видимых файлов в паритете лимита `16 MiB` с `check-diff` и безусловно удалять `/tmp`.

#### Scenario: Верификация на незакоммиченном репо с `.venv`/`node_modules`, `.env`, крупными lock/бинарными файлами и разными топологиями Git
- **WHEN** после `quality-guard init` без коммита (в обычном репо, shallow-клоне, detached `HEAD`, linked worktree или при unborn `HEAD`) с gitignored `.env`, `.venv/`, `package-lock.json > 16 MiB` и бинарным ассетом `> 16 MiB` запускается `quality-guard verify`
- **THEN** команда проверки проходит в реальном репозитории без мутации SHA-256 дерева, в `/tmp`-снимок через `git init` переносятся git-видимые файлы (включая внутренние симлинки, но без `.env` и `.git/config`, а также с пропуском без копирования файлов прозы/данных/lock `> 16 MiB` и бинарных ассетов `> 16 MiB` в паритет с `check-diff`), пользовательский `state_dir` не загрязняется, а `/tmp`-каталог удаляется

#### Scenario: Fail-closed отказ при мутирующем `check.sh`, затенении `/usr/local/bin/quality-guard`, внешнем симлинке или `FIFO`
- **WHEN** команда проверки изменяет или создаёт git-видимый файл во время `verify`, либо на хосте установлен отличающийся исполняемый `/usr/local/bin/quality-guard`, либо в рабочем дереве обнаружен симлинк за пределы репозитория / `FIFO` / файл исходного кода или манифест `> 16 MiB` / отсутствие `.quality-gate.json`
- **THEN** `quality-guard verify` завершается fail-closed с кодом `2` и точной причиной в stderr, гарантированно очищая любой созданный временный каталог

### Requirement: Полный набор адверсарных канареек в изолированном `/tmp`-снимке `quality-guard verify`
В `/tmp`-снимке (со сбросом `XDG_CONFIG_HOME`, `CI`, `QUALITY_GUARD_MODE`, `LLM_LOOP_RUN`, `AGY_AUTONOMOUS`, `AGY_STOP_CHECK`, всех `GIT_*` и симлинком `<temp>/home/.local/bin/quality-guard`) `verify` MUST проверять 6 групп канареек с учётом `mode`, `require_fresh_check` и `run_check_in_stop_hook`: битый/дублирующий JSON, `--no-verify`/`[ci skip]`/`.git/config`, AST-diff манифеста, hardlink на `.quality-gate.json`, голое подавление + `test-skip` + `check-diff`, и блокировку `Stop`.

#### Scenario: Успешное прохождение `check.sh` и всех 6 групп канареек на любом стеке и валидных настройках `.quality-gate.json`
- **WHEN** `quality-guard verify` запускается в инициализированном репозитории любого стека (включая пустой репо, `mode: "interactive"` или `"strict"`, `require_fresh_check: true` или `false`, `run_check_in_stop_hook: true` или `false`, с `--skip-check` или без)
- **THEN** Канарейка #3 проверяет вердикт Уровня 2 сообразно `mode` и очищает временный манифест, Канарейка #6 подтверждает блокировку `Stop` на нарушении кода (и на грязном дереве без квитанции при `require_fresh_check: true`, не запуская прямой `check.sh` в `/tmp`), и процесс завершается с кодом `0`

#### Scenario: Провал команды проверки или любой адверсарной канарейки
- **WHEN** команда проверки завершается с ошибкой/таймаутом `120` с либо повреждённый `.quality-gate/run-hook.sh` пропускает хотя бы одну адверсарную канарейку
- **THEN** `quality-guard verify` фиксирует имя упавшей проверки, удаляет временный каталог, выводит диагностику в stderr и завершается с кодом `2`
