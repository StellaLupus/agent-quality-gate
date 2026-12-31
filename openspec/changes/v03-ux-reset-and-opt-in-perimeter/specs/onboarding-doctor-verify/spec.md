## MODIFIED Requirements

### Requirement: Оффлайн-диагностика бинаря, конфига, шима, `CODEOWNERS`, хуков и enterprise-флагов (`quality-guard doctor`)
Команда `quality-guard doctor [--json]` MUST выполняться оффлайн и read-only внутри Git-репозитория (вне Git или при ошибке CLI — код `2`, с `--json` — `{"status":"error","exit_code":2,"error":"..."}`), проверяя `binary`, `config`, `shim`, `codeowners`, `claude_managed_flags`, config-aware `client_hooks` (требуя `Stop` `timeout > 120` только при `proof_of_done.mode != "off"`, без требования `PostToolUse`, сверяя тир `permissions.deny` с `perimeter`), `git_hooks` и `workspace_trust`.

#### Scenario: Статус `fail` на `allowManagedHooksOnly`, старом `/usr/local/bin/quality-guard`, битой схеме `.agents/hooks.json` и вне Git
- **WHEN** `doctor` вызывается вне Git, либо активен `"allowManagedHooksOnly": true` при `.claude/settings.json`, либо `/usr/local/bin/quality-guard` старее `min_engine_version`, либо при `proof_of_done.mode != "off"` отсутствует `Stop` или `timeout <= 120` в `.agents/hooks.json`
- **THEN** вне Git команда возвращает код `2` (`{"status":"error","exit_code":2,"error":"..."}` при `--json`), а внутри репозитория помечает нарушенную проверку `"fail"` и завершается с кодом `2`

#### Scenario: Чистый `ok` на `root:root 0755` и `warn` на `~/.local/bin`, равноверсионном `/usr/local/bin`, `@CHANGE-ME-OWNER` или заглушке `check.sh`
- **WHEN** в репо с `proof_of_done.mode: "off"` отсутствуют `Stop` и Claude `PostToolUse` (и при `root:root 0755` против `~/.local/bin`, `@CHANGE-ME-OWNER` или placeholder `check.sh`)
- **THEN** проверка `client_hooks` возвращает `"ok"` без ложного сбоя на выключенном `Stop`/`PostToolUse`, возвращая итоговый `"ok"` (или `"warn"` при предупреждениях) и код `0`

### Requirement: Неизменяющий прогон команды проверки в `repo_root` и изолированный `/tmp`-снимок `git init` для канареек `verify`
Команда `quality-guard verify [--skip-check]` MUST определять корень репо чистым обходом ФС (без `git -c`), отказывать (`exit 2`) при затенении другим исполняемым `/usr/local/bin/quality-guard`, запускать команду проверки в `repo_root` со сверкой SHA-256 *до* и *после*, а для канареек создавать изолированный `/tmp`-снимок `git init` в паритете `16 MiB` с `check-diff` и безусловно удалять `/tmp`.

#### Scenario: Верификация на незакоммиченном репо с `.venv`/`node_modules`, `.env`, крупными lock/бинарными файлами и разными топологиями Git
- **WHEN** запускается `quality-guard verify` в обычном репо, shallow-клоне, detached `HEAD`, linked worktree или при unborn `HEAD` (в т.ч. при подложенной `git-ro`, `.env`, `.venv/` и файлах `> 16 MiB`)
- **THEN** корень репо определяется чистым обходом ФС без `git -c`, команда проверки проходит без мутации SHA-256, `/tmp`-снимок собирается в паритете `16 MiB` и безусловно удаляется

#### Scenario: Fail-closed отказ при мутирующем `check.sh`, затенении `/usr/local/bin/quality-guard`, внешнем симлинке или `FIFO`
- **WHEN** команда проверки мутирует git-видимый файл, либо установлен затеняющий `/usr/local/bin/quality-guard`, либо в дереве обнаружены внешний симлинк / `FIFO` / кодовый файл `> 16 MiB` / отсутствие `.quality-gate.json`
- **THEN** `quality-guard verify` завершается fail-closed с кодом `2`, очищая временный каталог

### Requirement: Полный набор адверсарных канареек в изолированном `/tmp`-снимке `quality-guard verify`
В `/tmp`-снимке `verify` MUST прогонять config-aware канарейки по `mode`, `perimeter` и `proof_of_done.mode` (без `transcriptPath`-канарейки): битый/дублирующий JSON, `--no-verify`/`[ci skip]`/`.git/config`, AST-diff смешанного манифеста (`deny`), hardlink на `.quality-gate.json`, голое подавление + `test-skip` + `check-diff`, двустороннюю канарейку периметра (`off`/`repo-hardened`/`full`) и проверку `Stop` + `run-check` при `proof_of_done.mode != "off"`.

#### Scenario: Успешное прохождение `check.sh` и всех 6 групп канареек на любом стеке и валидных настройках `.quality-gate.json`
- **WHEN** `quality-guard verify` запускается при любой комбинации `mode` (`interactive`/`strict`), `perimeter` (`off`/`repo-hardened`/`full`) и `proof_of_done.mode` (`off`/`diff-only`/`receipt`)
- **THEN** двусторонняя канарейка периметра подтверждает `deny` на Tier 1A и соответствие вердиктов Tier 1B/1C значению `perimeter`, канарейка `Stop` проверяет no-op при `off` и блокировку + квитанцию `run-check` при активном `Stop`, и процесс завершается с кодом `0`

#### Scenario: Провал команды проверки или любой адверсарной канарейки
- **WHEN** команда проверки падает/превышает таймаут либо повреждённый `.quality-gate/run-hook.sh` пропускает хотя бы одну канарейку
- **THEN** `quality-guard verify` удаляет `/tmp`-каталог, выводит имя провалившейся канарейки в stderr и завершается с кодом `2`
