## MODIFIED Requirements

### Requirement: Безусловная самозащита контура (Уровень 1)
Система MUST разделять самозащиту на три тира: Tier 1A (всегда `deny`: `.quality-gate*`, `.githooks/{pre-commit,commit-msg}`, `.opencode/{plugins,plugin}/quality-gate.ts`, `.agents/hooks*`, `.claude/{settings.json,settings.local.json,hooks*}`, `.git/{config*,commondir,hooks/**,info/exclude}`, бинарь `quality-guard`, `~/.{local/state,config}/agent-quality-gate/**`), opt-in Tier 1B (`perimeter: repo-hardened|full`) и opt-in Tier 1C (`perimeter: full` или `--global`).

#### Scenario: Защита проектных путей самозащиты и `.git`-структур на любой глубине
- **WHEN** при `perimeter: "off"` запрашивается запись в пути Tier 1A (`.quality-gate*`, `.githooks/{pre-commit,commit-msg}`, `.opencode/{plugins,plugin}/quality-gate.ts`, `.agents/hooks*`, `.claude/{settings.json,settings.local.json,hooks*}`, `.git/{config,config.worktree,commondir,hooks/**,info/exclude}`), а затем при `perimeter: "repo-hardened"` — в пути Tier 1B (`.agents/{environment.json,mcp*,plugins/**}`, `.claude/{.mcp.json,plugins/**}`, `.mcp.json`, `opencode.json*`, `.opencode/tools/**`, `.cursor/**`, `.codex/**`, `.git/{worktrees,modules}/**`, `.gitattributes`, `.gitmodules`)
- **THEN** Tier 1A всегда возвращает безусловный `deny`, а Tier 1B пропускается при `perimeter: "off"` и возвращает безусловный `deny` при `perimeter: "repo-hardened"` или `"full"`

#### Scenario: Защита глобальных путей самозащиты устойчиво к подмене `$HOME`
- **WHEN** запрашивается запись в `current_exe`, `/usr/local/bin/quality-guard`, `~/.local/bin/quality-guard`, `~/.local/state/agent-quality-gate/**` или `~/.config/agent-quality-gate/**` (Tier 1A), либо при активном Tier 1C (`perimeter: "full"` или глобальном пресете `agent-configs`/`strict-home`) — в `~/.gemini/**`, `~/.claude/**`, `~/.codex/**`, `~/.cargo/config*`, `/etc/codex/*`, `/etc/claude-code/*` (и `~/.ssh/**`, `~/.aws/**` в `strict-home`), даже при подмене `$HOME`
- **THEN** система проверяет пути относительно и `$HOME`, и системного домашнего каталога и возвращает безусловный `deny` для активных тиров, не блокируя при этом кэши/сессии клиентов (`~/.claude/plans/**`, `~/.claude/projects/**`, `~/.cursor/extensions/**`, `~/.codex/sessions/**`) и не активируя Tier 1C при `perimeter: "off"`

#### Scenario: Защита исходников `agent-quality-gate` устойчиво к подмене переменных среды
- **WHEN** при активном Tier 1C запрашивается запись в каталог исходников `agent-quality-gate` из внешнего рабочего каталога
- **THEN** система опирается на встроенный путь исходников и возвращает безусловный `deny`, не блокируя обычные исходники внутри самого репозитория `agent-quality-gate`

### Requirement: `**/`-защита конфигов проверок, CI и `Makefile` (Уровень 2)
Система MUST разделять Уровень 2 без `ForceAsk`: `quality_configs` (конфиги линтеров/типов/форматтеров/тестов, `scripts/check*.sh`, `scripts/install.sh`, CI, `.githooks/**`, `Makefile`/`justfile`/`Taskfile.*`/`noxfile.py`/`mise.toml`, `REVIEW.md`, `.llm-loop.toml`, `CODEOWNERS`, `extra_globs` → `deny` всегда) и `governance_files` (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.agents/{skills,rules,workflows}/**` и аналоги → `allow` в `interactive`, `deny` в `strict`).

#### Scenario: Правка `Makefile`, shadow-конфига в подпапке или конфига CI/сборки
- **WHEN** в режиме `interactive` (включая Turbo) запрашивается изменение `Makefile`, `justfile`, `scripts/check.sh`, `.github/workflows/ci.yml`, `REVIEW.md`, `CODEOWNERS`, `.ruff.toml`, `clippy.toml`, `src/sub/.ruff.toml` или пути из `protect.extra_globs` — в отличие от `AGENTS.md`, `CLAUDE.md`, `SKILL.md` или `.agents/skills/custom/SKILL.md`
- **THEN** для всех `quality_configs` и `protect.extra_globs` возвращается безусловный `deny` (никогда `force_ask`), а для `governance_files` — `allow` в `interactive` и `deny` в `strict`

#### Scenario: Обычный исходный файл и `Cargo.lock` вне `extra_globs`
- **WHEN** запрашивается изменение `src/app.rs`, `locales/en/global.json` либо `Cargo.lock` при отсутствии `Cargo.lock` в `protect.extra_globs`
- **THEN** гвард путей возвращает `allow`

### Requirement: Защита родительских каталогов при удалении, перемещении и смене прав
Для деструктивных, перемещающих или меняющих права операций над каталогом система MUST проверять, является ли целевой путь строгим предком любого активного пути Tier 1, `quality_configs`, `protect.extra_globs`, смешанного манифеста либо `governance_files`, и MUST возвращать наиболее строгий вердикт среди затронутых потомков без `ForceAsk`.

#### Scenario: Перемещение или удаление родительского каталога защищённых файлов
- **WHEN** в режиме `interactive` запрашивается перемещение или удаление `.quality-gate`, `.agents/hooks`, `.git`, `.github/workflows` или `scripts` — в отличие от каталога, содержащего только `governance_files` (например `.agents/skills/custom`)
- **THEN** для предков Tier 1A и `quality_configs` возвращается безусловный `deny`, а для каталога исключительно с `governance_files` — `allow` в `interactive` и `deny` в `strict`

### Requirement: Анти-обход через `cwd`, symlink, `..` и hardlink
Система MUST разрешать пути от `cwd`, раскрывать symlink до схлопывания `..`, проверять repo-local hardlink-алиасы к активным защищённым файлам (пропуская `node_modules`, `target`/`CACHEDIR.TAG`, `.venv`, `venv`, `.git/objects` с бюджетом обхода), запускать `$HOME` symlink/hardlink-сканеры строго при активном Tier 1C и возвращать fail-closed `deny` при ошибке ФС или циклическом симлинке.

#### Scenario: Обход `symlink_dir/../new_protected_file` и symlink на несуществующий файл
- **WHEN** существует symlink `sub_link` → `.github/workflows/sub` или `dir_link` → `.agents` и запрашивается запись в `sub_link/../pwn.yml` либо в несуществующий `dir_link/hooks.json`
- **THEN** система раскрывает symlink до схлопывания `..` и возвращает `deny` для обоих путей

#### Scenario: Hardlink-алиас на проектный, глобальный файл самозащиты или смешанный манифест
- **WHEN** на Unix создан hardlink `tmp_h1` на `.git/config`, `tmp_h2` на `Cargo.toml` или (при активном Tier 1C) `tmp_h3` на `~/.claude/settings.json` и запрашивается запись в этот алиас
- **THEN** система обнаруживает совпадение физического файла и возвращает `deny` для всех активных защищённых целей (включая `Cargo.toml`)

#### Scenario: Изоляция обхода `$HOME` от больших деревьев расширений, планов и сессий клиентов
- **WHEN** при `perimeter: "off"` в репозитории присутствуют `node_modules/`, `target/` (`CACHEDIR.TAG`) и `.venv/`, либо при активном Tier 1C в `$HOME` присутствуют тысячи подкаталогов кэшей/сессий клиентов, и проверяется обычный файл с `nlink > 1`
- **THEN** repo-local обход пропускает кэш-каталоги в пределах бюджета, `$HOME`-сканеры не запускаются при неактивном Tier 1C и отсекают кэши при активном Tier 1C, возвращая `allow`

#### Scenario: Ошибка доступа к метаданным или циклический symlink
- **WHEN** при проверке пути возникает циклический symlink или непредвиденная ошибка доступа к файловой системе
- **THEN** система завершается fail-closed с вердиктом `deny`
