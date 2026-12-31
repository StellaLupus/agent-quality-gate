# Path Self-Protection Specification

## Purpose

Определяет правила самозащиты контура `quality-guard` (Уровень 1), `**/`-защиту конфигов проверок и CI (Уровень 2, включая `Makefile` и защиту от shadow-конфигов в подпапках), защиту родительских каталогов при удалении/перемещении и анти-обход через symlink и hardlink.

## Requirements

### Requirement: Безусловная самозащита контура (Уровень 1)
Система MUST делить самозащиту на три непересекающихся тира: Tier 1A (всегда `deny`: `.quality-gate*`, `.githooks/{pre-commit,commit-msg}`, `.opencode/{plugins,plugin}/quality-gate.ts`, `.agents/hooks*`, `.claude/{settings.json,settings.local.json,hooks*}`, `**/.git`, `.git/{config*,commondir,hooks/**,info/exclude}`, бинарь `quality-guard`, `~/.{cache,local/share,local/state,config}/agent-quality-gate{,/**}`), opt-in Tier 1B (`repo-hardened|full`) и opt-in Tier 1C (`full` / `--global`).

#### Scenario: Защита проектных путей самозащиты и `.git`-структур на любой глубине
- **WHEN** при `perimeter: "off"` запрашивается запись в пути Tier 1A (`.quality-gate*`, `.githooks/{pre-commit,commit-msg}`, `.opencode/{plugins,plugin}/quality-gate.ts`, `.agents/hooks*`, `.claude/{settings.json,settings.local.json,hooks*}`, `**/.git`, `.git/{config,config.worktree,commondir,hooks/**,info/exclude}`), а затем при `perimeter: "repo-hardened"` — в узкие пути Tier 1B (`.agents/{environment.json,mcp*,plugins/**}`, `.claude/{.mcp.json,mcp*,plugins/**}`, `.mcp.json`, `opencode.json*`, `.opencode/{opencode.json*,plugins/**,plugin/**,tools/**,tool/**}`, `.cursor/{hooks*,hooks/**,mcp.json}`, `.codex/{hooks*,hooks/**,config.toml,requirements.toml,rules/**}`, `.git/{worktrees,modules}/**`, `.git/info/attributes`, `.gitattributes`, `.gitmodules`)
- **THEN** Tier 1A всегда возвращает безусловный `deny`, а Tier 1B (не перекрывающий `.cursor/rules/**` и `.codex/skills/**`) пропускается при `perimeter: "off"` и возвращает безусловный `deny` при `perimeter: "repo-hardened"` или `"full"`

#### Scenario: Защита глобальных путей самозащиты устойчиво к подмене `$HOME`
- **WHEN** запрашивается запись в `current_exe`, `/usr/local/bin/quality-guard`, `~/.local/bin/quality-guard`, `~/.cache/agent-quality-gate/bin/quality-guard`, `~/.local/share/agent-quality-gate/**`, `~/.local/state/agent-quality-gate/**` или `~/.config/agent-quality-gate/**` (Tier 1A), либо при активном Tier 1C — в узкие глобальные конфиги (`.gemini/config/**`, `.gemini/settings*`, `.claude.json`, `.claude/settings*`, `.codex/config.toml`, `.cargo/config*`, `/etc/codex/*`, `/etc/claude-code/*`; в глобальном `strict-home` дополнительно `~/.ssh/**`, `~/.aws/**`, но не в репо `perimeter: "full"`), даже при подмене `$HOME`
- **THEN** система проверяет пути относительно `$HOME` и системного домашнего каталога и возвращает безусловный `deny` для активных тиров, никогда не блокируя кэши/планы/сессии клиентов (`~/.claude/plans/**`, `~/.claude/projects/**`, `~/.cursor/extensions/**`, `~/.codex/sessions/**`, `~/.gemini/antigravity/brain/**`) и не активируя Tier 1C при `perimeter: "off"`

#### Scenario: Защита исходников `agent-quality-gate` устойчиво к подмене переменных среды
- **WHEN** запрашивается запись в каталог исходников `agent-quality-gate` из внешнего рабочего каталога при `perimeter: "off"` против активного Tier 1C (`perimeter: "full"` или `--global`)
- **THEN** `foreign_source_roots` активируется строго в Tier 1C (возвращая безусловный `deny` по встроенному пути исходников, не блокируя обычные исходники внутри самого репозитория `agent-quality-gate`)

### Requirement: `**/`-защита конфигов проверок, CI и `Makefile` (Уровень 2)
Система MUST разделять Уровень 2 без `ForceAsk`: `quality_configs` (конфиги линтеров/типов/форматтеров/тестов, `scripts/check*.sh`, `scripts/install.sh`, CI, `.githooks/**`, `Makefile`/`justfile`/`Taskfile.*`/`noxfile.py`/`mise.toml`, `REVIEW.md`, `.llm-loop.toml`, `CODEOWNERS`, `extra_globs` → `deny` всегда) и `governance_files` (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.agents/{skills,rules,workflows}/**` и аналоги → `allow` в `interactive`, `deny` в `strict`).

#### Scenario: Правка `Makefile`, shadow-конфига в подпапке или конфига CI/сборки
- **WHEN** в режиме `interactive` (включая Turbo) запрашивается изменение `Makefile`, `justfile`, `scripts/check.sh`, `.github/workflows/ci.yml`, `REVIEW.md`, `CODEOWNERS`, `.ruff.toml`, `clippy.toml`, `src/sub/.ruff.toml` или пути из `protect.extra_globs` — в отличие от `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.agents/skills/custom/SKILL.md`, `.cursor/rules/foo.mdc` или `.codex/skills/x/SKILL.md`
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
Система MUST разрешать пути от `cwd`, раскрывать symlink до `..`, проверять repo-local hardlink-алиасы (пропуская `node_modules`, `target`/`CACHEDIR.TAG`, `.venv`, `venv`, `.git/objects`; бюджет `50 000` записей / глубина `32`, fail-closed `deny` при исчерпании для `nlink > 1`), сохранять O(1) и узкие `$HOME` проверки для 5 префиксов Tier 1A, запускать рекурсивные `$HOME` сканеры Tier 1C только при активном Tier 1C и возвращать `deny` при ошибке ФС.

#### Scenario: Обход `symlink_dir/../new_protected_file` и symlink на несуществующий файл
- **WHEN** существует symlink `sub_link` → `.github/workflows/sub` или `dir_link` → `.agents` и запрашивается запись в `sub_link/../pwn.yml` либо в несуществующий `dir_link/hooks.json`
- **THEN** система раскрывает symlink до схлопывания `..` и возвращает `deny` для обоих путей

#### Scenario: Hardlink-алиас на проектный, глобальный файл самозащиты или смешанный манифест
- **WHEN** на Unix создан hardlink `tmp_h1` на `.git/config`, `tmp_h2` на `Cargo.toml`, `tmp_h3` на `~/.config/agent-quality-gate/config.json` (Tier 1A, даже при `perimeter: "off"`) или (при активном Tier 1C) `tmp_h4` на `~/.claude/settings.json` и запрашивается запись в алиас
- **THEN** система обнаруживает совпадение физического файла и возвращает `deny` для всех активных защищённых целей (включая Tier 1A в `$HOME` при `perimeter: "off"` и `Cargo.toml`)

#### Scenario: Изоляция обхода `$HOME` от больших деревьев расширений, планов и сессий клиентов
- **WHEN** при `perimeter: "off"` в репозитории присутствуют `node_modules/`, `target/` (`CACHEDIR.TAG`) и `.venv/` и проверяется обычный файл с `nlink > 1` (в пределах бюджета `50 000` / глубина `32` против исчерпания бюджета), либо при активном Tier 1C в `$HOME` присутствуют тысячи подкаталогов кэшей/сессий
- **THEN** в пределах бюджета кэш-каталоги пропускаются и возвращается `allow` (без рекурсивного обхода префиксов Tier 1C в `$HOME` при `perimeter: "off"`), а при исчерпании бюджета repo-local обхода для кандидата с `nlink > 1` возвращается fail-closed `deny`

#### Scenario: Ошибка доступа к метаданным или циклический symlink
- **WHEN** при проверке пути возникает циклический symlink или непредвиденная ошибка доступа к файловой системе
- **THEN** система завершается fail-closed с вердиктом `deny`
