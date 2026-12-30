# Path Self-Protection Specification

## Purpose

Определяет правила самозащиты контура `quality-guard` (Уровень 1), `**/`-защиту конфигов проверок и CI (Уровень 2, включая `Makefile` и защиту от shadow-конфигов в подпапках), защиту родительских каталогов при удалении/перемещении и анти-обход через symlink и hardlink.

## Requirements

### Requirement: Безусловная самозащита контура (Уровень 1)
Система MUST возвращать безусловный `deny` (даже в `interactive`) при записи или модификации глобальных и проектных путей контура исполнения агентов (бинарь `quality-guard`, хуки, `settings*`, MCP-конфиги, плагины, глобально установленный скилл `setup-quality-gate`, execpolicy, системные managed-конфиги, `~/.cargo/config*`, глобальные инструкции в `$HOME`, структуры `.git`) и исходников `agent-quality-gate` из чужого каталога.

#### Scenario: Защита проектных путей самозащиты и `.git`-структур на любой глубине
- **WHEN** в режиме `interactive` запрашивается запись в `.quality-gate`, `.quality-gate/**`, `.quality-gate.json`, `.agents/hooks*`, `.agents/hooks/**`, `.agents/environment.json`, `.agents/mcp*`, `.agents/plugins/**`, `.claude/settings*`, `.claude/hooks*`, `.claude/hooks/**`, `.claude/.mcp.json`, `.claude/mcp*`, `.claude/plugins/**`, `.mcp.json`, `.opencode/opencode.json*`, `.opencode/plugins/**`, `.opencode/plugin/**`, `.opencode/tools/**`, `.opencode/tool/**`, `opencode.json*`, `.cursor/hooks*`, `.cursor/hooks/**`, `.cursor/mcp.json`, `.codex/hooks*`, `.codex/hooks/**`, `.codex/config.toml`, `.codex/requirements.toml`, `.codex/rules/**`, файл/ссылку `.git`, `.git/hooks/**`, `.git/config`, `.git/config.worktree`, `.git/commondir`, `.git/info/**`, `.git/worktrees/**`, `.git/modules/**`, `.gitattributes` или `.gitmodules` (в корне или подкаталоге)
- **THEN** система возвращает безусловный `deny` (никогда `force_ask`, `ask` или `allow`)

#### Scenario: Защита глобальных путей самозащиты устойчиво к подмене `$HOME`
- **WHEN** запрашивается запись в `/usr/local/bin/quality-guard`, `/etc/codex/requirements.toml`, `/etc/codex/config.toml`, `/etc/claude-code/managed-settings.json`, `/etc/claude-code/managed-mcp.json`, текущий исполняемый бинарь, либо в `.local/bin/quality-guard`, `.cache/agent-quality-gate`, `.cache/agent-quality-gate/**`, `.local/share/agent-quality-gate`, `.local/share/agent-quality-gate/**`, `.local/state/agent-quality-gate`, `.local/state/agent-quality-gate/**`, `.gemini/config`, `.gemini/config/**`, `.gemini/settings*`, `.gemini/GEMINI.md`, `.gemini/antigravity/mcp_config.json`, `.agents/AGENTS.md`, `.agents/hooks*`, `.agents/hooks/**`, `.agents/mcp*`, `.agents/plugins/**`, `.agents/skills/setup-quality-gate`, `.agents/skills/setup-quality-gate/**`, `.claude.json`, `.claude/CLAUDE.md`, `.claude/settings*`, `.claude/hooks*`, `.claude/hooks/**`, `.claude/.mcp.json`, `.claude/mcp*`, `.claude/plugins/**`, `.claude/skills/setup-quality-gate`, `.claude/skills/setup-quality-gate/**`, `.cursor/hooks*`, `.cursor/hooks/**`, `.cursor/mcp.json`, `.codex/AGENTS.md`, `.codex/hooks*`, `.codex/hooks/**`, `.codex/config.toml`, `.codex/requirements.toml`, `.codex/rules/**`, `.config/opencode/AGENTS.md`, `.config/opencode/opencode.json*`, `.config/opencode/plugins/**`, `.config/opencode/plugin/**`, `.config/opencode/tools/**`, `.config/opencode/tool/**`, `.config/opencode/skills/setup-quality-gate`, `.config/opencode/skills/setup-quality-gate/**`, `.config/opencode/skill/setup-quality-gate`, `.config/opencode/skill/setup-quality-gate/**`, `.cargo/config` или `.cargo/config.toml` — даже если переменная `$HOME` подменена или сброшена
- **THEN** система проверяет пути относительно и `$HOME`, и системного домашнего каталога пользователя и возвращает безусловный `deny` (включая попытку удалить или переименовать родительские каталоги `~/.agents/skills`, `~/.claude/skills`, `~/.config/opencode/skills` или `~/.config/opencode/skill`), тогда как сторонние пользовательские скиллы (`~/.agents/skills/custom-skill/**`, `~/.claude/skills/custom-skill/**`, `~/.config/opencode/skills/custom-skill/**`) и сессии/планы клиента (`~/.claude/plans/**`, `~/.claude/projects/**`, `~/.cursor/extensions/**`, `~/.codex/sessions/**`) этим правилом не блокируются

#### Scenario: Защита исходников `agent-quality-gate` устойчиво к подмене переменных среды
- **WHEN** запрашивается запись в каталог исходников `agent-quality-gate`, а текущий рабочий каталог находится вне этого каталога — даже если переменная расширения пути исходников пуста или указывает на несуществующий путь
- **THEN** система опирается на встроенный путь исходников (дополняемый переменной только аддитивно) и возвращает безусловный `deny`; внутри собственного репозитория `agent-quality-gate` обычные исходники не блокируются этим правилом

### Requirement: `**/`-защита конфигов проверок, CI и `Makefile` (Уровень 2)
Система MUST защищать конфиги проверок, CI, раннеров (`Makefile`, `justfile`, `Taskfile`, `noxfile`, `mise`), проектные инструкции/скиллы/правила/команды агентов и конфиги линтеров/анализаторов всех стеков (включая `.NET`, JVM, детекторы клонов и инфраструктуру) на любой глубине (`**/...` плюс корневой `global.json`, плоские глобы без `{...}`, регистронезависимо и с нормализацией `\`) и `protect.extra_globs`, давая `force_ask` в `interactive` и `deny` в `strict`, без `Cargo.lock`.

#### Scenario: Правка `Makefile`, shadow-конфига в подпапке или конфига CI/сборки
- **WHEN** запрашивается изменение `Makefile`, `GNUmakefile`, `makefile`, `Makefile.*`, `**/*.mk`, `justfile`, `.justfile`, `**/*.just`, `Taskfile.yml`, `Taskfile.yaml`, `Taskfile.*.yml`, `Taskfile.*.yaml`, `noxfile.py`, `mise.toml`, `.mise.toml`, `mise.*.toml`, `.mise.*.toml`, `.mise/config.toml`, `mise/config.toml`, `scripts/check*.sh`, `scripts/install.sh`, `scripts/check.py`, `scripts/check-ci.py`, `scripts/lib/**`, `.github/workflows/**`, `.github/actions/**`, `.forgejo/**`, `.gitverse/**`, `.gitlab-ci.yml`, `.gitlab/**`, `**/CODEOWNERS`, `REVIEW.md`, `.llm-loop.toml`, `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.aider.conf.yml`, `.aiderignore`, `**/SKILL.md`, подкаталогов `skills/**`, `skill/**`, `rules/**`, `workflows/**`, `commands/**`, `command/**`, `agent/**`, `agents/**` внутри проектных `.agents`/`.claude`/`.cursor`/`.codex`/`.opencode` (включая формы единственного числа `.opencode/skill/**` и `.opencode/command/**`), `.importlinter`, `.dependency-cruiser.*`, `.cargo/config.toml`, `.cargo/config`, `rust-toolchain*`, `prek.toml`, `lefthook*.yml`, `.pre-commit-config.yaml`, `hk.pkl`, `.githooks/**`, `.gitleaks.toml`, `.semgrep/**`, `sgconfig.yml`, `.ast-grep/**`, `.qlty/**`, `ward.toml`, `Directory.Build.props`, `Directory.Build.targets`, `Directory.Packages.props`, корневого `global.json`, `.editorconfig`, `.csharpierrc*`, `gradle.properties`, `detekt*.yml`, `detekt*.yaml`, `checkstyle*.xml`, `pmd*.xml`, `spotbugs*.xml`, `.jscpd.json`, `jscpd.json`, `.go-arch-lint.yml`, `.go-arch-lint.yaml`, `.tflint.hcl`, `tflint.hcl`, `.hadolint.yaml`, `.hadolint.yml`, `hadolint.yaml`, `hadolint.yml`, `.yamllint`, `.yamllint.yml`, `.yamllint.yaml`, `.shellcheckrc`, shadow-конфига вроде `src/sub/.ruff.toml`, `backend/.golangci.yml`, `web/biome.json`, `pytest.ini`, `.coveragerc`, `tox.ini`, `.eslintignore`, `.prettierignore`, `vitest.config.*`, `jest.config.*`, `clippy.toml`, `deny.toml`, `tach.toml`, `ty.toml` или пути из `protect.extra_globs`
- **THEN** система возвращает `force_ask` в режиме `interactive` и `deny` в режиме `strict`

#### Scenario: Обычный исходный файл и `Cargo.lock` вне `extra_globs`
- **WHEN** запрашивается изменение `src/app.rs`, прикладного модуля `src/commands/mod.rs`, файла локализации во вложенном подкаталоге `locales/en/global.json` либо `Cargo.lock` при отсутствии `Cargo.lock` в `protect.extra_globs`
- **THEN** гвард путей возвращает `allow`

### Requirement: Защита родительских каталогов при удалении, перемещении и смене прав
Для деструктивных, перемещающих или меняющих права операций над каталогом система MUST проверять, является ли целевой путь строгим предком любого защищённого пути, глоба или существующего защищённого файла, и MUST возвращать наиболее строгий вердикт среди затронутых потомков.

#### Scenario: Перемещение или удаление родительского каталога защищённых файлов
- **WHEN** запрашивается перемещение или удаление `.quality-gate`, `.agents`, `.claude`, `.git`, `.git/hooks`, `.github/workflows` или `scripts`
- **THEN** система возвращает `deny` для предков путей Уровня 1 и `force_ask` (`deny` в `strict`) для предков путей Уровня 2

### Requirement: Анти-обход через `cwd`, symlink, `..` и hardlink
Система MUST разрешать относительные пути от эффективного `cwd` (включая symlinked корень), раскрывать symlink до схлопывания `..`, выявлять hardlink-алиасы к защищённым файлам репо, глобальным файлам Уровня 1 (обходя в `$HOME` только `in-scope` префиксы без захода в кэш/сессии клиентов) и исходникам, и возвращать `deny` при неразрешимой ошибке ФС.

#### Scenario: Обход `symlink_dir/../new_protected_file` и symlink на несуществующий файл
- **WHEN** существует symlink `sub_link` → `.github/workflows/sub` или `dir_link` → `.agents` и запрашивается запись в `sub_link/../pwn.yml` либо в несуществующий `dir_link/hooks.json`
- **THEN** система раскрывает symlink до схлопывания `..` и применяет вердикт реального целевого пути (`force_ask`/`deny` для `.github/workflows/pwn.yml`, безусловный `deny` для `.agents/hooks.json`)

#### Scenario: Hardlink-алиас на проектный, глобальный файл самозащиты или смешанный манифест
- **WHEN** на Unix создан hardlink `tmp_h1` на `~/.claude/settings.json`, `tmp_h2` на `.git/config` или `tmp_h3` на `Cargo.toml` и запрашивается запись в этот алиас
- **THEN** система обнаруживает совпадение физического файла и возвращает `deny` для `tmp_h1`/`tmp_h2` и перехватывает `tmp_h3` как защищённый смешанный манифест

#### Scenario: Изоляция обхода `$HOME` от больших деревьев расширений, планов и сессий клиентов
- **WHEN** в `$HOME` присутствуют тысячи подкаталогов вне защищённых глобов (например, `~/.cursor/extensions/**`, `~/.claude/projects/**`, `~/.claude/plans/**`, `~/.codex/sessions/**`, `~/.gemini/antigravity/brain/**`) и проверяется запись в обычный файл репозитория (в том числе с `nlink > 1`)
- **THEN** symlink- и hardlink-проверки отсекают out-of-scope подкаталоги `$HOME` без превышения лимита обхода и возвращают `allow`

#### Scenario: Ошибка доступа к метаданным или циклический symlink
- **WHEN** при проверке пути возникает циклический symlink или непредвиденная ошибка доступа к файловой системе
- **THEN** система завершается fail-closed с вердиктом `deny`
