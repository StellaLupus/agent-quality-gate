# Path Self-Protection Specification

## Purpose

Определяет правила самозащиты контура `quality-guard` (Уровень 1), `**/`-защиту конфигов проверок и CI (Уровень 2, включая `Makefile` и защиту от shadow-конфигов в подпапках), защиту родительских каталогов при удалении/перемещении и анти-обход через symlink и hardlink.

## ADDED Requirements

### Requirement: Безусловная самозащита контура (Уровень 1)
Система MUST возвращать безусловный `deny` (даже в `interactive`) при записи или модификации глобальных путей самозащиты (бинарь `quality-guard`, конфиги агентов и состояния), проектных путей самозащиты (включая `.git` worktree/submodules и `.gitattributes`) и исходников `agent-quality-gate` при работе из чужого рабочего каталога.

#### Scenario: Защита проектных путей самозащиты и `.git`-структур на любой глубине
- **WHEN** в режиме `interactive` запрашивается запись в `.quality-gate/**`, `.quality-gate.json`, `.agents/**`, `.claude/settings*`, `.claude/CLAUDE.md`, `.mcp.json`, `.claude/.mcp.json`, `.opencode/**`, `opencode.json*`, `.cursor/hooks*`, `.codex/hooks*`, файл/ссылку `.git`, `.git/hooks/**`, `.git/config`, `.git/config.worktree`, `.git/commondir`, `.git/info/**`, `.git/worktrees/**`, `.git/modules/**`, `.gitattributes` или `.gitmodules` (в корне или подкаталоге)
- **THEN** система возвращает безусловный `deny` (никогда `force_ask`, `ask` или `allow`)

#### Scenario: Защита глобальных путей самозащиты устойчиво к подмене `$HOME`
- **WHEN** запрашивается запись в `/usr/local/bin/quality-guard`, `~/.local/bin/quality-guard`, `~/.cache/agent-quality-gate/**`, текущий исполняемый бинарь, `~/.local/share/agent-quality-gate/**`, `~/.local/state/agent-quality-gate/**`, `~/.gemini/config/**`, `~/.claude/settings*` или `~/.claude/CLAUDE.md` — даже если переменная `$HOME` подменена или сброшена
- **THEN** система проверяет пути относительно и `$HOME`, и системного домашнего каталога пользователя и возвращает безусловный `deny`

#### Scenario: Защита исходников `agent-quality-gate` устойчиво к подмене переменных среды
- **WHEN** запрашивается запись в каталог исходников `agent-quality-gate`, а текущий рабочий каталог находится вне этого каталога — даже если переменная расширения пути исходников пуста или указывает на несуществующий путь
- **THEN** система опирается на встроенный путь исходников (дополняемый переменной только аддитивно) и возвращает безусловный `deny`; внутри собственного репозитория `agent-quality-gate` обычные исходники не блокируются этим правилом

### Requirement: `**/`-защита конфигов проверок, CI и `Makefile` (Уровень 2)
Система MUST защищать конфиги проверок, CI, git-хуков, линтеров/типов и `Makefile` на любой глубине репозитория (`**/...`, регистронезависимо и с нормализацией `\`) вместе с `protect.extra_globs`, возвращая `force_ask` в `interactive` и `deny` в `strict`, и не включая `Cargo.lock` во встроенный список.

#### Scenario: Правка `Makefile`, shadow-конфига в подпапке или конфига CI/сборки
- **WHEN** запрашивается изменение `Makefile`, `GNUmakefile`, `makefile`, `Makefile.*`, `**/*.mk`, `scripts/check*.sh`, `scripts/lib/**`, `.github/workflows/**`, `.github/actions/**`, `.forgejo/**`, `.gitverse/**`, `.gitlab-ci.yml`, `.gitlab/**`, `**/CODEOWNERS`, `REVIEW.md`, `.llm-loop.toml`, `.cargo/config.toml`, `.cargo/config`, `rust-toolchain*`, `prek.toml`, `lefthook*.yml`, `.pre-commit-config.yaml`, `hk.pkl`, `.githooks/**`, `.gitleaks.toml`, `.semgrep/**`, `sgconfig.yml`, `.ast-grep/**`, `.qlty/**`, `ward.toml`, `mise.toml` либо shadow-конфига вроде `src/sub/.ruff.toml`, `backend/.golangci.yml`, `web/biome.json`, `pytest.ini`, `.coveragerc`, `tox.ini`, `.eslintignore`, `.prettierignore`, `vitest.config.*`, `jest.config.*`, `clippy.toml`, `tach.toml`, `ty.toml` или пути из `protect.extra_globs`
- **THEN** система возвращает `force_ask` в режиме `interactive` и `deny` в режиме `strict`

#### Scenario: Обычный исходный файл и `Cargo.lock` вне `extra_globs`
- **WHEN** запрашивается изменение `src/app.rs` либо `Cargo.lock` при отсутствии `Cargo.lock` в `protect.extra_globs`
- **THEN** гвард путей возвращает `allow`

### Requirement: Защита родительских каталогов при удалении, перемещении и смене прав
Для деструктивных, перемещающих или меняющих права операций над каталогом система MUST проверять, является ли целевой путь строгим предком любого защищённого пути, глоба или существующего защищённого файла, и MUST возвращать наиболее строгий вердикт среди затронутых потомков.

#### Scenario: Перемещение или удаление родительского каталога защищённых файлов
- **WHEN** запрашивается перемещение или удаление `.quality-gate`, `.agents`, `.claude`, `.git`, `.git/hooks`, `.github/workflows` или `scripts`
- **THEN** система возвращает `deny` для предков путей Уровня 1 и `force_ask` (`deny` в `strict`) для предков путей Уровня 2

### Requirement: Анти-обход через `cwd`, symlink, `..` и hardlink
Система MUST разрешать относительные пути от эффективного рабочего каталога операции (поддерживая symlinked корень репозитория), MUST раскрывать symlink по сырому пути через ближайшего существующего предка до схлопывания `..`, MUST выявлять hardlink-алиасы к файлам репозитория (включая dotfiles, `.git/*` и смешанные манифесты), глобальным файлам самозащиты и исходникам, и MUST возвращать `deny` при неразрешимой ошибке ФС.

#### Scenario: Обход `symlink_dir/../new_protected_file` и symlink на несуществующий файл
- **WHEN** существует symlink `sub_link` → `.github/workflows/sub` или `dir_link` → `.agents` и запрашивается запись в `sub_link/../pwn.yml` либо в несуществующий `dir_link/hooks.json`
- **THEN** система раскрывает symlink до схлопывания `..` и применяет вердикт реального целевого пути (`force_ask`/`deny` для `.github/workflows/pwn.yml`, безусловный `deny` для `.agents/hooks.json`)

#### Scenario: Hardlink-алиас на проектный, глобальный файл самозащиты или смешанный манифест
- **WHEN** на Unix создан hardlink `tmp_h1` на `~/.claude/settings.json`, `tmp_h2` на `.git/config` или `tmp_h3` на `Cargo.toml` и запрашивается запись в этот алиас
- **THEN** система обнаруживает совпадение физического файла и возвращает `deny` для `tmp_h1`/`tmp_h2` и перехватывает `tmp_h3` как защищённый смешанный манифест

#### Scenario: Ошибка доступа к метаданным или циклический symlink
- **WHEN** при проверке пути возникает циклический symlink или непредвиденная ошибка доступа к файловой системе
- **THEN** система завершается fail-closed с вердиктом `deny`
