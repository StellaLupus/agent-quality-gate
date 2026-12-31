# Skill & Global Plugin Specification

## Purpose

Определяет канонический кросс-агентный скилл онбординга `skills/setup-quality-gate/` (стандарт `agentskills.io`) со справочниками `references/` и самодостаточный глобальный плагин Google Antigravity `plugins/quality-gate/` без симлинков, со встроенным оффлайн POSIX-шимом `run-hook.sh` (`--scope global`), краткой глобальной политикой `rules/AGENTS.md` и побайтовой синхронизацией 1:1.

## Requirements

### Requirement: Кросс-агентный пятифазный скилл подключения репозитория (`setup-quality-gate`)
Скилл `skills/setup-quality-gate/SKILL.md` (`agentskills.io`, `<= 12 000` байт, без симлинков, `name: setup-quality-gate`) и `references/` (`<= 16 000` байт каждый) MUST задавать 5-фазный поток v0.3: preflight бинаря и корня Git без обхода Tier 1A, `inspect --json`, карточку `Clarify` с дефолтами v0.3 (`perimeter: off`, `proof_of_done: off`, `configure`, `run-check`), донастройку `weak`-конфигов до `init`, цепочку `doctor && verify --skip-check && ./scripts/check.sh` и защиту веток.

#### Scenario: Безопасное подключение репозитория в 5 фаз с одной карточкой подтверждения и единым финальным прогоном
- **WHEN** разработчик вызывает `setup-quality-gate` в репозитории (или запускаются структурные тесты скилла)
- **THEN** все примеры команд соответствуют реальным флагам CLI v0.3 (`init`, `configure`, `run-check`, `doctor`, `verify`, `upgrade`), отражены дефолты v0.3 (`perimeter: off`, `proof_of_done: off`, автопрофиль и автовыбор `--clients`), соблюдены бюджеты размера и отсутствуют симлинки

#### Scenario: Отказ от обхода Уровня 1 при отсутствии бинаря и профильно-согласованный пробный прогон до `init` против самозапирания `OpenCode`
- **WHEN** при запуске скилла `quality-guard` отсутствует/устарел либо донастраивается недостающий линтер перед `init`
- **THEN** скилл запрещает самообновление в обход Tier 1A (выдавая `install.sh | sh -s -- --global` / `self-update`) и требует профильного пробного прогона до `init` с откатом при падении

### Requirement: Нативный глобальный плагин Google Antigravity и побайтовая синхронизация 1:1
Плагин `plugins/quality-gate/` MUST не содержать симлинков и поставляться **без `hooks.json`** (`configure --global`), включая `plugin.json`, POSIX `run-hook.sh` (`0755`, 1:1), `rules/AGENTS.md` (`<= 2 500` Б без frontmatter) и 1:1 копию `skills/setup-quality-gate/**`; `make install-global` MUST проверять `$HOME/.config`/`config.json` до `backup-swap` и при наличии `config.json` искать бинарь (`/usr/local/bin` → `$HOME/.local/bin` → `PATH`) для `configure --global --sync`.

#### Scenario: Валидная структура бандла без симлинков, синхронизация `make sync-plugin` и идемпотентная переустановка `make install-global`
- **WHEN** проверяется `plugins/quality-gate/`, выполняются `make sync-plugin` и `make install-global` с изолированным `$HOME` (при отсутствии `config.json`, при `"global_perimeter": "off"`, при `"agent-configs"`, при наличии `config.json` без установленного бинаря `quality-guard` и при симлинке на `$HOME/.config`/`config.json`)
- **THEN** в репозитории `plugins/quality-gate/hooks.json` отсутствует, соблюдены бюджеты и 1:1 синхронизация `run-hook.sh` (`0755`) и `skills/setup-quality-gate/**`; `make install-global` проверяет `$HOME/.config`/`config.json` до `backup-swap`, при наличии `config.json` ищет обычный исполняемый не-симлинк бинарь в порядке `/usr/local/bin/quality-guard` → `$(HOME)/.local/bin/quality-guard` → `command -v quality-guard` и делегирует синк `configure --global --sync` до завершения свопа, а при отсутствии бинаря, симлинке или ошибке `configure` откатывает `backup-swap` и завершается fail-closed `exit 2`

#### Scenario: Fail-closed защита в GUI IDE через встроенный шим плагина при отсутствии `quality-guard` в `PATH` или попытке симлинк-подмены
- **WHEN** глобальный хук (при включённом через `configure --global` `hooks.json`) запускается с `PATH="/usr/bin:/bin"` при наличии `${HOME}/.local/bin/quality-guard`, при отсутствии бинаря либо при удалённом `~/.config/agent-quality-gate/config.json`
- **THEN** шим находит бинарь в `${HOME}/.local/bin/quality-guard`, при отсутствии бинаря или удалённом `config.json` не допускает fail-open Antigravity и возвращает `exit 0` + однострочный JSON `{"decision":"deny","reason":"..."}`
