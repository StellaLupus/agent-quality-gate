# Policy Engine Specification

## Purpose

Определяет двухуровневую модель политик `quality-guard`: встроенные неотключаемые инварианты ядра (Уровень 1), строгую загрузку и валидацию канонической схемы `.quality-gate.json` (Уровень 2), проверку `min_engine_version`, разграничение областей `repo`/`global` и монотонность режима выполнения.

## Requirements

### Requirement: Встроенные неотключаемые инварианты ядра (Уровень 1)
Система MUST хранить базовые реестры политик внутри бинаря и отклонять любые попытки ослабить неотключаемое ядро Tier 1A (самозащита движка и его кэша/конфигов, анти-обход путей, запрет обхода git-хуков/CI, голые подавления и необоснованные security-подавления) через `.quality-gate.json`; расширенные тиры периметра Tier 1B (репо) и Tier 1C (ОС/`$HOME`) MUST быть строго opt-in (`off` по умолчанию).

#### Scenario: Попытка ослабить инвариант через проектный конфиг
- **WHEN** `.quality-gate.json` указывает путь самозащиты Tier 1A в `protect.ignore_suppression_paths` либо голое/security-подавление в `protect.allowed_suppressions`
- **THEN** система сохраняет безусловный отказ `deny` для правил Tier 1A и отклоняет недопустимое исключение

#### Scenario: Автономная работа без внешних файлов политик
- **WHEN** движок запускается в изолированном каталоге без внешних файлов реестров и без доступа к сети (включая `perimeter: "off"`)
- **THEN** оценка выполняется детерминированно и оффлайн по встроенным политикам Tier 1A и конфигам качества, без активации Tier 1B и Tier 1C

### Requirement: Строгая валидация канонической схемы `.quality-gate.json`
Система MUST поддерживать поля `.quality-gate.json` (`schema_version`, `min_engine_version` — обязательные; `forge`, `profile`, `stacks`, `mode`, `perimeter`, `protect`, `proof_of_done` — опциональные), отказывать fail-closed при неизвестных полях, дубликатах ключей, невалидных `perimeter`/`proof_of_done.mode`/`extra_globs` и при смешивании нового `proof_of_done.mode` с legacy-полями (`require_fresh_check`, `run_check_in_stop_hook`).

#### Scenario: Валидный полный или минимальный `.quality-gate.json`
- **WHEN** `.quality-gate.json` задаёт `schema_version: 1` и `min_engine_version` с опущенными `perimeter`/`proof_of_done.mode`, либо содержит чистый legacy-конфиг v0.2 без поля `mode` (`"require_fresh_check": true` либо `"require_fresh_check": false`)
- **THEN** для нового конфига и legacy `"require_fresh_check": false` применяются `mode: "interactive"`, `perimeter: "off"`, `proof_of_done.mode: "off"`, `test_tamper_guard: "strict"`, `max_new_suppressions: 0`, а legacy `"require_fresh_check": true` без `mode` маппится в эффективный `receipt` без сбоя CI на базовых коммитах

#### Scenario: Неизвестное поле, дублирующийся ключ или невалидный JSON
- **WHEN** `.quality-gate.json` содержит неизвестное поле, дублирующийся ключ JSON, `schema_version != 1`, невалидный `perimeter`/`proof_of_done.mode`, одновременное присутствие `proof_of_done.mode` и любого legacy-поля (`require_fresh_check` или `run_check_in_stop_hook`), либо `run_check_in_stop_hook: true` без `require_fresh_check: true`
- **THEN** система возвращает fail-closed `deny`

#### Scenario: Попытка отключить `test_tamper_guard` или задать `extra_mixed_manifests` в v0.1
- **WHEN** `.quality-gate.json` задаёт `"test_tamper_guard": "off"` (или `"warn"`) либо непустой `"extra_mixed_manifests"`
- **THEN** валидация возвращает fail-closed `deny`

#### Scenario: Отказ при фигурных скобках `{...}`, ведущем или хвостовом `/`, обратном слэше и сегментах `.`/`..` в `protect.extra_globs`
- **WHEN** `.quality-gate.json` задаёт запись в `"extra_globs"` с пустой строкой, пробелами, `{...}`, ведущим/хвостовым `/`, `//`, `\`, Windows-диском либо `.`/`..`
- **THEN** валидация возвращает fail-closed `deny`

### Requirement: Разграничение областей `repo` и `global`
Область `repo` (по умолчанию) MUST требовать обычный файл `.quality-gate.json` (не симлинк) в корне репо и применять Tier 1A + активные тиры периметра + конфиги качества. Область `global` MUST NOT читать `.quality-gate.json` и MUST читать `$HOME/.config/agent-quality-gate/config.json` (игнорируя `XDG_CONFIG_HOME`, не симлинк): при валидном `"global_perimeter": "off"` возвращать no-op `allow`, а при удалённом, отсутствующем или битом файле — fail-closed `deny`.

#### Scenario: Отсутствие `.quality-gate.json` в области repo
- **WHEN** оценка выполняется в области `repo` без обычного файла `.quality-gate.json`, либо активный хук `--scope global` вызывается при отсутствующем, удалённом, повреждённом или являющемся симлинком `$HOME/.config/agent-quality-gate/config.json`
- **THEN** система возвращает fail-closed `deny` с непустой причиной

#### Scenario: Область global не применяет проектный Уровень 2
- **WHEN** оценка выполняется в области `global` при валидном `$HOME/.config/agent-quality-gate/config.json`: (а) с `"global_perimeter": "off"`, либо (б) с `"agent-configs"` / `"strict-home"` для проектного `Makefile` и глобального `~/.claude/settings.json`
- **THEN** в случае (а) возвращается разрешающий no-op `allow`; в случае (б) для `~/.claude/settings.json` возвращается безусловный `deny`, а `.quality-gate.json` и проектные правила Уровня 2 не применяются

### Requirement: Проверка минимальной версии движка (`min_engine_version`)
При загрузке `.quality-gate.json` система MUST разбирать `min_engine_version` как строгую SemVer-строку и MUST возвращать fail-closed `deny`, если текущая версия движка меньше требуемой либо поле не является валидной SemVer-строкой.

#### Scenario: Версия движка ниже `min_engine_version`
- **WHEN** в `.quality-gate.json` указано `"min_engine_version": "99.0.0"`, а текущая версия бинаря ниже
- **THEN** система возвращает `deny` с указанием текущей и требуемой версий и подсказкой об обновлении

#### Scenario: Невалидная строка `min_engine_version`
- **WHEN** в `.quality-gate.json` указано `"min_engine_version": "latest"`
- **THEN** система возвращает fail-closed `deny`

### Requirement: Монотонность режима выполнения (`interactive` → `strict`)
Эффективный режим (`interactive` или `strict`) MUST допускать только ужесточение от `interactive` к `strict` через переменные окружения (`QUALITY_GUARD_MODE=strict`, а также истинные `1`/`true`/`yes`/`on` без учёта регистра для `CI`, `LLM_LOOP_RUN`, `AGY_AUTONOMOUS`) и MUST NOT ослаблять проектный `strict`; пустое или неизвестное значение `QUALITY_GUARD_MODE` MUST давать fail-closed `deny`.

#### Scenario: Автономная переменная среды ужесточает interactive до strict
- **WHEN** в `.quality-gate.json` задано `"mode": "interactive"` и установлена любая из переменных `CI=1`, `CI=TRUE`, `LLM_LOOP_RUN=true`, `AGY_AUTONOMOUS=1` или `QUALITY_GUARD_MODE=STRICT`
- **THEN** эффективный режим становится `strict` и защищённые конфиги Уровня 2 получают `deny`

#### Scenario: Попытка ослабить strict или задать некорректный `QUALITY_GUARD_MODE`
- **WHEN** в `.quality-gate.json` задано `"mode": "strict"` при `QUALITY_GUARD_MODE=interactive` — режим остаётся `strict`; при `QUALITY_GUARD_MODE=""` или `QUALITY_GUARD_MODE=permissive` возвращается fail-closed `deny`
- **THEN** ослабление невозможно, а некорректное значение режима отклоняется с `deny`

### Requirement: Машинный конфиг периметра ОС и подкоманда `quality-guard configure`
Команда `quality-guard configure [--global] [--perimeter <preset>] [--proof-of-done <mode>] [--sync] [--json]` MUST оффлайн управлять периметром: с `--global` обновлять `config.json` (`off`|`agent-configs`|`strict-home`) или (`--sync`) синхронизировать `hooks.json` из `config.json` (с `warnings` без плагина), без `--global` — `.quality-gate.json` (поднимая `min_engine_version`) и хуки; `--json` MUST возвращать `{status, exit_code, scope, perimeter, proof_of_done, updated, removed, warnings}`.

#### Scenario: Включение, выключение и `--sync` глобального периметра через `configure --global` (с плагином AGY и без него)
- **WHEN** пользователь запускает `quality-guard configure --global --perimeter agent-configs --json`, затем `quality-guard configure --global --sync --json`, затем `quality-guard configure --global --perimeter off --json` (при установленном либо отсутствующем плагине `~/.gemini/config/plugins/quality-gate/`)
- **THEN** `--perimeter agent-configs` атомарно создаёт `$HOME/.config/agent-quality-gate/config.json` (без `XDG_CONFIG_HOME`) и записывает `hooks.json` (либо добавляет предупреждение в `warnings`, не создавая полупустой каталог плагина); `--sync` строго читает `config.json` (при отсутствии файла трактует как `off` с кодом `0` и удалением `hooks.json`, а на симлинке/FIFO/битом JSON отказывает `exit 2`) и синхронизирует `hooks.json`; `--perimeter off` выставляет `"off"` и удаляет `hooks.json`

#### Scenario: Настройка периметра и `proof_of_done` в репозитории и fail-closed отказ на невалидных комбинациях флагов или симлинках
- **WHEN** пользователь запускает `quality-guard configure --perimeter repo-hardened --proof-of-done receipt --json` либо `quality-guard configure --perimeter repo-hardened` (без `--proof-of-done`) на legacy-конфиге v0.2 с `"require_fresh_check": true`, либо вызывает `configure` без флагов, с `--sync` без `--global`, с `--global --sync --perimeter off`, с `--global --proof-of-done off`, `--global --perimeter full`, `--perimeter agent-configs` без `--global`, при симлинке на конфиг либо вне Git без `--global`
- **THEN** при валидном вызове обновляются `.quality-gate.json` (при снятии legacy-полей сохраняется эффективный режим — `"mode": "receipt"` для legacy `require_fresh_check: true`, и поднимается `min_engine_version` до версии бинаря) и подключённые клиентские хуки без правки `scripts/check.sh`/`CODEOWNERS`/`REVIEW.md`/`AGENTS.md`; при невалидной комбинации или симлинке команда завершается fail-closed с кодом `2` (и `{"status":"error","exit_code":2,"error":"..."}` при `--json`) до первой записи
