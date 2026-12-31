## MODIFIED Requirements

### Requirement: Встроенные неотключаемые инварианты ядра (Уровень 1)
Система MUST хранить базовые реестры политик внутри бинаря и отклонять любые попытки ослабить неотключаемое ядро Tier 1A (самозащита движка, анти-обход путей, запрет обхода git-хуков/CI, голые подавления и необоснованные security-подавления) через `.quality-gate.json`; расширенные тиры периметра Tier 1B (репо) и Tier 1C (ОС/`$HOME`) MUST быть строго opt-in (`off` по умолчанию).

#### Scenario: Попытка ослабить инвариант через проектный конфиг
- **WHEN** `.quality-gate.json` указывает путь самозащиты Tier 1A в `protect.ignore_suppression_paths` либо голое/security-подавление в `protect.allowed_suppressions`
- **THEN** система сохраняет безусловный отказ `deny` для правил Tier 1A и отклоняет недопустимое исключение

#### Scenario: Автономная работа без внешних файлов политик
- **WHEN** движок запускается в изолированном каталоге без внешних файлов реестров и без доступа к сети (включая `perimeter: "off"`)
- **THEN** оценка выполняется детерминированно и оффлайн по встроенным политикам Tier 1A и конфигам качества, без активации Tier 1B и Tier 1C

### Requirement: Строгая валидация канонической схемы `.quality-gate.json`
Система MUST поддерживать поля `.quality-gate.json` (`schema_version`, `min_engine_version` — обязательные; `forge`, `profile`, `stacks`, `mode`, `perimeter`, `protect`, `proof_of_done` — опциональные), отказывать fail-closed при неизвестных полях, дубликатах ключей, невалидных `perimeter` (`off`|`repo-hardened`|`full`), `proof_of_done.mode` (`off`|`diff-only`|`receipt`) или `protect.extra_globs`, и поддерживать мягкий маппинг legacy-полей `proof_of_done` из v0.2.

#### Scenario: Валидный полный или минимальный `.quality-gate.json`
- **WHEN** `.quality-gate.json` содержит `schema_version: 1` и `min_engine_version` с опущенными `perimeter`/`proof_of_done.mode`, либо содержит legacy-конфиг v0.2 с `"require_fresh_check": true` и `"run_check_in_stop_hook": false` без `mode`
- **THEN** для нового конфига применяются дефолты `mode: "interactive"`, `perimeter: "off"`, `proof_of_done.mode: "off"`, `protect.test_tamper_guard: "strict"`, `protect.max_new_suppressions: 0`, а legacy-конфиг v0.2 мягко маппится в `receipt` без сбоя CI на базовых коммитах

#### Scenario: Неизвестное поле, дублирующийся ключ или невалидный JSON
- **WHEN** `.quality-gate.json` содержит неизвестное поле, дублирующийся ключ JSON, `schema_version != 1`, невалидный `perimeter`/`proof_of_done.mode`, конфликт `"mode": "off"` с `"require_fresh_check": true` либо синтаксическую ошибку
- **THEN** система возвращает fail-closed `deny`

#### Scenario: Попытка отключить `test_tamper_guard` или задать `extra_mixed_manifests` в v0.1
- **WHEN** `.quality-gate.json` задаёт `"test_tamper_guard": "off"` (или `"warn"`) либо непустой `"extra_mixed_manifests"`
- **THEN** валидация возвращает fail-closed `deny`

#### Scenario: Отказ при фигурных скобках `{...}`, ведущем или хвостовом `/`, обратном слэше и сегментах `.`/`..` в `protect.extra_globs`
- **WHEN** `.quality-gate.json` задаёт запись в `"extra_globs"` с пустой строкой, пробелами, `{...}`, ведущим/хвостовым `/`, `//`, `\`, Windows-диском либо `.`/`..`
- **THEN** валидация возвращает fail-closed `deny`

### Requirement: Разграничение областей `repo` и `global`
Область `repo` (по умолчанию) MUST требовать обычный файл `.quality-gate.json` (не симлинк) в корне репо и применять Tier 1A + активные тиры периметра + конфиги качества. Область `global` MUST NOT читать `.quality-gate.json` и MUST читать машинный конфиг `$HOME/.config/agent-quality-gate/config.json` (игнорируя `XDG_CONFIG_HOME`, не симлинк), возвращая fail-closed `deny`, если активный `--scope global` хук вызван при удалённом или битом конфиге.

#### Scenario: Отсутствие `.quality-gate.json` в области repo
- **WHEN** оценка выполняется в области `repo` без обычного файла `.quality-gate.json`, либо активный хук `--scope global` вызывается при удалённом, повреждённом или являющемся симлинком `$HOME/.config/agent-quality-gate/config.json`
- **THEN** система возвращает fail-closed `deny` с непустой причиной

#### Scenario: Область global не применяет проектный Уровень 2
- **WHEN** оценка выполняется в области `global` при валидном `$HOME/.config/agent-quality-gate/config.json` (`agent-configs` или `strict-home`) для проектного `Makefile` и для глобального пути `~/.claude/settings.json`
- **THEN** для `~/.claude/settings.json` возвращается безусловный `deny`, а `.quality-gate.json` и проектные правила Уровня 2 не применяются

## ADDED Requirements

### Requirement: Машинный конфиг периметра ОС и подкоманда `quality-guard configure`
Подкоманда `quality-guard configure [--global] [--perimeter <preset>] [--proof-of-done <mode>] [--json]` MUST оффлайн и атомарно управлять opt-in периметром: с `--global` обновлять `$HOME/.config/agent-quality-gate/config.json` (`off`|`agent-configs`|`strict-home`) и синхронизировать/удалять глобальный `hooks.json`, а без `--global` обновлять `perimeter` и `proof_of_done.mode` в `.quality-gate.json` и подключённые клиентские хуки без правки `check.sh`/`CODEOWNERS`/`REVIEW.md`/`AGENTS.md`.

#### Scenario: Включение и выключение глобального периметра через `configure --global`
- **WHEN** пользователь запускает `quality-guard configure --global --perimeter agent-configs` (или `strict-home`), а затем `quality-guard configure --global --perimeter off`
- **THEN** первый запуск атомарно создаёт `$HOME/.config/agent-quality-gate/config.json` (без чтения `XDG_CONFIG_HOME`) и записывает глобальный `hooks.json` плагина Antigravity; второй запуск обновляет конфиг на `"off"` и удаляет глобальный `hooks.json` с кодом `0`

#### Scenario: Настройка периметра и `proof_of_done` в репозитории и fail-closed отказ на симлинках или невалидных флагах
- **WHEN** пользователь запускает `quality-guard configure --perimeter repo-hardened --proof-of-done receipt` в подключённом репозитории, либо вызывает `configure` с невалидным пресетом, при симлинке на конфиг или вне Git без `--global`
- **THEN** при валидном вызове обновляются `.quality-gate.json` и подключённые клиентские хуки (включая тир Claude `permissions.deny` и `Stop`) без правки `scripts/check.sh`, `CODEOWNERS`, `REVIEW.md` и `AGENTS.md`; при ошибке или симлинке команда завершается с кодом `2` до первой записи
