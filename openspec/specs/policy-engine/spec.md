# Policy Engine Specification

## Purpose

Определяет двухуровневую модель политик `quality-guard`: встроенные неотключаемые инварианты ядра (Уровень 1), строгую загрузку и валидацию канонической схемы `.quality-gate.json` (Уровень 2), проверку `min_engine_version`, разграничение областей `repo`/`global` и монотонность режима выполнения.

## Requirements

### Requirement: Встроенные неотключаемые инварианты ядра (Уровень 1)
Система MUST хранить базовые реестры политик внутри исполняемого артефакта и MUST отклонять любые попытки ослабить или отключить Уровень 1 через `.quality-gate.json` (самозащиту, анти-обход путей, запрет обхода git-хуков/CI/раннеров, голые подавления и security-подавления без обоснования).

#### Scenario: Попытка ослабить инвариант через проектный конфиг
- **WHEN** `.quality-gate.json` указывает путь самозащиты в `protect.ignore_suppression_paths` либо голое/security-подавление в `protect.allowed_suppressions`
- **THEN** система сохраняет безусловный отказ `deny` для правил Уровня 1 и отклоняет недопустимое исключение

#### Scenario: Автономная работа без внешних файлов политик
- **WHEN** движок запускается в изолированном каталоге без внешних файлов реестров и без доступа к сети
- **THEN** оценка выполняется детерминированно и оффлайн по встроенным политикам

### Requirement: Строгая валидация канонической схемы `.quality-gate.json`
Система MUST поддерживать каноническую схему `.quality-gate.json` (`schema_version`, `min_engine_version` — обязательные; `forge`, `profile`, `stacks`, `mode`, `protect`, `proof_of_done` — опциональные) и MUST давать fail-closed `deny` при неизвестных полях, дубликатах ключей, `schema_version != 1`, непустом `protect.extra_mixed_manifests`, `protect.test_tamper_guard != "strict"` и невалидных `protect.extra_globs` (пустых, пробельных, с `{`/`}`, `\`, `/`-краями, `.`/`..` или `//`).

#### Scenario: Валидный полный или минимальный `.quality-gate.json`
- **WHEN** `.quality-gate.json` содержит `schema_version: 1` и `min_engine_version`, с опциональными блоками `forge`, `profile`, `stacks`, `mode`, `protect` (с чистыми относительными плоскими глобами без `{...}` в `extra_globs`), `proof_of_done` либо без них
- **THEN** конфигурация принимается, а для опущенных полей применяются строгие значения по умолчанию (`mode: "interactive"`, `protect.test_tamper_guard: "strict"`, `protect.max_new_suppressions: 0`, пустые списки исключений)

#### Scenario: Неизвестное поле, дублирующийся ключ или невалидный JSON
- **WHEN** `.quality-gate.json` содержит неизвестное поле (в корне или во вложенном объекте), дублирующийся ключ JSON, `schema_version != 1` либо синтаксическую ошибку
- **THEN** система возвращает fail-closed `deny`

#### Scenario: Попытка отключить `test_tamper_guard` или задать `extra_mixed_manifests` в v0.1
- **WHEN** `.quality-gate.json` задаёт `"test_tamper_guard": "off"` (или `"warn"`) либо непустой `"extra_mixed_manifests"`
- **THEN** валидация возвращает fail-closed `deny`

#### Scenario: Отказ при фигурных скобках `{...}`, ведущем или хвостовом `/`, обратном слэше и сегментах `.`/`..` в `protect.extra_globs`
- **WHEN** `.quality-gate.json` задаёт запись в `"extra_globs"` с пустой строкой, краевыми пробелами, синтаксисом альтернации `"openspec/{config*,schemas/**}"`, ведущим или хвостовым слэшем (`"/skills/**"`, `"skills/"`), пустым сегментом `"skills//foo"`, обратным слэшем `"skills\\**"`, Windows-диском `"C:/foo"` либо сегментами `"./skills/**"` или `"../foo"`
- **THEN** валидация возвращает fail-closed `deny`, не допуская ни тихого отключения проверки перекрытий shell-глобов, ни заведомо несовпадающих с repo-relative путями паттернов

### Requirement: Разграничение областей `repo` и `global`
Область `repo` (и опущенная область по умолчанию) MUST требовать валидный обычный файл `.quality-gate.json` (не символическую ссылку) в корне репозитория и применять Уровень 1 + Уровень 2 (при отсутствии файла, любой символической ссылке или специальном файле — fail-closed `deny`). Область `global` MUST NOT читать `.quality-gate.json` и MUST применять строго Уровень 1.

#### Scenario: Отсутствие `.quality-gate.json` в области repo
- **WHEN** оценка выполняется в области `repo` для репозитория без `.quality-gate.json` либо где `.quality-gate.json` является символической ссылкой (как битой, так и ведущей на существующий файл) или не является обычным файлом
- **THEN** система возвращает fail-closed `deny` с непустой причиной

#### Scenario: Область global не применяет проектный Уровень 2
- **WHEN** оценка выполняется в области `global` в каталоге с `.quality-gate.json` или без него для обычного проектного конфига Уровня 2 (например `Makefile`) и для глобального пути самозащиты (`~/.claude/settings.json`)
- **THEN** для `~/.claude/settings.json` возвращается безусловный `deny`, а `.quality-gate.json` и проектные правила Уровня 2 не применяются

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
