## MODIFIED Requirements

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
