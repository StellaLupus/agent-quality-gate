## MODIFIED Requirements

### Requirement: Идемпотентная Strict-by-Default генерация `.quality-gate.json` и оффлайн-шима
Команда `quality-guard init` MUST принимать опциональные `--profile` (дефолт из `inspect.recommended_profile`), `--forge`, `--clients` (автодетект существующих конфигов клиентов), `--codeowners`, `--merge-governance`, `--perimeter` (дефолт `off`) и `--proof-of-done` (дефолт `off`), создавать `.quality-gate.json` без послаблений анти-чита (`max_new_suppressions: 0`, `test_tamper_guard: "strict"`) и `.quality-gate/run-hook.sh` (`0755`), сохраняя совместимый конфиг и отказывая на даунгрейде.

#### Scenario: Первичная инициализация Strict-by-Default с включённым Proof-of-Done и повторный запуск
- **WHEN** `quality-guard init` запускается без `--profile`/`--perimeter`/`--proof-of-done` (дефолты v0.3: автопрофиль, `perimeter: "off"`, `proof_of_done.mode: "off"`) либо с явными `--perimeter repo-hardened --proof-of-done receipt --forge forgejo --clients agy,claude` (в т.ч. при `umask 0077` и наличии `openspec/`), а затем повторяется
- **THEN** первый запуск создаёт валидный `.quality-gate.json` с текущей `min_engine_version`, выбранными/дефолтными `perimeter` и `proof_of_done.mode`, нулём послаблений анти-чита и `.quality-gate/run-hook.sh` (`0755`), а повторный запуск даёт нулевой дифф

#### Scenario: Сохранение совместимого конфига и fail-closed отказ на битом конфиге, даунгрейде или невалидном `--codeowners`
- **WHEN** `quality-guard init` запускается при совместимом валидном `.quality-gate.json`, либо при повреждённом/дублирующем ключи конфиге, `min_engine_version` выше бинаря или невалидном `--codeowners`/`--perimeter`/`--proof-of-done`
- **THEN** совместимый валидный `.quality-gate.json` сохраняется без затирания пользовательских полей (`exit 0`), а при ошибке схемы/флагов или даунгрейде команда завершается fail-closed с кодом `2` до записи файлов

### Requirement: Финальный merge именованной группы `.agents/hooks.json` и `Edit(/...)` в `.claude/settings.json`
Команда `init` MUST записывать клиентские конфиги последним шагом только для выбранных/автообнаруженных `--clients`: в `.agents/hooks.json` — `"quality-gate"` (`PreToolUse`, и `Stop` `timeout: 135` только при `proof_of_done.mode != "off"`); в `.claude/settings.json` — `PreToolUse`, `ConfigChange`, тир-зависимые `Edit(/...)` (без `PostToolUse`; `Stop`/`TaskCompleted` только при `mode != "off"`); для `opencode` — `.opencode/plugins/quality-gate.ts`.

#### Scenario: Слияние именованных групп `.agents/hooks.json` и `.claude/settings.json` без потери пользовательских правил
- **WHEN** `quality-guard init` запускается без `--clients` в репо с `.agents/` (без `Stop`), либо с `--clients agy,claude,opencode --perimeter repo-hardened --proof-of-done receipt` при существующих пользовательских группах `"lint-checker"` и правилах Claude
- **THEN** пользовательские правила сохраняются, неиспользуемые клиенты не создаются, при `proof_of_done.mode == "off"` не добавляются `Stop`/`TaskCompleted`/`PostToolUse`, а при `mode != "off"` добавляются `Stop` (`timeout: 135`) и тир-зависимые `Edit(/...)` без `PostToolUse` и без дублирования при повторах

#### Scenario: Fail-closed отказ на симлинках, битом JSON, несовместимых типах полей или невалидном `--clients`
- **WHEN** `quality-guard init` вызывается вне Git-репозитория, с неизвестным клиентом в `--clients`, при симлинке на целевом пути или его предке либо при битом JSON / дублирующихся ключах в `.agents/hooks.json` или `.claude/settings.json`
- **THEN** команда завершается fail-closed с кодом `2` и причиной в stderr на фазе preflight до записи файлов
