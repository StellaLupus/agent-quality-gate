## MODIFIED Requirements

### Requirement: Идемпотентная Strict-by-Default генерация `.quality-gate.json` и оффлайн-шима
Команда `quality-guard init` MUST принимать `--profile` (дефолт из `inspect.recommended_profile`), `--forge`, `--clients` (автодетект `.agents/`/`.claude/`/`.opencode/`/`opencode.json*`; при `0` найденных — без клиентских хуков с подсказкой), `--codeowners`, `--merge-governance`, `--perimeter` (`off`) и `--proof-of-done` (`off`), создавая `.quality-gate.json` без послаблений анти-чита (`max_new_suppressions: 0`, `test_tamper_guard: "strict"`) и `.quality-gate/run-hook.sh` (`0755`).

#### Scenario: Первичная инициализация Strict-by-Default с включённым Proof-of-Done и повторный запуск
- **WHEN** `quality-guard init` запускается без `--profile`/`--perimeter`/`--proof-of-done` (дефолты v0.3: автопрофиль, `perimeter: "off"`, `proof_of_done.mode: "off"`) либо с явными `--perimeter repo-hardened --proof-of-done receipt --forge forgejo --clients agy,claude` (в т.ч. при `umask 0077` и наличии `openspec/`), а затем повторяется
- **THEN** первый запуск создаёт валидный `.quality-gate.json` с текущей `min_engine_version`, выбранными/дефолтными `perimeter` и `proof_of_done.mode`, нулём послаблений анти-чита и `.quality-gate/run-hook.sh` (`0755`), а повторный запуск даёт нулевой дифф

#### Scenario: Сохранение совместимого конфига и fail-closed отказ на битом конфиге, даунгрейде или невалидном `--codeowners`
- **WHEN** `quality-guard init` запускается повторно при совместимом `.quality-gate.json` (например с `perimeter: "repo-hardened"` и `proof_of_done.mode: "receipt"` — как без `--perimeter`/`--proof-of-done`, так и с отличающимися явными флагами), либо при повреждённом/дублирующем ключи конфиге, `min_engine_version` выше бинаря или невалидном `--codeowners`/`--perimeter`/`--proof-of-done`
- **THEN** совместимый валидный `.quality-gate.json` сохраняется без затирания, клиентские хуки всегда рендерятся по эффективным `perimeter` и `proof_of_done.mode` сохранённого конфига (`exit 0`, а при расхождении с явно переданными `--perimeter`/`--proof-of-done` печатается предупреждение с подсказкой `quality-guard configure`); при ошибке схемы/флагов или даунгрейде команда завершается fail-closed с кодом `2` до записи файлов

### Requirement: Финальный merge именованной группы `.agents/hooks.json` и `Edit(/...)` в `.claude/settings.json`
Команда `init` MUST записывать хуки последним шагом только для выбранных/автообнаруженных `--clients` (при `0` найденных — пропуск с подсказкой) по эффективным `perimeter`/`proof_of_done.mode`: в `.agents/hooks.json` — `"quality-gate"` (`PreToolUse`, `Stop` `timeout: 135` при `mode != "off"`); в `.claude/settings.json` — `PreToolUse`, `ConfigChange`, `Edit(/...)` (без `PostToolUse`, `Stop`/`TaskCompleted` при `mode != "off"`); для `opencode` — `.opencode/plugins/quality-gate.ts`.

#### Scenario: Слияние именованных групп `.agents/hooks.json` и `.claude/settings.json` без потери пользовательских правил
- **WHEN** `quality-guard init` запускается: (а) без `--clients` в пустом репо без `.agents/`/`.claude/`/`.opencode/`/`opencode.json*`, (б) без `--clients` в репо с `.agents/`, либо (в) с `--clients agy,claude,opencode --perimeter repo-hardened --proof-of-done receipt` поверх пользовательских правил
- **THEN** в случае (а) клиентские хуки не создаются и выводится подсказка с `--clients`; в случае (б) создаётся только `.agents/hooks.json` без `Stop`; в случае (в) пользовательские правила сохраняются, добавляются `Stop` (`timeout: 135`) и тир-зависимые `Edit(/...)` без `PostToolUse` и без дублирования при повторах

#### Scenario: Fail-closed отказ на симлинках, битом JSON, несовместимых типах полей или невалидном `--clients`
- **WHEN** `quality-guard init` вызывается вне Git-репозитория, с неизвестным клиентом в `--clients`, при симлинке на целевом пути или его предке либо при битом JSON / дублирующихся ключах в `.agents/hooks.json` или `.claude/settings.json`
- **THEN** команда завершается fail-closed с кодом `2` и причиной в stderr на фазе preflight до записи файлов
