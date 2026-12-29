# Repo Onboarding Init Specification (Delta)

## MODIFIED Requirements

### Requirement: Нативный синтаксис `CODEOWNERS` трёх форджей, `REVIEW.md`/`AGENTS.md` и флаг `--merge-governance`
Отсутствующие `CODEOWNERS` (`github` — `/` в корне и `**/` вглубь, не перекрывая корневой/`docs/CODEOWNERS`; `forgejo` — Go-regex без `/`; `gitverse` — пути без `/`; владелец из `--codeowners`, иначе `@CHANGE-ME-OWNER` + хинт `origin`), `REVIEW.md` и `AGENTS.md` MUST создаваться с маркерами `quality-gate` (включая `scripts/install.sh`, `build.gradle*` и раннеры/хуки Уровня 2); чужие файлы сохраняются без `--merge-governance` и дополняются блоком (`exit 2` на битых маркерах) с ним.

#### Scenario: Нативный Go-regex `CODEOWNERS` для Forgejo, подсказка из `origin`, повторный `--codeowners` и шаблон `REVIEW.md`
- **WHEN** `quality-guard init --forge forgejo` запускается без `--codeowners` в UI-репозитории без `CODEOWNERS`, `REVIEW.md` и `AGENTS.md` при `remote.origin.url = ssh://git@forgejo.local:2222/my-org/web.git`, а затем запускается `quality-guard init --forge forgejo --codeowners @my-org/core`
- **THEN** первый запуск создаёт `.forgejo/CODEOWNERS` с якорёнными Go-регулярками без `/` (`^\.forgejo/`, `(^|/)scripts/check[^/]*\.sh$`, `(^|/)scripts/install\.sh$`, `(^|/)build\.gradle(\.kts)?$`, standalone-раннеры и конфиги хуков/линтеров Уровня 2), `@CHANGE-ME-OWNER`, подсказкой `@my-org` и маркерами `# BEGIN/END quality-gate`, плюс `AGENTS.md` и `REVIEW.md` (`Nit <= 5`, `file:line`, 5 гейтов Уровня 4 и `ui-design`), а второй запуск идемпотентно заменяет `@CHANGE-ME-OWNER` на `@my-org/core` внутри собственного блока без требования `--merge-governance`

#### Scenario: Уважение чужих `REVIEW.md`, `AGENTS.md`, `CODEOWNERS` (включая корневой на GitHub) и отказ на битых маркерах
- **WHEN** в репозитории уже существуют пользовательские `REVIEW.md`, `AGENTS.md` и `CODEOWNERS` (включая корневой `CODEOWNERS` на `github`) без маркеров `quality-gate` (либо с незакрытым/дублирующимся маркером `BEGIN quality-gate`), и запускается `quality-guard init` без `--merge-governance`, а затем с `--merge-governance`
- **THEN** без `--merge-governance` чужие файлы остаются побайтово нетронутыми (и `.github/CODEOWNERS` не создаётся поверх существующего корневого `CODEOWNERS`); с `--merge-governance` валидные файлы дополняются блоком (`<!-- BEGIN/END quality-gate -->` в Markdown, `# BEGIN/END quality-gate` в конец `CODEOWNERS`), а при битых маркерах команда завершается с кодом `2`

## ADDED Requirements

### Requirement: Идемпотентная генерация самодостаточного CI-воркфлоу форджа и защита от дублирования `ci-gate`
Команда `quality-guard init` MUST генерировать до записи клиентских хуков самодостаточный `<forge>/workflows/quality-gate.yml` с маркером `# managed-by: quality-guard` (`policy-guard` + `ci-security` + агрегатор `ci-gate` без вызова `scripts/check.sh`), переименовывая ключ и `name:` агрегатора в `quality-gate` с предупреждением при наличии `ci-gate` в другом workflow репо и сохраняя побайтово существующий пользовательский `quality-gate.yml` без этого маркера.

#### Scenario: Первичная генерация `quality-gate.yml` для трёх форджей до клиентских хуков и идемпотентный повторный запуск
- **WHEN** `quality-guard init` запускается в репозитории без существующих CI-воркфлоу с `--forge github`, `--forge forgejo` или `--forge gitverse`, а затем вызывается повторно с теми же параметрами
- **THEN** первый запуск создаёт соответственно `.github/workflows/quality-gate.yml`, `.forgejo/workflows/quality-gate.yml` или `.gitverse/workflows/quality-gate.yml` (`0644`, первая строка `# managed-by: quality-guard`, `QUALITY_GUARD_VERSION` версии бинаря, jobs `policy-guard`, `ci-security` и `ci-gate`, без вызова `./scripts/check.sh`) строго до записи `.agents/hooks.json`, `.claude/settings.json` и `.opencode/plugins/quality-gate.ts`, после чего `quality-guard inspect` оценивает `ci_security` как `strong`, а повторный `init` не переименовывает собственный `ci-gate` и завершается с кодом `0` и нулевым диффом

#### Scenario: Сосуществование с существующим `ci-gate` (по ключу или `name:`) в чужом workflow, уважение чужого `quality-gate.yml` и отказ на симлинках
- **WHEN** в репозитории уже есть `.github/workflows/ci.yml` (или `.forgejo/workflows/ci.yml`) с job `ci-gate` либо `name: ci-gate`, либо уже существует пользовательский `<forge>/workflows/quality-gate.yml` без заголовка `# managed-by: quality-guard` (включая `CRLF` переводы строк), либо путь `<forge>/workflows/quality-gate.yml` (или его родительский каталог) является симлинком или хардлинком (`nlink > 1`)
- **THEN** при внешнем `ci-gate` создаётся `quality-gate.yml` с ключом и `name:` агрегатора `quality-gate` вместо дублирующегося `ci-gate` и печатается предупреждение-инструкция по Required Checks; пользовательский `quality-gate.yml` без маркера сохраняется побайтово нетронутым с предупреждением; а при симлинке или хардлинке `init` завершается fail-closed с кодом `2` на preflight-фазе до записи любых файлов
