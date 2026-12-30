## MODIFIED Requirements

### Requirement: Детерминированная профильная генерация `scripts/check.sh` и настройка `.githooks`
При отсутствии `scripts/check.sh` `init` MUST генерировать его (`0755`) детерминированно по файлам репо и `--profile` (с runtime-резолвером `.venv/bin`/`uv run --no-sync`/`./node_modules/.bin`/`./gradlew`, пропуском линтера на `0` файлов в `brownfield-ratchet` и `exit 0` заглушкой для пустого репо) без перезаписи своего скрипта; `.githooks/*` ставятся с POSIX-поиском бинаря, где `pre-commit` всегда блокирует код `2`, блокирует код `3` в `strict`/автономном режиме и предупреждает в `interactive`.

#### Scenario: Детерминированный `scripts/check.sh` по профилям, пустой репо и чистый пропуск на `0` файлов в `brownfield-ratchet`
- **WHEN** `quality-guard init --profile brownfield-ratchet` (или `wrap-freeze` / `greenfield-strict`) запускается в репозитории без `scripts/check.sh` (со сконфигурированным стеком, с пустым репозиторием без стеков, либо со своим пользовательским `scripts/check.sh`)
- **THEN** для стекового проекта скрипт включает все сконфигурированные проверки с экранированием путей и runtime-раннерами (в `brownfield-ratchet` фильтруя `--diff-filter=ACMRT` относительно `stack.root` и не вызывая линтер с `0` аргументов), для пустого репо генерирует проходящую заглушку (`exit 0` с маркером предупреждения), `init` предупреждает о неустановленных локально бинарях, а существующий `scripts/check.sh` никогда не перезаписывается

#### Scenario: Совместимость с активными менеджерами git-хуков, `core.hooksPath` и linked worktrees
- **WHEN** `quality-guard init` запускается в репозитории с `prek.toml`, `lefthook*.yml`/`yaml`, `.pre-commit-config.yaml`/`yml`, `hk.pkl`, непустым сторонним эффективным `core.hooksPath` или в linked worktree без `extensions.worktreeConfig`, в отличие от обычного репозитория без них
- **THEN** в первом случае `core.hooksPath` не перезаписывается и печатается инструкция интеграции, а в обычном репозитории создаются чистые POSIX `.githooks/pre-commit` (`check-diff --staged`) и `.githooks/commit-msg` (`check-commit-msg "$1"`) (`0755`) с цепочкой поиска `quality-guard` и `core.hooksPath = .githooks`

#### Scenario: Обработка кодов `0 / 2 / 3` в управляемом `.githooks/pre-commit`
- **WHEN** в репозитории с управляемыми `.githooks/*` через реальный `git commit` коммитятся: (а) нарушение Class A (`# noqa`) или `[ci skip]`, (б) первичный онбординг `bootstrap_init` или правка защищённого конфига (`Makefile`) в локальном интерактивном окружении, либо (в) правка защищённого конфига при `QUALITY_GATE_FAIL_ON_PROTECTED=1|true|yes|on`, не-`interactive` `QUALITY_GUARD_MODE` или истинном `CI`/`LLM_LOOP_RUN`/`AGY_AUTONOMOUS`
- **THEN** в случае (а) коммит безусловно отклоняется с кодом `2`; в случае (б) `pre-commit` печатает отчёт `check-diff` и предупреждение в `stderr` и завершается с кодом `0` (позволяя закоммитить онбординг или конфиг без `--no-verify`); в случае (в) коммит отклоняется с кодом `3`
