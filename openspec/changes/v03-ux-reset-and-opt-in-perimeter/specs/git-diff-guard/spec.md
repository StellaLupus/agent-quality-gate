## MODIFIED Requirements

### Requirement: Режимы выбора диапазона изменений в check-diff
Подкоманда `quality-guard check-diff` SHALL проверять изменения Git-репо оффлайн без внешних diff/textconv-драйверов, сетевого fetch и CLI `-c` (очищая `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_*` и задавая `GIT_PAGER=cat` и `GIT_CONFIG_COUNT=4` для `core.fsmonitor`, `core.quotePath`, `diff.relative`, `log.showSignature` = `false` ради совместимости с `git-ro`): без флагов — `HEAD → index` и `working-tree`, `--staged` — индекс, `--base <ref>` — `merge-base(<ref>, HEAD)..HEAD`.

#### Scenario: Проверка рабочего дерева с застейдженными, незастейдженными и новыми файлами
- **WHEN** `quality-guard check-diff` запускается без флагов (в т.ч. при unborn `HEAD`, `diff.relative=true`, унаследованном `GIT_CONFIG_PARAMETERS` и подложенной в `PATH` обёртке `git-ro`, отклоняющей `-c`), где есть застейдженные, незастейдженные и новые файлы
- **THEN** команда очищает унаследованные `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_*`, не передаёт `-c` в `git`, применяет `GIT_CONFIG_COUNT=4` и корректно проверяет все git-видимые изменения обоих переходов

#### Scenario: Режим --staged проверяет только индекс и поддерживает unborn HEAD
- **WHEN** `quality-guard check-diff --staged` запускается перед коммитом (в т.ч. с `GIT_INDEX_FILE` и unborn `HEAD`) при наличии незастейдженных правок на диске
- **THEN** оценивается исключительно содержимое блобов в индексе

#### Scenario: Режим --base вычисляет PR-дифф от merge-base и совместим со sparse-checkout
- **WHEN** базовая ветка `<ref>` ушла вперёд, локальный индекс использует `sparse-checkout`, и вызывается `quality-guard check-diff --base <ref>` (в т.ч. через `git-ro`)
- **THEN** дифф и сообщения коммитов вычисляются чисто по объектам `merge-base(<ref>, HEAD)..HEAD` без опроса локального индекса и без CLI-флагов `-c`

#### Scenario: Завершение слияния при активном MERGE_HEAD
- **WHEN** во время `git merge` присутствует валидный `MERGE_HEAD` и вызывается `check-diff` или `check-diff --staged`
- **THEN** побайтово совпадающие с любым родителем файлы не считаются новыми нарушениями, а битый/симлинк `MERGE_HEAD` отклоняется с кодом `2`

#### Scenario: Скрытые через skip-worktree или assume-unchanged записи и конфликты слияния
- **WHEN** в локальных режимах (`working-tree` или `--staged`) в индексе присутствуют `skip-worktree`, `assume-unchanged` либо `unmerged` записи
- **THEN** `check-diff` завершается fail-closed с кодом `2` и указанием пути

### Requirement: Трёхуровневая модель кодов выхода check-diff (0 / 2 / 3)
Команда `check-diff` MUST оценивать все изменённые файлы до конца и возвращать `0` при пустом отчёте, `2` (`hard_fail`) при Class A или ошибке/панике и `3` (`review_required`) при Class B (`self_protection_changes` и `protected_changes`), не схлопывая `3` в `2` при `CI=true`/`strict`; пути периметра Tier 1B MUST классифицироваться как `Clean` (`exit 0`) при `perimeter: "off"` и как `self_protection_changes` (`exit 3`) при `repo-hardened` | `full`.

#### Scenario: Чистый дифф кода и крупных бинарных ассетов возвращает код 0
- **WHEN** дифф затрагивает только чистый код, обычные зависимости, не-манифестную прозу/lock, бинарные ассеты с `\0` в первых `8000` байтах либо (при `perimeter: "off"` в базовом конфиге) пути периметра Tier 1B (`.mcp.json`, `.agents/mcp.json`, `.gitattributes`, `.opencode/plugins/custom.ts`)
- **THEN** `check-diff` (включая `--base` в CI) классифицирует их как `Clean` и завершается с кодом выхода `0`

#### Scenario: Безусловное нарушение Class A доминирует над Class B и даёт код 2
- **WHEN** в диффе присутствует голое подавление, необоснованное security-подавление, `test_tamper`, превышение `protect.max_new_suppressions`, `[ci skip]`, битый манифест либо невалидный UTF-8/`> 16 MiB` в кодовом файле
- **THEN** `check-diff` проверяет весь дифф до конца и завершается с кодом выхода `2`

#### Scenario: Изменения B1 и B2 возвращают код 3 даже при CI=true и mode strict
- **WHEN** при пустом Class A и активном `CI=true` (или `"mode": "strict"`) дифф меняет путь Tier 1A (`.quality-gate.json`, `.githooks/pre-commit`), путь Tier 1B при `perimeter: "repo-hardened"`/`"full"` (B1 `self_protection_changes`), либо `quality_configs`, `governance_files`, `protect.extra_globs`, защищённую секцию смешанного манифеста, сабмодуль `160000` или обоснованное security-подавление (B2 `protected_changes`)
- **THEN** `check-diff` завершается с кодом `3` и разделяет находки на `self_protection_changes` и `protected_changes`
