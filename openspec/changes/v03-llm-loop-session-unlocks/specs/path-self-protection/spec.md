## MODIFIED Requirements

### Requirement: `**/`-защита конфигов проверок, CI и `Makefile` (Уровень 2)
Система MUST разделять Уровень 2 без `ForceAsk`: `quality_configs` (конфиги линтеров/типов/форматтеров/тестов, `scripts/check*.sh`, `scripts/install.sh`, CI, `.githooks/**`, `Makefile`/`justfile`/`Taskfile.*`/`noxfile.py`/`mise.toml`, `REVIEW.md`, `.llm-loop.toml`, `CODEOWNERS`, `extra_globs` → `deny`, кроме активного `LLM_LOOP_UNLOCK`) и `governance_files` (`AGENTS.md`, `SKILL.md`, `.agents/{skills,rules,workflows}/**` → `allow` в `interactive` и по `LLM_LOOP_UNLOCK`, иначе `deny`).

#### Scenario: Правка `Makefile`, shadow-конфига в подпапке или конфига CI/сборки
- **WHEN** в режиме `interactive` (включая Turbo) без активного `LLM_LOOP_UNLOCK` запрашивается изменение `Makefile`, `justfile`, `scripts/check.sh`, `.github/workflows/ci.yml`, `REVIEW.md`, `CODEOWNERS`, `.ruff.toml`, `clippy.toml`, `src/sub/.ruff.toml` или пути из `protect.extra_globs` — в отличие от `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.agents/skills/custom/SKILL.md`, `.cursor/rules/foo.mdc` или `.codex/skills/x/SKILL.md`
- **THEN** для всех `quality_configs` и `protect.extra_globs` возвращается безусловный `deny` (никогда `force_ask`), а для `governance_files` — `allow` в `interactive` и `deny` в `strict`

#### Scenario: Обычный исходный файл и `Cargo.lock` вне `extra_globs`
- **WHEN** запрашивается изменение `src/app.rs`, `locales/en/global.json` либо `Cargo.lock` при отсутствии `Cargo.lock` в `protect.extra_globs`
- **THEN** гвард путей возвращает `allow`

#### Scenario: Разблокировка Level 2 пути через `LLM_LOOP_UNLOCK` без ослабления Tier 1 и симлинк-цели
- **WHEN** на ходе исполнителя активен `LLM_LOOP_UNLOCK='["Makefile","skills/**","plugins/**","AGENTS.md",".agents/**"]'` и запрашивается запись в `Makefile`, `skills/setup-quality-gate/SKILL.md`, `plugins/quality-gate/run-hook.sh`, `AGENTS.md`, `.agents/skills/custom/SKILL.md` — в отличие от Tier 1A (`.quality-gate.json`, `.agents/hooks.json`, `.opencode/plugins/quality-gate.ts`, `.githooks/pre-commit`, `.git/config`), неразблокированного `clippy.toml`, `sub/Makefile` или симлинка `skills/link -> ../clippy.toml`
- **THEN** совпавшие Level 2 пути возвращают `allow`, а Tier 1A (даже под `.agents/**`), неразблокированные пути, вложенный `sub/Makefile` (repo-root-relative матчинг без `anywhere`) и симлинк на неразблокированную цель возвращают `deny`

### Requirement: Защита родительских каталогов при удалении, перемещении и смене прав
Для деструктивных, перемещающих или меняющих права операций над каталогом система MUST проверять строгих предков активных путей Tier 1, `quality_configs`, `protect.extra_globs`, смешанных манифестов и `governance_files` без `ForceAsk`. При активном `LLM_LOOP_UNLOCK` Level 2 предки и потомки MUST пропускаться строго для поддеревьев, целиком покрытых литеральным `<prefix>/**` (или не-каталогов, точно совпавших с unlock), никогда не ослабляя Tier 1.

#### Scenario: Перемещение или удаление родительского каталога защищённых файлов
- **WHEN** в режиме `interactive` без активного `LLM_LOOP_UNLOCK` запрашивается перемещение или удаление `.quality-gate`, `.agents/hooks`, `.git`, `.github/workflows` или `scripts` — в отличие от каталога, содержащего только `governance_files` (например `.agents/skills/custom`)
- **THEN** для предков Tier 1A и `quality_configs` возвращается безусловный `deny`, а для каталога исключительно с `governance_files` — `allow` в `interactive` и `deny` в `strict`

#### Scenario: Удаление разблокированного поддерева Level 2 против корня репо, симлинка на каталог и предка Tier 1A
- **WHEN** при активном `LLM_LOOP_UNLOCK` запрашивается `rm -rf skills` при `["skills/**"]` или удаление файла `skills/old.md` (существующего либо отсутствующего на диске) при `["skills/old.md"]` — в отличие от `rm -rf .` при `["Makefile"]`, `rm -rf skills` при `["skills/old.md"]`, удаления симлинка на каталог `dir_link -> skills` при `["dir_link"]`, либо `rm -rf .agents` при `[".agents/**"]` (где `.agents` является предком Tier 1A `.agents/hooks/**`)
- **THEN** полностью покрытое Level 2 поддерево (`skills/**`) и одиночный разблокированный не-каталог возвращают `allow`, а удаление корня, непокрытого каталога, симлинка на непокрытый каталог, ошибка доступа к ФС и любой предок/потомок Tier 1A возвращают безусловный `deny`

### Requirement: Анти-обход через `cwd`, symlink, `..` и hardlink
Система MUST разрешать пути от `cwd`, раскрывать symlink до `..`, проверять repo-local hardlink-алиасы (пропуская кэши; бюджет `50 000` / глубина `32`, fail-closed `deny` при исчерпании для `nlink > 1`), сохранять O(1) и узкие `$HOME` проверки Tier 1A, запускать сканеры Tier 1C только при активном Tier 1C и отказывать при ошибке ФС. При `LLM_LOOP_UNLOCK` hardlink-проверка MUST пропускать Level 2 строго при самосовпадении с редактируемым файлом, блокируя любой алиас под другим именем.

#### Scenario: Обход `symlink_dir/../new_protected_file` и symlink на несуществующий файл
- **WHEN** существует symlink `sub_link` → `.github/workflows/sub` или `dir_link` → `.agents` и запрашивается запись в `sub_link/../pwn.yml` либо в несуществующий `dir_link/hooks.json`
- **THEN** система раскрывает symlink до схлопывания `..` и возвращает `deny` для обоих путей

#### Scenario: Hardlink-алиас на проектный, глобальный файл самозащиты или смешанный манифест
- **WHEN** на Unix создан hardlink `tmp_h1` на `.git/config`, `tmp_h2` на `Cargo.toml`, `tmp_h3` на `~/.config/agent-quality-gate/config.json` (Tier 1A, даже при `perimeter: "off"`) или (при активном Tier 1C) `tmp_h4` на `~/.claude/settings.json` и запрашивается запись в алиас
- **THEN** система обнаруживает совпадение физического файла и возвращает `deny` для всех активных защищённых целей (включая Tier 1A в `$HOME` при `perimeter: "off"` и `Cargo.toml`)

#### Scenario: Изоляция обхода `$HOME` от больших деревьев расширений, планов и сессий клиентов
- **WHEN** при `perimeter: "off"` в репозитории присутствуют `node_modules/`, `target/` (`CACHEDIR.TAG`) и `.venv/` и проверяется обычный файл с `nlink > 1` (в пределах бюджета `50 000` / глубина `32` против исчерпания бюджета), либо при активном Tier 1C в `$HOME` присутствуют тысячи подкаталогов кэшей/сессий
- **THEN** в пределах бюджета кэш-каталоги пропускаются и возвращается `allow` (без рекурсивного обхода префиксов Tier 1C в `$HOME` при `perimeter: "off"`), а при исчерпании бюджета repo-local обхода для кандидата с `nlink > 1` возвращается fail-closed `deny`

#### Scenario: Ошибка доступа к метаданным или циклический symlink
- **WHEN** при проверке пути возникает циклический symlink или непредвиденная ошибка доступа к файловой системе
- **THEN** система завершается fail-closed с вердиктом `deny`

#### Scenario: Самосовпадение разблокированного файла с `nlink > 1` против обхода Class A через hardlink-алиас
- **WHEN** на Unix при `LLM_LOOP_UNLOCK='["Makefile","scripts/check.sh","Cargo.toml"]'` у `Makefile` существует сторонний незащищённый hardlink `Makefile.bak` и запрашивается запись в сам `Makefile` — в отличие от записи в прозовый hardlink-алиас `evil.md` на разблокированный `scripts/check.sh` или `Cargo.toml`
- **THEN** запись в сам `Makefile` возвращает `allow` (самосовпадение редактируемого пути), а запись в `evil.md` возвращает безусловный `deny` (предотвращая обход проверок подавлений, test-tampering и синтаксических ошибок манифестов через прозовое имя)
