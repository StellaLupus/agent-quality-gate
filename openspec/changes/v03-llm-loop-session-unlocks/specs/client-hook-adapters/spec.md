## MODIFIED Requirements

### Requirement: Оценка shell-инструментов, фонового ввода, специнструментов и ConfigChange
Адаптер MUST проверять shell-тулы (`run_command`, `Bash`, `PowerShell`, `bash`/`shell` с `workdir`) и `manage_task` (`send_input`) через shell-гвард (`list`/`status`/`kill` → `allow`); `NotebookEdit` и `apply_patch`/`patch` MUST проверять пути/код с `deny` на Tier 1A/`quality_configs` (кроме Level 2 из `LLM_LOOP_UNLOCK`); `ConfigChange` MUST блокировать Tier 1A и `skills` в `strict` (кроме репо-`skills` из `LLM_LOOP_UNLOCK`); `PostToolUse` → no-op.

#### Scenario: Перехват shell-команд и инъекции команд через manage_task send_input
- **WHEN** вызывается `run_command`, `Bash`, `PowerShell`, OpenCode `bash`/`shell` (с нарушающей командой, мутирующей командой при `workdir` = `".git"` / `".quality-gate"` / `"../<repo>/.git"`, нестроковым `workdir` вкл. `null`, либо пустым/NUL `workdir`) либо `manage_task` с `Action: "send_input"` (в отличие от `manage_task` `list`/`status`/`kill` и неизвестного `Action`)
- **THEN** нарушающий/неразбираемый shell-ввод, невалидный/нестроковый/`null` `workdir` и неизвестный `Action` получают `deny` (без `force_ask`; для `opencode` — код `1` и причина в stderr), а безопасная команда в валидном `workdir` и `manage_task` `list`/`status`/`kill` разрешаются

#### Scenario: Проверка NotebookEdit и apply_patch с fail-closed отказом на нераспознанном патче
- **WHEN** без активного `LLM_LOOP_UNLOCK` вызывается `NotebookEdit` (с `# noqa`, `@pytest.mark.skip` или защищённым путём) либо `apply_patch`/`patch` с объектом (`patchText`/`patch`/`diff`) или строковым freeform-вводом (по путям Tier 1A, `quality_configs`, смешанным манифестам, симлинкам либо с C-кавычками / без заголовков), либо не-`patch` инструмент со строковым `args`/`input`
- **THEN** кодовые ячейки и все сырые, очищенные от `a/`/`b/` и канонические пути проверяются гвардами с `deny` (без `force_ask`) и fail-closed отказом на нераспознанном патче, конфликтующих ключах или нестроковом/необъектном аргументе; `PostToolUse` в `claude`/`agy` возвращает no-op

#### Scenario: Блокировка подмены настроек в середине сессии через ConfigChange
- **WHEN** в `claude` без активного `LLM_LOOP_UNLOCK` поступает `ConfigChange` для внешнего `policy_settings` или `skills` в `interactive` — против `user_settings`/`project_settings`/`local_settings`, неизвестного `source`, пути Tier 1A или `skills` в `strict`
- **THEN** внешние `policy_settings` и `skills` в `interactive` пропускаются с кодом `0`, а остальные случаи и `skills` в `strict` блокируются с кодом `2` и причиной в stderr

### Requirement: Диспетчеризация read-only инструментов, MCP и неизвестных инструментов
Строго read-only инструменты (без `invoke_subagent`/`send_message`/`define_subagent`/`manage_subagents`/`schedule`/`swarm`) и read-only MCP MUST проходить pre-`load_context` fast-path во всех 3 клиентах; делегирующие инструменты MUST проходить `load_context` без `git -c` и писать Hybrid Baseline при `stop_mode != "off"`; мутирующие MCP/неизвестные тулы MUST проверять путевые ключи (вкл. `filename`, `filenames`, `fileuri`), учитывая активный `LLM_LOOP_UNLOCK` строго для Level 2.

#### Scenario: Беспрепятственное чтение защищённых файлов и текстовые вызовы MCP без ложных отказов
- **WHEN** вызывается строго read-only инструмент (`read_file`, `Read`, `Grep`, `Glob`), read-only MCP (вкл. `ts_search`) либо MCP памяти с текстом `"Makefile"` в `content`/`query`, а также делегирующий инструмент (`invoke_subagent`, `swarm`) при `proof_of_done.mode == "off"` против активного `Stop`
- **THEN** строго read-only вызовы возвращают `allow` по fast-path до `load_context`; делегирующие инструменты возвращают `allow`, записывая Hybrid Baseline строго при `stop_mode != "off"`

#### Scenario: Перехват мутирующего MCP или неизвестного инструмента с защищённым путём в аргументах
- **WHEN** без активного `LLM_LOOP_UNLOCK` не-read-only MCP или неизвестный инструмент передаёт защищённый путь или смешанный манифест в путевом ключе (`path`, `filePath`, `filename`, `filenames`, `fileuri` с `FILE:///repo/%2equality-gate.json`, `file://localhost/repo/.quality-gate.json`, `file:/repo/Cargo.toml`, либо с чужим host `file://evil/x`, `?query`, `#fragment`, битым `%ZZ`/`%00`), в отличие от `HTTPS://example.com/.quality-gate.json`
- **THEN** декодированные пути Tier 1A, `quality_configs`, смешанные манифесты, чужой authority, `?`/`#` и битое percent-кодирование возвращают `deny` (без `force_ask`), `governance_files` — `allow` в `interactive` и `deny` в `strict`, а `http://`/`https://` (в любом регистре) игнорируются

#### Scenario: Fail-closed отказ на неизвестном событии хука или повреждённой структуре аргументов
- **WHEN** во входном JSON отсутствует идентификатор события/инструмента, указано неизвестное событие хука либо поле аргументов инструмента не является JSON-объектом
- **THEN** адаптер возвращает fail-closed отказ в протоколе соответствующего клиента

## ADDED Requirements

### Requirement: Поддержка `LLM_LOOP_UNLOCK` в проектных хуках, unified diff `apply_patch`, `ConfigChange` и контекстные подсказки
Проектные хуки (`--scope repo`) в `agy`, `claude` и `opencode` MUST активировать `LLM_LOOP_UNLOCK` для Level 2 (сохраняя Class A: подавления, `test_tamper`, битые манифесты). В unified diff `apply_patch`/`patch` синтетический `a/`/`b/`-кандидат MUST NOT давать ложный Level 2/manifest отказ при разблокированном пути без `..` и отсутствии реального `a/`/`b/`. При активном `LLM_LOOP_UNLOCK` `Deny`-причины MUST включать адресную подсказку (и MUST NOT упоминать его вне `llm-loop`).

#### Scenario: Unified diff `apply_patch` (`a/Makefile`, `a/Cargo.toml`), MCP, `ConfigChange 'skills'` и сохранение Class A
- **WHEN** на ходе исполнителя (`LLM_LOOP_RUN=1`, `LLM_LOOP_ROLE=executor`, `LLM_LOOP_TURN=t1`) активен `LLM_LOOP_UNLOCK='["Makefile","Cargo.toml",".claude/skills/**","scripts/check.sh"]'` и поступают: (а) OpenCode `patch`/`apply_patch` с unified diff `--- a/Makefile` / `+++ b/Makefile` и `--- a/Cargo.toml` / `+++ b/Cargo.toml` (вкл. поле `cwd`, отличное от рабочего каталога процесса, при отсутствии реального `a/`/`b/` на диске) — против `a/../Makefile` из подкаталога `sub`, реального `a/Makefile`, создания нового файла в существующем каталоге/симлинке `a/` (`--- /dev/null` / `+++ a/Makefile`, в т.ч. при существующем корневом `Makefile`) и Tier 1A `a/.quality-gate.json`; (б) мутирующий MCP по `Cargo.toml` — против `crates/foo/Cargo.toml`; (в) Claude `ConfigChange` `source="skills"` для `.claude/skills/foo/SKILL.md` — против `~/.claude/skills/foo/SKILL.md`; (г) правка `scripts/check.sh` с голым `# shellcheck disable=SC2086` или `#[ignore]`
- **THEN** валидные unified diff для `Makefile`/`Cargo.toml`, MCP по `Cargo.toml` и внутрирепозиторный `ConfigChange 'skills'` получают `allow`, а `a/../Makefile`, существующий/симлинк `a/`, Tier 1A, `crates/foo/Cargo.toml`, глобальный `~/.claude/skills/...` и Class A в разблокированном файле получают безусловный `deny`

#### Scenario: Адресные контекстные подсказки в `Deny`-причинах строго при активном `LLM_LOOP_UNLOCK`
- **WHEN** при активном `LLM_LOOP_UNLOCK` поступает отказ: (а) на Tier 1A пути (`.agents/hooks.json`, `.git/config`, `rm -rf .agents`), (б) на `skills/a.md` или `plugins/quality-gate/run-hook.sh` при голом паттерне `"skills"` / `"plugins/quality-gate"`, (в) на `sub/Makefile` или `crates/foo/Cargo.toml` при `"Makefile"` / `"Cargo.toml"`, (г) на `scripts/lib/a.sh` при `"scripts/*"` — в отличие от обычного `Deny` на `Makefile` вне `llm-loop` (без `LLM_LOOP_RUN`)
- **THEN** в случаях (а)–(г) причина `deny` содержит адресную подсказку (Tier 1 не разблокируется; использовать `dir/` или `dir/**`; repo-root-relative путь или `**/name`; `*` не пересекает `/`), а вне `llm-loop` причина `deny` не упоминает `LLM_LOOP_UNLOCK`
