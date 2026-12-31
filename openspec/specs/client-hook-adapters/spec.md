# Client Hook Adapters Specification

## Purpose

Определяет детерминированный оффлайн-разбор JSON-событий хуков клиентов Antigravity (`agy`), Claude Code (`claude`) и OpenCode (`opencode`), разрешение рабочего каталога и области политики (`--scope repo|global`) и связывание вызовов инструментов с защитными проверками ядра.

## Requirements

### Requirement: Разрешение рабочего контекста и области политики (--scope repo|global)
При `PreToolUse` во всех 3 адаптерах (`agy`, `claude`, `opencode`) строго read-only инструменты и read-only MCP MUST проходить безусловный fast-path **до** `find_repo_root` и загрузки политики; для остальных инструментов в `repo` корень Git MUST находиться чистым обходом ФС без `git -c` (немедленный `Err` на битом/симлинк `.git`, валидация worktree/submodule, отказ на bare-репо/`--separate-git-dir`), а в `global` — загружаться `$HOME/.config/agent-quality-gate/config.json`.

#### Scenario: Оценка в области repo внутри подкаталога репозитория и отказ вне Git или без конфига
- **WHEN** мутирующий `PreToolUse` вызывается в подкаталоге обычного репо, linked worktree (`commondir` + обратный `gitdir`) или submodule (`.../.git/modules/...`) — в отличие от запуска вне Git, внутри `.git/`, в bare-репо, при симлинк/битом `.git` (даже внутри родительского валидного репо), произвольном `--separate-git-dir`, отсутствующем/симлинк `.quality-gate.json` или старой версии бинаря
- **THEN** в валидном рабочем дереве корень репо определяется чистым обходом ФС без запуска `git`, а при невалидном/симлинк `.git` немедленно (без подъёма к родителю) возвращается fail-closed отказ в протоколе клиента

#### Scenario: Оценка в области global вне Git-репозитория и невалидный относительный cwd
- **WHEN** `quality-guard hook` вызывается с `--scope global` при валидном `$HOME/.config/agent-quality-gate/config.json` (`off` либо `agent-configs`/`strict-home`), либо при удалённом/битом машинном конфиге, либо с пустым/относительным полем `cwd`
- **THEN** при валидном `cwd` и `global_perimeter: "off"` возвращается no-op `allow`, при активном пресете применяются только глобальные правила без `.quality-gate.json`, а при удалённом/битом `config.json` или невалидном `cwd` возвращается fail-closed отказ

#### Scenario: Read-only fast-path до загрузки контекста и работа с обёрткой `git-ro` без `-c`
- **WHEN** `quality-guard hook --client <agy|claude|opencode>` вызывается на `PreToolUse` для строго read-only инструмента (`read_file`, `Read`, `read`, `grep_search`, `list_dir`) или read-only MCP при подложенной в `PATH` обёртке `git-ro`, отклоняющей `-c` (независимо от `proof_of_done.mode`)
- **THEN** адаптер безусловно возвращает разрешающий вердикт до `find_repo_root` и `load_context` без запуска `git`

### Requirement: Оценка стандартных файловых мутаций (запись и частичная правка)
Для инструментов записи, дописывания и замены текста в файлах (`write_file`, `Write`, `write`, `edit_file`, `Edit`, `MultiEdit`, `edit`, `multiedit`) адаптер MUST реконструировать состояние файла *до* и *после* (включая `Append: true` до `16 MiB`, последовательные замены и параллельные непересекающиеся `Edits` в `edit_file`) и проверять пути, смешанные манифесты, подавления и test-tampering как по переданному, так и по каноническому пути цели симлинка, возвращая строжайший вердикт.

#### Scenario: Перезапись, режим Append, симлинк-маскировка и пакетные замены MultiEdit или edit_file
- **WHEN** агент вызывает запись или пакетную правку файла — включая `Append: true`, склеивающее `# no` и `qa`, пакет последовательных замен `MultiEdit`, непересекающийся набор `Edits` / одиночный replace-all в `edit_file`, либо запись через симлинк с прозовым именем (`notes.md -> src/lib.rs`, `link.txt -> Cargo.toml`)
- **THEN** адаптер строит итоговое содержимое файла, раскрывает симлинк и применяет проверки путей, смешанных манифестов, подавлений и test-tampering к обоим путям, возвращая наиболее строгий вердикт по возможностям клиента и режиму (`interactive` или `strict`)

#### Scenario: Неприменимый фрагмент замены, пересечение диапазонов, превышение 16 MiB или битый манифест
- **WHEN** в инструменте правки отсутствует обязательный путь/текст, одновременно переданы одиночная замена и список `Edits` (либо пустой список), искомый фрагмент пуст, не найден, пересекается в `edit_file` или неоднозначен при одиночной замене `Edit`, файл *до* или *после* `Append` превышает `16 MiB` либо правка ломает синтаксис смешанного манифеста
- **THEN** адаптер возвращает безусловный fail-closed отказ `deny` в протоколе клиента (даже в режиме `interactive`)

### Requirement: Оценка shell-инструментов, фонового ввода, специнструментов и ConfigChange
Адаптер MUST проверять shell-тулы (`run_command`, `Bash`, `PowerShell`, `bash`/`shell` с `workdir`) и `manage_task` (`send_input`) через shell-гвард (`list`/`status`/`kill` → `allow`, неизвестный `Action` → `deny`); `NotebookEdit` и `apply_patch`/`patch` (вкл. freeform) MUST проверять пути и код с `deny` на Tier 1A/`quality_configs` без `force_ask`; `ConfigChange` в `claude` MUST блокировать Tier 1A и активные конфиги периметра; `PostToolUse` в `claude`/`agy` MUST возвращать разрешающий no-op.

#### Scenario: Перехват shell-команд и инъекции команд через manage_task send_input
- **WHEN** вызывается `run_command`, `Bash`, `PowerShell`, OpenCode `bash`/`shell` (с нарушающей командой, мутирующей командой при `workdir` = `".git"` / `".quality-gate"` / `"../<repo>/.git"`, нестроковым `workdir` вкл. `null`, либо пустым/NUL `workdir`) либо `manage_task` с `Action: "send_input"` (в отличие от `manage_task` `list`/`status`/`kill` и неизвестного `Action`)
- **THEN** нарушающий/неразбираемый shell-ввод, невалидный/нестроковый/`null` `workdir` и неизвестный `Action` получают `deny` (без `force_ask`; для `opencode` — код `1` и причина в stderr), а безопасная команда в валидном `workdir` и `manage_task` `list`/`status`/`kill` разрешаются

#### Scenario: Проверка NotebookEdit и apply_patch с fail-closed отказом на нераспознанном патче
- **WHEN** вызывается `NotebookEdit` (с `# noqa`, `@pytest.mark.skip` или защищённым путём) либо `apply_patch`/`patch` с объектом (`patchText`/`patch`/`diff`) или строковым freeform-вводом (по путям Tier 1A, `quality_configs`, смешанным манифестам, симлинкам либо с C-кавычками / без заголовков), либо не-`patch` инструмент со строковым `args`/`input`
- **THEN** кодовые ячейки и все сырые, очищенные от `a/`/`b/` и канонические пути проверяются гвардами с `deny` (без `force_ask`) и fail-closed отказом на нераспознанном патче, конфликтующих ключах или нестроковом/необъектном аргументе; `PostToolUse` в `claude`/`agy` возвращает no-op

#### Scenario: Блокировка подмены настроек в середине сессии через ConfigChange
- **WHEN** в `claude` поступает `ConfigChange` для внешнего `policy_settings` или `skills` в `interactive` — против `user_settings`/`project_settings`/`local_settings`, неизвестного `source`, пути Tier 1A или `skills` в `strict`
- **THEN** внешние `policy_settings` и `skills` в `interactive` пропускаются с кодом `0`, а остальные случаи и `skills` в `strict` блокируются с кодом `2` и причиной в stderr

### Requirement: Диспетчеризация read-only инструментов, MCP и неизвестных инструментов
Строго read-only инструменты (без `invoke_subagent`/`send_message`/`define_subagent`/`manage_subagents`/`schedule`/`swarm`) и read-only MCP MUST безусловно проходить pre-`load_context` fast-path во всех 3 клиентах; делегирующие инструменты MUST проходить `load_context` без `git -c` и фиксировать Hybrid Baseline при `stop_mode != "off"`; мутирующие MCP/неизвестные тулы MUST проверять путевые ключи (вкл. `filename`, `filenames`, `fileuri` с case-insensitive `file:` URI).

#### Scenario: Беспрепятственное чтение защищённых файлов и текстовые вызовы MCP без ложных отказов
- **WHEN** вызывается строго read-only инструмент (`read_file`, `Read`, `Grep`, `Glob`), read-only MCP (вкл. `ts_search`) либо MCP памяти с текстом `"Makefile"` в `content`/`query`, а также делегирующий инструмент (`invoke_subagent`, `swarm`) при `proof_of_done.mode == "off"` против активного `Stop`
- **THEN** строго read-only вызовы возвращают `allow` по fast-path до `load_context`; делегирующие инструменты возвращают `allow`, записывая Hybrid Baseline строго при `stop_mode != "off"`

#### Scenario: Перехват мутирующего MCP или неизвестного инструмента с защищённым путём в аргументах
- **WHEN** не-read-only MCP или неизвестный инструмент передаёт защищённый путь или смешанный манифест в путевом ключе (`path`, `filePath`, `filename`, `filenames`, `fileuri` с `FILE:///repo/%2equality-gate.json`, `file://localhost/repo/.quality-gate.json`, `file:/repo/Cargo.toml`, либо с чужим host `file://evil/x`, `?query`, `#fragment`, битым `%ZZ`/`%00`), в отличие от `HTTPS://example.com/.quality-gate.json`
- **THEN** декодированные пути Tier 1A, `quality_configs`, смешанные манифесты, чужой authority, `?`/`#` и битое percent-кодирование возвращают `deny` (без `force_ask`), `governance_files` — `allow` в `interactive` и `deny` в `strict`, а `http://`/`https://` (в любом регистре) игнорируются

#### Scenario: Fail-closed отказ на неизвестном событии хука или повреждённой структуре аргументов
- **WHEN** во входном JSON отсутствует идентификатор события/инструмента, указано неизвестное событие хука либо поле аргументов инструмента не является JSON-объектом
- **THEN** адаптер возвращает fail-closed отказ в протоколе соответствующего клиента
