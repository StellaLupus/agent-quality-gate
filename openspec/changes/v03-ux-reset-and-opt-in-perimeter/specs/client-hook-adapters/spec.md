## MODIFIED Requirements

### Requirement: Разрешение рабочего контекста и области политики (--scope repo|global)
При `PreToolUse` адаптер MUST пропускать строго read-only инструменты (и read-only MCP) по fast-path **до** разрешения корня репо и загрузки политики; для остальных инструментов в области `repo` корень Git MUST определяться чистым обходом ФС без вызова `git -c` (канонизация `cwd`, bounded `gitdir:` до `64 KiB`, отказ на bare-репо/`.git`), а в области `global` — загружаться `$HOME/.config/agent-quality-gate/config.json` (fail-closed при удалении).

#### Scenario: Оценка в области repo внутри подкаталога репозитория и отказ вне Git или без конфига
- **WHEN** мутирующий `PreToolUse` вызывается в подкаталоге обычного репо или linked worktree (обычный файл `.git` вида `gitdir: ...` до `64 KiB`) — в отличие от запуска вне Git, внутри `.git/`, в bare-репо, при битом `gitdir:`, отсутствующем/симлинк `.quality-gate.json` или старой версии бинаря
- **THEN** в валидном рабочем дереве корень репо определяется чистым обходом ФС без запуска `git`, а в невалидном окружении возвращается fail-closed отказ в протоколе клиента

#### Scenario: Оценка в области global вне Git-репозитория и невалидный относительный cwd
- **WHEN** `quality-guard hook` вызывается с `--scope global` при валидном `$HOME/.config/agent-quality-gate/config.json`, либо при удалённом/битом машинном конфиге, либо с пустым/относительным полем `cwd`
- **THEN** при валидном `cwd` и машинном конфиге применяются только правила глобального пресета без `.quality-gate.json`, а при удалённом/битом `config.json` или невалидном `cwd` возвращается fail-closed отказ

#### Scenario: Read-only fast-path до загрузки контекста и работа с обёрткой `git-ro` без `-c`
- **WHEN** `quality-guard hook --client agy` (или `claude`) вызывается на `PreToolUse` для `read_file` / `Read` / `grep_search` / `list_dir` / read-only MCP при подложенной в `PATH` обёртке `git-ro`, отклоняющей `-c`
- **THEN** адаптер возвращает разрешающий вердикт до `find_repo_root` и `load_context` без запуска `git`

### Requirement: Оценка shell-инструментов, фонового ввода, специнструментов и ConfigChange
Адаптер MUST проверять shell-инструменты и `manage_task` (`Action: "send_input"`) через shell-гвард; `NotebookEdit` и `apply_patch`/`patch` MUST проверять пути и кодовые изменения с `deny` на Tier 1A/`quality_configs` без `force_ask`; `ConfigChange` в `claude` MUST блокировать Tier 1A и активные конфиги периметра; `PostToolUse` в `claude` и `agy` MUST возвращать разрешающий no-op.

#### Scenario: Перехват shell-команд и инъекции команд через manage_task send_input
- **WHEN** вызывается `run_command`, `Bash`, `PowerShell`, `bash` либо `manage_task` с `Action: "send_input"` и нарушающей shell-командой (в отличие от `manage_task` `list`/`status`/`kill`)
- **THEN** мутирующий или неразбираемый shell-ввод получает `deny` (без `force_ask`), а `list`/`status`/`kill` разрешаются (прочие ограничения `manage_task` подчиняются Tier 1B)

#### Scenario: Проверка NotebookEdit и apply_patch с fail-closed отказом на нераспознанном патче
- **WHEN** вызывается `NotebookEdit` (с `# noqa`, `@pytest.mark.skip` или защищённым путём) либо `apply_patch`/`patch` (по путям Tier 1A, `quality_configs`, смешанным манифестам, симлинкам либо с C-кавычками / без заголовков)
- **THEN** кодовые ячейки и все сырые, очищенные от `a/`/`b/` и канонические пути проверяются гвардами с `deny` (без `force_ask`) и fail-closed отказом на нераспознанном патче; `PostToolUse` в `claude`/`agy` возвращает no-op

#### Scenario: Блокировка подмены настроек в середине сессии через ConfigChange
- **WHEN** в `claude` поступает `ConfigChange` для внешнего `policy_settings` или `skills` в `interactive` — против `user_settings`/`project_settings`/`local_settings`, неизвестного `source`, пути Tier 1A или `skills` в `strict`
- **THEN** внешние `policy_settings` и `skills` в `interactive` пропускаются с кодом `0`, а остальные случаи и `skills` в `strict` блокируются с кодом `2` и причиной в stderr

### Requirement: Диспетчеризация read-only инструментов, MCP и неизвестных инструментов
Строго read-only встроенные инструменты (без делегирующих `invoke_subagent`/`send_message`/`define_subagent`/`manage_subagents`/`schedule`/`swarm`) и read-only MCP MUST проходить pre-`load_context` fast-path; делегирующие инструменты MUST разрешаться с фиксацией Hybrid Baseline при активном `Stop`; для мутирующих MCP и неизвестных инструментов MUST проверяться путевые ключи (вкл. `filename`, `filenames`, `fileuri` с `file://` percent-decode и игнором `http(s)://`).

#### Scenario: Беспрепятственное чтение защищённых файлов и текстовые вызовы MCP без ложных отказов
- **WHEN** вызывается строго read-only инструмент (`read_file`, `Read`, `Grep`, `Glob`), read-only MCP (вкл. `ts_search`) либо MCP памяти с текстом `"Makefile"` в `content`/`query`, а также делегирующий инструмент (`invoke_subagent`, `swarm`) при активном `Stop`
- **THEN** строго read-only вызовы возвращают `allow` по fast-path до `load_context`, текстовые поля MCP не дают ложных отказов, а делегирующие инструменты возвращают `allow` после фиксации Hybrid Baseline

#### Scenario: Перехват мутирующего MCP или неизвестного инструмента с защищённым путём в аргументах
- **WHEN** не-read-only MCP или неизвестный инструмент передаёт защищённый путь или смешанный манифест в путевом ключе (`path`, `filePath`, `filename`, `filenames`, `fileuri` с `file:///repo/%2equality-gate.json` либо битым `%ZZ`/`%00`), в отличие от `fileUri: "https://example.com/.quality-gate.json"`
- **THEN** Tier 1A, `quality_configs`, смешанные манифесты и битое percent-кодирование возвращают `deny` (без `force_ask`), `governance_files` — `allow` в `interactive` и `deny` в `strict`, а `http://`/`https://` игнорируются

#### Scenario: Fail-closed отказ на неизвестном событии хука или повреждённой структуре аргументов
- **WHEN** во входном JSON отсутствует идентификатор события/инструмента, указано неизвестное событие хука либо поле аргументов инструмента не является JSON-объектом
- **THEN** адаптер возвращает fail-closed отказ в протоколе соответствующего клиента
