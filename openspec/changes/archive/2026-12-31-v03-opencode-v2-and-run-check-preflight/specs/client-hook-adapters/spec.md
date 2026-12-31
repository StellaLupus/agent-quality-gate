## MODIFIED Requirements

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
