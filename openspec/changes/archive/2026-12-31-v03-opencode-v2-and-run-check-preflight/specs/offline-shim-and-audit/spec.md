## MODIFIED Requirements

### Requirement: Тонкий оффлайн-плагин OpenCode (templates/opencode/quality-gate.ts)
Шаблон `templates/opencode/quality-gate.ts` MUST работать без внешних npm-зависимостей и сети, экспортировать OpenCode v2 default-объект `{ id, setup }` с `ctx.tool.hook("execute.before", ...)` и `cwd` из `ctx.location.directory`, пропускать read-only тулы (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`) через `Set`, а остальное проверять шимом `.quality-gate/run-hook.sh --client opencode`, бросая `Error` при отказе или сбое.

#### Scenario: Разрешение безопасного вызова и выброс Error при блокировке или сбое запуска run-hook.sh
- **WHEN** плагин `quality-gate.ts` загружается как OpenCode v2 default-объект (`default.id === "quality-gate"`, `default.setup(ctx)` с `cwd` из `ctx.location.directory` → `ctx.location.project.directory` → `process.cwd()`, отсекая whitespace-only строки и игнорируя объектный `ctx.worktree`) и обрабатывает `execute.before` для: (а) строго read-only инструмента (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`), (б) мутирующего или неизвестного инструмента (`shell`, `bash`, `write`, `edit`, `patch` со строковым или объектным `input`, `custom_tool`) при коде `0` шима `.quality-gate/run-hook.sh --client opencode`, либо (в) запрещённого вызова, `input: null`, отсутствующего/симлинк `.quality-gate/run-hook.sh`, висячего `.git`, подменённого `event.cwd` или аварийного выхода шима
- **THEN** в случае (а) обработчик завершается немедленно без спавна подпроцесса; в случае (б) шим получает конверт `{ hook_event_name: "tool.execute.before", tool, args, cwd }` с доверенным `cwd` и выполнение продолжается после кода `0`; в случае (в) выбрасывается `Error` с непустым сообщением причины без внешних импортов и сетевых вызовов

#### Scenario: Отказ в `setup(ctx)` при отсутствии `ctx.tool.hook`
- **WHEN** `default.setup(ctx)` вызывается с контекстом, в котором отсутствует функция `ctx.tool.hook`
- **THEN** `setup(ctx)` немедленно выбрасывает `Error` с непустым сообщением причины (не глотая ошибку молча)
