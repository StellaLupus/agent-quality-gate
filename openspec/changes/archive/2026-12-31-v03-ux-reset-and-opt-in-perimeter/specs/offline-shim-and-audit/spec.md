## MODIFIED Requirements

### Requirement: Тонкий оффлайн-плагин OpenCode (templates/opencode/quality-gate.ts)
Шаблон `templates/opencode/quality-gate.ts` MUST перехватывать `tool.execute.before` без внешних npm-зависимостей и сети, пропускать строго read-only встроенные инструменты (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`) через in-process JS negative fast-path `Set` без спавна шима, а остальные/неизвестные инструменты передавать в `.quality-gate/run-hook.sh --client opencode`, бросая `Error` при сбое или ненулевом коде.

#### Scenario: Разрешение безопасного вызова и выброс Error при блокировке или сбое запуска run-hook.sh
- **WHEN** плагин `quality-gate.ts` обрабатывает `tool.execute.before` для: (а) строго read-only инструмента (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`), (б) мутирующего или нового/неизвестного инструмента (`write`, `edit`, `bash`, `custom_tool`) при коде `0` шима, либо (в) запрещённого вызова / отсутствующего `.quality-gate/run-hook.sh`
- **THEN** в случае (а) обработчик завершается немедленно без спавна подпроцесса; в случае (б) выполнение продолжается после проверки шимом; в случае (в) выбрасывается `Error` с непустым сообщением причины
