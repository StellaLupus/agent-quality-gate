# Offline Shim and Audit Specification

## Purpose

Определяет внешний контракт оффлайн POSIX `sh`-обёртки `templates/shim/run-hook.sh`, тонкого плагина `templates/opencode/quality-gate.ts` для OpenCode и неразрушающего локального JSONL аудит-лога вызовов хуков.

## Requirements

### Requirement: Оффлайн POSIX sh-обёртка run-hook.sh без fail-open деградации
Скрипт `templates/shim/run-hook.sh` MUST работать строго оффлайн на чистом POSIX `sh` без башизмов, искать бинарь `quality-guard` в порядке доверия (`/usr/local/bin/quality-guard` → `$HOME/.local/bin/quality-guard` → `PATH` → `$HOME/.cache/agent-quality-gate/bin/quality-guard`) и при отсутствии бинаря, ошибке запуска или аварийном выходе MUST возвращать fail-closed отказ в протоколе клиента (`exit 0` + JSON `deny` для `agy`, `exit 2` + stderr для `claude`, `exit 1` + stderr для `opencode`).

#### Scenario: Порядок поиска бинаря и передача области repo по умолчанию
- **WHEN** `templates/shim/run-hook.sh` вызывается с `--client <agy|claude|opencode>` или `--client=<value>` (с явным `--scope`/`--scope=` или без него, в том числе при пустом `$HOME`) при наличии `quality-guard` в нескольких каталогах
- **THEN** скрипт выбирает первый доступный исполняемый обычный файл по цепочке доверия, подставляет `--scope repo`, если область не была передана явно, и передаёт stdin и ответ бинаря с сохранением завершающего перевода строки и пустого stderr для `agy`

#### Scenario: Fail-closed ответ в протоколе клиента при отсутствии или аварийном падении бинаря без сетевых вызовов
- **WHEN** бинарь `quality-guard` не установлен ни в одном из доверенных путей либо завершается аварийно (например, с кодом `126`/`127`/`139` или пустым stdout для `agy`, с кодом `1`/`126`/`127` для `claude`, либо при отсутствующем `--client`)
- **THEN** `run-hook.sh` не выполняет никаких сетевых запросов и гарантированно завершается fail-closed: для `agy` — с кодом `0`, пустым stderr и валидной JSON-строкой `{"decision":"deny","reason":"..."}` с инструкцией установки в stdout, для `claude` и отсутствующего `--client` — с кодом `2` и причиной в stderr, для `opencode` — с кодом `1` и причиной в stderr

### Requirement: Тонкий оффлайн-плагин OpenCode (templates/opencode/quality-gate.ts)
Шаблон `templates/opencode/quality-gate.ts` MUST работать без внешних npm-зависимостей и сети, экспортировать OpenCode v2 default-объект `{ id, setup }` с `ctx.tool.hook("execute.before", ...)` и `cwd` из `ctx.location.directory`, пропускать read-only тулы (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`) через `Set`, а остальное проверять шимом `.quality-gate/run-hook.sh --client opencode`, бросая `Error` при отказе или сбое.

#### Scenario: Разрешение безопасного вызова и выброс Error при блокировке или сбое запуска run-hook.sh
- **WHEN** плагин `quality-gate.ts` загружается как OpenCode v2 default-объект (`default.id === "quality-gate"`, `default.setup(ctx)` с `cwd` из `ctx.location.directory` → `ctx.location.project.directory` → `process.cwd()`, отсекая whitespace-only строки и игнорируя объектный `ctx.worktree`) и обрабатывает `execute.before` для: (а) строго read-only инструмента (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`), (б) мутирующего или неизвестного инструмента (`shell`, `bash`, `write`, `edit`, `patch` со строковым или объектным `input`, `custom_tool`) при коде `0` шима `.quality-gate/run-hook.sh --client opencode`, либо (в) запрещённого вызова, `input: null`, отсутствующего/симлинк `.quality-gate/run-hook.sh`, висячего `.git`, подменённого `event.cwd` или аварийного выхода шима
- **THEN** в случае (а) обработчик завершается немедленно без спавна подпроцесса; в случае (б) шим получает конверт `{ hook_event_name: "tool.execute.before", tool, args, cwd }` с доверенным `cwd` и выполнение продолжается после кода `0`; в случае (в) выбрасывается `Error` с непустым сообщением причины без внешних импортов и сетевых вызовов

#### Scenario: Отказ в `setup(ctx)` при отсутствии `ctx.tool.hook`
- **WHEN** `default.setup(ctx)` вызывается с контекстом, в котором отсутствует функция `ctx.tool.hook`
- **THEN** `setup(ctx)` немедленно выбрасывает `Error` с непустым сообщением причины (не глотая ошибку молча)

### Requirement: Неразрушающий best-effort JSONL аудит-лог вызовов хуков
При обработке подкоманды `hook` система SHALL при наличии явного абсолютного `$HOME` (без отката к системной базе пользователей) в режиме best-effort дописывать однострочные JSONL-записи в `<$HOME>/.local/state/agent-quality-gate/audit.jsonl`, отклоняя символические ссылки на промежуточных сегментах каталога и самом файле лога, hardlink-алиасы и FIFO, и любая ошибка записи MUST NOT менять вердикт, stdout, stderr или код выхода хука.

#### Scenario: Запись события аудита и полная устойчивость к отсутствию $HOME, симлинкам, hardlink и FIFO
- **WHEN** выполняется `quality-guard hook` при валидном `$HOME`, либо когда переменная `$HOME` не задана (не затрагивая реальный домашний каталог пользователя), каталог доступен только для чтения, либо на месте сегмента `.local/state/agent-quality-gate` или файла `audit.jsonl` размещена живая/висячая символическая ссылка, hardlink или именованный канал FIFO
- **THEN** при штатном каталоге в `audit.jsonl` дописывается валидная JSON-строка события с правами владельца; при отсутствии `$HOME`, симлинке, hardlink или FIFO запись и создание файла по ссылке не производятся и процесс не зависает; вердикт, потоки вывода и код выхода хука остаются неизменными
