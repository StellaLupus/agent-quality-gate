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
Шаблон `templates/opencode/quality-gate.ts` MUST перехватывать `tool.execute.before` без внешних npm-зависимостей и сети, пропускать строго read-only встроенные инструменты (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`) через in-process JS negative fast-path `Set` без спавна шима, а остальные/неизвестные инструменты передавать в `.quality-gate/run-hook.sh --client opencode`, бросая `Error` при сбое или ненулевом коде.

#### Scenario: Разрешение безопасного вызова и выброс Error при блокировке или сбое запуска run-hook.sh
- **WHEN** плагин `quality-gate.ts` обрабатывает `tool.execute.before` для: (а) строго read-only инструмента (`read`, `glob`, `grep`, `list`, `webfetch`, `websearch`, `todoread`), (б) мутирующего или нового/неизвестного инструмента (`write`, `edit`, `bash`, `custom_tool`) при коде `0` шима, либо (в) запрещённого вызова / отсутствующего `.quality-gate/run-hook.sh`
- **THEN** в случае (а) обработчик завершается немедленно без спавна подпроцесса; в случае (б) выполнение продолжается после проверки шимом; в случае (в) выбрасывается `Error` с непустым сообщением причины

### Requirement: Неразрушающий best-effort JSONL аудит-лог вызовов хуков
При обработке подкоманды `hook` система SHALL при наличии явного абсолютного `$HOME` (без отката к системной базе пользователей) в режиме best-effort дописывать однострочные JSONL-записи в `<$HOME>/.local/state/agent-quality-gate/audit.jsonl`, отклоняя символические ссылки на промежуточных сегментах каталога и самом файле лога, hardlink-алиасы и FIFO, и любая ошибка записи MUST NOT менять вердикт, stdout, stderr или код выхода хука.

#### Scenario: Запись события аудита и полная устойчивость к отсутствию $HOME, симлинкам, hardlink и FIFO
- **WHEN** выполняется `quality-guard hook` при валидном `$HOME`, либо когда переменная `$HOME` не задана (не затрагивая реальный домашний каталог пользователя), каталог доступен только для чтения, либо на месте сегмента `.local/state/agent-quality-gate` или файла `audit.jsonl` размещена живая/висячая символическая ссылка, hardlink или именованный канал FIFO
- **THEN** при штатном каталоге в `audit.jsonl` дописывается валидная JSON-строка события с правами владельца; при отсутствии `$HOME`, симлинке, hardlink или FIFO запись и создание файла по ссылке не производятся и процесс не зависает; вердикт, потоки вывода и код выхода хука остаются неизменными
