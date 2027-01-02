## ADDED Requirements

### Requirement: Изоляция канареек `quality-guard verify` от сессионных переменных `LLM_LOOP_*`
Команда `quality-guard verify` MUST очищать все переменные с префиксом `LLM_LOOP_` (`LLM_LOOP_RUN`, `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN`) при запуске команды проверки и адверсарных канареек в изолированном `/tmp`-снимке, чтобы прогон `verify` внутри хода `llm-loop --unlock ...` оставался герметичным и не искажал вердикты канареек.

#### Scenario: Герметичный прогон `quality-guard verify` внутри хода исполнителя с `--unlock`
- **WHEN** `quality-guard verify --skip-check` вызывается в окружении с установленными `LLM_LOOP_RUN=1`, `LLM_LOOP_ROLE=executor`, `LLM_LOOP_TURN=turn-1` и `LLM_LOOP_UNLOCK='["Makefile","Cargo.toml"]'`
- **THEN** все адверсарные канарейки в `/tmp`-снимке (включая проверку блокировки `Cargo.toml` AST-diff и `Stop`) выполняются в очищенном окружении без наследования `LLM_LOOP_*` и завершаются с кодом `0`
