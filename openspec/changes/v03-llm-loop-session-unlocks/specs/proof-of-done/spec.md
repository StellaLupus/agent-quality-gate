## MODIFIED Requirements

### Requirement: Stateless-проверка Git-диффа на событиях Stop и TaskCompleted
При `proof_of_done.mode == "off"` и в `global` `Stop`/`TaskCompleted` MUST завершаться no-op без `git`. При `diff-only`/`receipt` `Stop`/`TaskCompleted` MUST запускать `check-diff`: из `protected_changes` пропускаются `governance_files`/`security_suppression` в `interactive` и (при `LLM_LOOP_UNLOCK`) строго `quality_config_path`/`governance_file_path`/`mixed_manifest` по разблокированному пути, никогда не пропуская `*_symlink`, `security_suppression` и `submodule_gitlink`.

#### Scenario: Блокировка Class A и Class B1 в любом режиме и Class B2 в режиме strict
- **WHEN** без активного `LLM_LOOP_UNLOCK` при `proof_of_done.mode` в `diff-only` или `receipt` и зафиксированном изменении Hybrid Baseline (либо при `state_home == None` / отсутствии ключа сессии) рабочее дерево содержит Class A (`# noqa`, `#[ignore]`), Tier 1A, `quality_configs`/защищённую секцию манифеста (в любом режиме) либо `governance_files` / обоснованное security-подавление в режиме `strict`
- **THEN** завершение блокируется (`{"decision":"continue","reason":"..."}` для `agy`, код `2` + stderr для `claude`) с перечислением находок, а Hybrid Baseline сохраняется до завершения хода (не сбрасываясь на `continuationActive: false` / `stop_hook_active: false`)

#### Scenario: Пропуск изменений Class B2 на Stop в режиме interactive без ложного цикла на правках человека
- **WHEN** при `proof_of_done.mode == "off"` (включая чужое грязное дерево на диске), либо в `--scope global`, либо при `mode == "diff-only"` в `interactive`, когда изменены только `governance_files` (`AGENTS.md`) или обоснованные security-подавления
- **THEN** `Stop` и `TaskCompleted` немедленно разрешают остановку без ложного цикла

#### Scenario: Пропуск разблокированных файлов в opt-in `Stop` по allowlist против symlink-target confusion и сохранения `receipt`
- **WHEN** при `proof_of_done.mode` в `diff-only` или `receipt` и активном `LLM_LOOP_UNLOCK='["Makefile","skills/**","Cargo.toml","AGENTS.md"]'` в рабочем дереве: (а) изменены только разблокированные `Makefile`, `[lints]` в `Cargo.toml` и `AGENTS.md`; (б) создан симлинк `skills/evil -> ../scripts/check.sh` (`quality_config_symlink`), добавлен `submodule_gitlink`, `security_suppression` или Class A (`# noqa`, синтаксически битый `Cargo.toml`); (в) при `mode == "receipt"` изменены только разблокированные `AGENTS.md` / `REVIEW.md` без свежей квитанции
- **THEN** в (а) `diff-only` разрешает остановку без ложного цикла; в (б) `Stop` безусловно блокирует завершение (никогда не пропуская `*_symlink`, `security_suppression`, `submodule_gitlink` и Class A); в (в) требование свежей квитанции `run-check` для защищённых файлов не ослабляется и `Stop` блокирует остановку до её записи

## ADDED Requirements

### Requirement: Очистка переменных `LLM_LOOP_*` в `quality-guard run-check`
Команда `quality-guard run-check` MUST удалять все переменные окружения с префиксом `LLM_LOOP_` (`LLM_LOOP_RUN`, `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN`) перед запуском `check_cmd_patterns[0]`, чтобы тесты и инструменты внутри проверки выполнялись в чистом окружении без унаследованных сессионных разблокировок.

#### Scenario: Изоляция команды проверки `run-check` от `LLM_LOOP_*`
- **WHEN** `quality-guard run-check` запускается внутри хода исполнителя при установленных `LLM_LOOP_RUN=1`, `LLM_LOOP_ROLE=executor`, `LLM_LOOP_TURN=t1`, `LLM_LOOP_UNLOCK='["Makefile"]'`
- **THEN** процесс `check_cmd_patterns[0]` не видит ни одной переменной с префиксом `LLM_LOOP_` в своём окружении
