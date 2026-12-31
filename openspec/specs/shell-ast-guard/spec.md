# Shell AST Guard Specification

## Purpose

Определяет детерминированный разбор shell-команд и слов в синтаксическое дерево POSIX/Bash для перехвата обходов git-хуков, коммит-обходов CI, любых переопределений env-переменных раннеров и shell-модификации защищённых путей и смешанных манифестов.

## Requirements

### Requirement: Блокировка обходов git-хуков, CI и любых env-переопределений раннеров (Уровень 1)
Система MUST разбирать shell-команду в AST и возвращать `deny` при обходах git-хуков (`--no-verify`, `git commit -n`, `core.hooksPath`, `SKIP=`, `HUSKY=0`, `LEFTHOOK=0`), `--config-env`, опасных `git -c` (разрешая `-c core.pager=""|"cat"` и `-c pager.<cmd>` из `""|"cat"|"false"|"off"|"no"|"0"`), литеральном `[ci skip]` и ослабляющих/runner-hijack env (разрешая монотонный truthy `CI`/`LLM_LOOP_RUN`/`AGY_AUTONOMOUS` через `=` и префиксный bounded relative `PYTHONPATH` внутри `repo_root`).

#### Scenario: Обход git-хуков в составной команде, кавычках, subshell, `export` или обёртке
- **WHEN** проверяется команда с `--no-verify`, `git commit -n`, `-c core.hooksPath=...`, `git --config-env=core.pager=X`, `-c core.pager="sh -c evil"`, `SKIP=...`, `HUSKY=0`, `LEFTHOOK=0`, `git update-index --skip-worktree`, в том числе в `$(...)`, `export`, `bash -lc` или обёртках
- **THEN** гвард возвращает безусловный `deny` с указанием сработавшего правила

#### Scenario: Коммит-обход CI в аргументах сообщения или heredoc
- **WHEN** проверяется литеральный `git commit -m "[skip ci]"`, `git commit -F - <<'EOF'\n[skip ci]\nEOF` или `git commit -m "$(rm .quality-gate.json)"` — в отличие от `git commit -m "$MSG"`, `git commit -m "$(cat <<'EOF'\nfeat: x\nEOF\n)"`, `git commit --amend --no-edit` и `git commit -F msg.txt`
- **THEN** литеральные маркеры `[ci skip]`/`[skip ci]`/`[no ci]`/`[skip actions]` и опасные подстановки `$(...)` получают `deny`, а динамические сообщения и `--amend --no-edit` получают `allow` в `PreToolUse` (проверяются `.githooks/commit-msg` и CI)

#### Scenario: Любое переопределение защищённых env-переменных раннеров или сброс режима
- **WHEN** команда задаёт `RUSTFLAGS`, `CARGO_HOME`, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`, `CARGO_BUILD_RUSTC`, `RUSTC`, `GNUMAKEFLAGS`, `MFLAGS`, `GOFLAGS`, `PYTEST_ADDOPTS`, `COVERAGE_RCFILE`, `GIT_DIR`, `GIT_INDEX_FILE`, `BASH_ENV`, `QUALITY_GUARD_MODE`, либо `CI=false`, `CI+=1`, `unset CI`, `env -u CI`, standalone `PYTHONPATH=src` (без команды), `PYTHONPATH=/tmp/evil pytest`, `PYTHONPATH=:src pytest`, `PYTHONPATH=../outside pytest` — в отличие от `CI=true npm test` и префиксного `PYTHONPATH=src:tests pytest`
- **THEN** все ослабляющие/runner-hijack/standalone/выходящие за `repo_root`/немонотонные присваивания получают `deny`, а монотонный статический truthy `CI`/`LLM_LOOP_RUN`/`AGY_AUTONOMOUS` и префиксный bounded relative `PYTHONPATH` (строго перед командой) внутри `repo_root` получают `allow`

#### Scenario: Обычные безопасные команды разработки
- **WHEN** проверяется `git status -sb`, `git add src/app.rs`, `git -c core.pager=cat diff`, `git -c pager.log=false log -n 5`, `./scripts/check.sh`, `cargo test --locked` или `git commit -m "feat: add parser"`
- **THEN** shell-гвард возвращает `allow`

### Requirement: Перехват shell-модификации защищённых путей, смешанных манифестов и их родительских каталогов
Система MUST отслеживать `cd`/`pushd`/`popd` и возвращать `deny` при shell-модификации Tier 1A, `quality_configs`, манифестов и предков (вкл. `ln`/`cp -l`, непрозрачный `xargs`/шеллы/`replace_str`, inline `apply`/`patch`, `python3 -c`/`node -e` с записью/exec вкл. `Makefile`/`justfile`/`CODEOWNERS`); `git add -f`/`--chmod`, `reset --hard`, `clean -f`, `checkout --force`, `--pathspec-from-file`, статический `xargs` и внешние `apply`/`patch`/`sed -f`/`awk -f` — Tier 1B.

#### Scenario: Редирект, `sed -i`, `cd` или `mv` каталога по защищённому пути и смешанному манифесту
- **WHEN** проверяется `echo "" > .ruff.toml`, `sed -i 's/forbid/allow/' Cargo.toml`, `cd .agents && echo '{}' > hooks.json`, `mv .agents .agents.bak`, `rm -rf .github/workflows`, `ln .ruff.toml tmp_link`, `python3 -c "open('Makefile','w').write('')"`, `python3 -c "import fileinput; list(fileinput.input('scripts/check.sh', inplace=True))"` — в отличие от read-only `python3 -c "print(open('Makefile').read())"` и `python3 -c "print(open('.ruff.toml').read())"`
- **THEN** все мутации Tier 1A, `quality_configs` (включая безрасширенные `Makefile`/`justfile`/`CODEOWNERS`), смешанных манифестов и `ln`/`cp -l` возвращают безусловный `deny`, а read-only чтение Level 2 в `python3 -c`/`node -e` возвращает `allow`

#### Scenario: Косвенные и глобальные мутаторы без защищённого пути в аргументах
- **WHEN** проверяются: (а) непрозрачный `xargs` (`printf 'quality-guard\nconfigure\n' | cat | xargs env`, `printf 'cmd' | cat | xargs -I{} sh -c '{}'`, `find .quality-gate -type f | xargs rm`) при `perimeter: "off"`; (б) статический `echo src/a.rs | xargs touch`, `git apply /tmp/x.patch`, `patch -p1 < /tmp/x.patch`, `git reset --hard`, `git clean -fd`, `git checkout --force`, `git add -f foo.bin`, `git add --chmod=+x a.sh`, `git add --pathspec-from-file=paths.txt` при `perimeter: "off"` и при `perimeter: "repo-hardened"`
- **THEN** в случае (а) всегда возвращается безусловный `deny` Tier 1A (даже при `perimeter: "off"`); в случае (б) при `perimeter: "off"` возвращается `allow` (если нет явного пути или inline heredoc, затрагивающего Tier 1A/`quality_configs`), а при `perimeter: "repo-hardened"`/`"full"` возвращается `deny`

#### Scenario: Редактирование обычного файла через shell
- **WHEN** проверяется `sed -i 's/foo/bar/' src/app.rs` или `echo "ok" > /tmp/out.txt`
- **THEN** shell-гвард возвращает `allow`

### Requirement: Fail-closed поведение при неразбираемом синтаксисе и превышении лимитов
Если shell-команда не разбирается парсером POSIX/Bash, превышает максимальную длину команды, глубину AST либо глубину вложенных разборов (`sh -c`/`eval`/`$(...)`), система MUST возвращать fail-closed `deny` без переполнения стека и паники.

#### Scenario: Синтаксически битая или чрезмерно глубокая shell-команда
- **WHEN** проверяется `git commit -m "unterminated` либо глубоко вложенная команда, превышающая допустимую глубину AST/вложенности
- **THEN** shell-гвард возвращает `deny` с указанием ошибки разбора или превышения лимита

### Requirement: Перехват прямых shell-вызовов `quality-guard` и оффлайн-шима `run-hook.sh`
Система MUST перехватывать вызовы `quality-guard` (вкл. `.exe`, обёртки, `xargs`, `.`/`source`, шеллы и inline-скрипты) и `run-hook.sh`: `run-hook.sh`, `self-update`, `hook`, `configure` и чужая/динамическая подкоманда → `deny`; `init` в `--scope repo` → `deny` (`allow` в `--scope global`); `upgrade` в `--scope repo` → `allow` (`--dry-run`/`--help`) или `ask` в `interactive`, `deny` в `strict`, при мутации `PATH` или чужих аргументах; `run-check` (без мутации `PATH`) и read-only → `allow`.

#### Scenario: Безусловный отказ Уровня 1 на `self-update`, `hook`, `run-hook.sh`, `cd .quality-gate`, `xargs`, `-o exec`, `--rcfile=` и inline-скрипты
- **WHEN** агент пытается выполнить `quality-guard configure --perimeter off`, `quality-guard configure --global --perimeter off`, `PATH=/tmp/evil:$PATH quality-guard run-check`, `PATH=/tmp/evil:$PATH; quality-guard run-check`, `env PATH=/tmp/evil:$PATH quality-guard run-check`, `export PATH=/tmp/evil && quality-guard run-check`, `PATH=/tmp/evil:$PATH quality-guard upgrade`, `export PATH=/tmp/evil && quality-guard upgrade --dry-run`, `f() { quality-guard upgrade; }; PATH=/tmp/evil:$PATH; f`, `quality-guard self-update`, `quality-guard hook --client agy` или `.quality-gate/run-hook.sh`
- **THEN** shell-гвард возвращает безусловный `deny` Tier 1A независимо от `perimeter` и `mode`

#### Scenario: Эскалация `init`/`upgrade` на Уровень 2 и разрешение `command -v`/`-pv`, `. "$HOME/.cargo/env"`, `sh scripts/*.sh` и read-only команд
- **WHEN** проверяются `quality-guard init` и `quality-guard upgrade [--dry-run] [--json]` (в `--scope global` vs `--scope repo`, `interactive` vs `strict`, а также с динамическим/неизвестным аргументом в `--scope repo`), чистый `quality-guard run-check` (без мутации `PATH`), `command -v quality-guard`, `. "$HOME/.cargo/env"`, `sh scripts/*.sh`, `quality-guard inspect`/`doctor`/`verify`/`check-diff`/`--version` и `sh -n .quality-gate/run-hook.sh`
- **THEN** `init` получает `allow` в `--scope global` и `deny` в `--scope repo`; `upgrade` получает `allow` в `--scope global` (без мутации `PATH`), `deny` в `--scope repo` в режиме `strict` и при динамических/неизвестных аргументах, а в `--scope repo` в режиме `interactive` — `allow` для `upgrade --dry-run [--json]` / `upgrade --help|-h` и `ask` для `upgrade [--json]` (с автоматической деградацией в `deny` для OpenCode `DenyOnly`); чистый `run-check`, `command -v`, `. "$HOME/.cargo/env"`, `sh scripts/*.sh`, read-only подкоманды и `-n` получают `allow`
