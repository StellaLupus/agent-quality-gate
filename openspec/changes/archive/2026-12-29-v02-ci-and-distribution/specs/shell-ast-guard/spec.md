# Shell AST Guard Specification (Delta)

## MODIFIED Requirements

### Requirement: Блокировка обходов git-хуков, CI и любых env-переопределений раннеров (Уровень 1)
Система MUST разбирать shell-команду и слова (включая `$(...)`, backticks, кавычки, функции, `Compound`-редиректы, `export`/присваивания, обёртки `command`/`exec`/`env`/`timeout` и вложенные `sh`/`bash` `-c`/`-lc`, `eval`, `xargs`, `find -exec`) и MUST возвращать безусловный `deny` при обходах git-хуков, опасных/исполняемых git-конфигах, `[ci skip]` и любом переопределении защищённых env-переменных раннеров, git и контура `quality-guard`.

#### Scenario: Обход git-хуков в составной команде, кавычках, subshell, `export` или обёртке
- **WHEN** проверяется команда с `--no-verify` (в т.ч. `'--no-verify'`, `--no\-verify`, `$'\x2d\x2dno\x2dverify'`), `git commit -n`/`-anm`, `-c core.hooksPath=...` (любой регистр, в т.ч. `-ccore.hooksPath`), `-c` или `git config [set]` для `core.hooksPath`, `core.excludesFile`, `core.commentChar`, `core.commentString`, `status.showUntrackedFiles`, `filter.*`, `diff.*.textconv`, `diff.*.command`, `pager.*`, `merge.*.driver`, `gpg.*program`, `--config-env`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`, `SKIP=...`, `HUSKY=0`, `HUSKY_SKIP_HOOKS=1`, `LEFTHOOK=0`, `LEFTHOOK_EXCLUDE`, `HK_SKIP`/`HK_SKIP_STEPS`, `PREK_SKIP`, `PRE_COMMIT_ALLOW_NO_CONFIG`, `git update-index --skip-worktree`/`--assume-unchanged` — включая `export SKIP=ruff && git commit`, `echo "$(git commit --no-verify)"`, `echo "${x:-$(rm .quality-gate.json)}"`, `tee >(cat > .quality-gate.json)`, `bash -lc '...'`, `/usr/bin/git`, `command git`, `env -S`
- **THEN** гвард возвращает безусловный `deny` с указанием сработавшего правила

#### Scenario: Коммит-обход CI в аргументах сообщения или heredoc
- **WHEN** проверяется `git commit -m "[skip ci]"`, `git commit -am "fix [ci skip]"`, `git commit --message="[no ci]"`, `[skip actions]` либо `git commit -F - <<'EOF'\n[skip ci]\nEOF`
- **THEN** гвард возвращает безусловный `deny`; для нестатического `git commit -F <file>` / `--file` / `-t` / `-C` / `--reuse-message` / `--amend --no-edit` возвращается `force_ask` (`deny` в `strict`)

#### Scenario: Любое переопределение защищённых env-переменных раннеров или сброс режима
- **WHEN** команда переопределяет или сбрасывает любую из переменных `PYTEST_ADDOPTS`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `GOFLAGS`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CLIPPY_CONF_DIR`, `CARGO_HOME`, `PYTHONPATH`, `COVERAGE_RCFILE`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `BASH_ENV`, `CI`, `LLM_LOOP_RUN`, `AGY_AUTONOMOUS`, `AGY_STOP_CHECK`, `QUALITY_GUARD_MODE`, `QUALITY_GUARD_SOURCE_ROOT`, `QUALITY_GUARD_MIRROR_URL` (через префикс, `export`, `declare -x`, `env`, `env -u`/`-i`, `unset`)
- **THEN** гвард возвращает безусловный `deny`

#### Scenario: Обычные безопасные команды разработки
- **WHEN** проверяется `git status -sb`, `git add src/app.rs`, `git add -- -f`, `./scripts/check.sh`, `cargo test --locked` или `git commit -m "feat: add parser"`
- **THEN** shell-гвард возвращает `allow`

## ADDED Requirements

### Requirement: Перехват прямых shell-вызовов `quality-guard` и оффлайн-шима `run-hook.sh`
Система MUST перехватывать вызовы `quality-guard` (`quality-guard.exe`, регистронезависимо и по glob-маскам), путей внутри `.quality-gate/` и `run-hook.sh` напрямую, через обёртки (разрешая lookup `command -v`/`-V`), `xargs`/`find`, `.`/`source`, inline-интерпретаторы и вложенные шеллы (кроме статического белого списка `-n`/`--no-execute`): `run-hook.sh`, `self-update`, `hook` и неизвестная/динамическая подкоманда дают Уровень 1 `deny`, `init`/`upgrade` — Уровень 2, read-only — `allow`.

#### Scenario: Безусловный отказ Уровня 1 на `self-update`, `hook`, `run-hook.sh`, `cd .quality-gate`, `xargs`, `-o exec`, `--rcfile=` и inline-скрипты
- **WHEN** агент пытается выполнить `quality-guard self-update`, `/usr/local/bin/quality-{guard,other} self-update`, `"C:\\bin\\quality-guard.exe" self-update`, `/usr/local/bin/quality-guard hook --client claude`, `quality-guard "$SUB"`, `quality-guard`, `cat /tmp/in | xargs .quality-gate/custom`, `.quality-gate/run-hook.sh --client claude`, `.quality-gate/run-$x.sh`, `DIR=.quality-gate; sh "$DIR"/*.sh`, `cd .quality-gate && sh *.sh`, `sh .quality-gate/run-hook.sh --client claude`, `zsh -n -o exec .quality-gate/run-hook.sh`, `zsh --rcs -n .quality-gate/run-hook.sh`, `sh -n "+x$OPT" .quality-gate/run-hook.sh`, `bash --rcfile=.quality-gate/run-hook.sh -i`, `builtin . .quality-gate/run-hook.sh`, `. "$SCRIPT"`, `python3 -c 'import os; os.system("true&&quality-guard self-update")'` либо `command -p quality-guard self-update` (в любой области и режиме)
- **THEN** shell-гвард возвращает безусловный `deny` Уровня 1, исключая самоподмену бинаря и подделку квитанций `PostToolUse`

#### Scenario: Эскалация `init`/`upgrade` на Уровень 2 и разрешение `command -v`/`-pv`, `. "$HOME/.cargo/env"`, `sh scripts/*.sh` и read-only команд
- **WHEN** проверяются `quality-guard init --codeowners @team` и `quality-guard upgrade` (в области `--scope global` первичного онбординга, в области `--scope repo` режима `interactive` и в области `--scope repo` режима `strict`), а также `command -v quality-guard`, `command -pv quality-guard`, `. "$HOME/.cargo/env"`, `source "$VIRTUAL_ENV/bin/activate"`, `sh scripts/*.sh`, `quality-guard inspect --json`, `quality-guard doctor`, `quality-guard verify`, `quality-guard check-diff`, `quality-guard check-commit-msg msg.txt`, `quality-guard --version`, `quality-guard --help`, `sh -n .quality-gate/run-hook.sh` и `fish --no-execute .quality-gate/run-hook.sh`
- **THEN** для `init` и `upgrade` в `--scope global` возвращается `allow`, в `--scope repo` режима `interactive` — `force_ask` (с деградацией в `ask` для `claude` и `deny` для `opencode`), в `--scope repo` режима `strict` — `deny`, а `command -v`/`-pv`, `. "$HOME/.cargo/env"`, `source "$VIRTUAL_ENV/bin/activate"`, `sh scripts/*.sh`, все перечисленные read-only вызовы и чистый `-n`/`--no-execute` получают `allow`
