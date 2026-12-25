# `agent-quality-gate` (`quality-guard`)

Полиглотный и кросс-агентный **fail-closed** контур контроля качества кода и защиты проверок от ослабления AI-агентами (`Antigravity`, `Claude Code`, `OpenCode`, `llm-loop`, CI на `GitHub` / `Forgejo` / `GitVerse`).

[Архитектура (`design.md`)](design.md) · [5 контуров защиты](design.md#5-пять-контуров-защиты-от-обходов-defense-in-depth) · [Профили `canon-strict` и `ui-design`](design.md#81-опциональные-профили-качества-canon-strict-и-ui-design) · [Roadmap](design.md#11-этапы-реализации-roadmap) · [AGENTS.md](AGENTS.md) · [REVIEW.md](REVIEW.md)

## Команды репозитория

Сам репозиторий собирается через [`Makefile`](Makefile) (под `CODEOWNERS`); защита `justfile` / `Justfile` добавлена в правила `quality-guard` для подключаемых проектов.

| Команда | Что делает |
|---|---|
| `./scripts/check.sh` *(или `make check`)* | Полный гейт: `cargo fmt --check`, `clippy -D warnings`, `cargo test --locked` |
| `make openspec-validate` | Строгая проверка `openspec/specs`, `openspec/changes`, `archive` и `lifecycle` |
| `make test` / `make fmt` | Только тесты (`cargo test --locked`) / форматирование |
| `make install-local` | Сборка release-бинаря и установка в `~/.local/bin/quality-guard` (`0555`) |

## Версии

### `v0.1.1` — закрытие пробелов защиты, канон-профили и шаблоны линтеров (эта ветка)

Ссылки: [`harden-protected-targets`](openspec/changes/harden-protected-targets/proposal.md) · [`add-canon-and-ui-packs`](openspec/changes/add-canon-and-ui-packs/proposal.md) · [`design.md` §5](design.md#5-пять-контуров-защиты-от-обходов-defense-in-depth) · [`design.md` §8.1](design.md#81-опциональные-профили-качества-canon-strict-и-ui-design)

```text
agent-quality-gate/
├── + README.md                команды, деревья версий (новые сверху), навигация
├── ~ design.md                §5 (justfile/check*.py/openspec/.gitignore), §8.1 (профили), §11 (roadmap)
├── openspec/changes/
│   ├── + harden-protected-targets/   justfile, scripts/check*.py, tests/test_architecture*.py,
│   │                                 openspec/specs/**, [tool.vulture], секреты .gitignore
│   └── + add-canon-and-ui-packs/     OpenCode-плагин, Python canon-strict, UI ui-design (v0.3)
├── + templates/
│   ├── + python/canon-strict/        pyproject.toml (ruff+mypy+import-linter), config/{structure,ast-grep-python}.yml,
│   │                                 scripts/check_structure.py (1 файл ~170 стр.), tests/test_architecture_hygiene.py, justfile
│   └── + ui-design/                  stylelint.config.json, ast-grep-rules.yml, REVIEW-ui.md
├── ~ Makefile                        убран инлайн-bash install-local и повтор OPENSPEC_TELEMETRY=0
├── + scripts/install-local.sh        атомарная сборка и установка бинаря (проверяется CI shell-lint)
└── · src/ · tests/ · Cargo.toml · .github/   не тронуто

Легенда:  + новое   ~ изменено   · не тронуто
```

### `v0.1` — базовое fail-closed ядро (`main`, реализовано)

```text
agent-quality-gate/
├── src/
│   ├── decision.rs            Decision { Allow, Ask, ForceAsk, Deny } и деградация по клиентам
│   ├── lib.rs                 format_agy_json, run_fail_closed (catch_unwind), разбор payload
│   └── main.rs                CLI hook (--client agy|claude|opencode), лимит stdin 16 MiB
├── tests/fail_closed.rs       11 интеграционных тестов на паники, битый ввод и протоколы
├── openspec/specs/            утверждённые спеки: decision-model, hook-cli-protocol
├── Cargo.toml · clippy.toml   forbid(unsafe, unwrap, expect, panic!), deny.toml
└── scripts/ · .github/        check.sh, CI (5 джобов + ci-gate), CODEOWNERS
```
