# Tasks: `add-canon-and-ui-packs`

## Пакет 1 — OpenCode-адаптер и оффлайн-плагин (`v0.1` / `v0.1.1`)

- [ ] 1.1 Добавить падающие интеграционные тесты в `tests/opencode_client.rs` на разбор payload `tool.execute.before` (`bash`, `edit`, `write`, мутирующий MCP, битый/неизвестный payload → exit 1 + stderr, разрешённая правка → exit 0). Проверка: `cargo test --locked --test opencode_client`.
- [ ] 1.2 [unlock] Подключить `serde_json` (в рамках плана `v0.1`), реализовать `src/clients/opencode.rs` и шаблон `templates/opencode/quality-gate.ts` (строго оффлайн, делегирует в `.quality-gate/run-hook.sh --client opencode`, `throw new Error` при non-zero). Проверка: `cargo test --locked --test opencode_client` и `./scripts/check.sh`.

## Пакет 2 — Python `canon-strict` Structural Hygiene Pack (`v0.2` / `v0.3`)

- [ ] 2.1 Добавить падающие e2e-тесты в `tests/onboarding_e2e.rs` на генерацию и прогон профиля `canon-strict` (ловит `SLOC > 200`, `> 9` атрибутов класса, `> 2` веток `except`, `print()`, `Generic[...]`, одноразовую константу/`re.compile`, и падает как в `check.sh`, так и при прямом `pytest`). Проверка: `cargo test --locked --test onboarding_e2e`.
- [ ] 2.2 Добавить шаблон `templates/python/canon-strict/` (`setup.cfg`, `scripts/check_structure.py`, `tests/test_architecture_hygiene.py`, `justfile`) и подключить выбор профиля в `src/onboarding/init.rs`. Проверка: `./scripts/check.sh` и `make openspec-validate`.

## Пакет 3 — UI Design-Canon Pack (`v0.3`)

- [ ] 3.1 Добавить падающие canary-тесты на стек `ui-design` (блокировка сырого `#hex` вне токенов, `outline: none` без замены фокуса, отсутствие `prefers-reduced-motion`, проверка блока визуального ревью в `REVIEW.md`). Проверка: `cargo test --locked --test onboarding_e2e`.
- [ ] 3.2 Добавить `templates/ui-design/` (конфиги `stylelint` / `ast-grep` и фрагмент `REVIEW.md`), защитить их в `policies/protected-globs.json` и подключить стек в `inspect` / `init`. Проверка: `./scripts/check.sh` и `make openspec-validate`.

## Пакет 4 — Финальная проверка и архивация

- [ ] 4.1 [human] Согласовать эталонные пороги `canon-strict` и `ui-design` с `CODEOWNERS` и после реализации пакетов заархивировать change в `openspec/specs/`. Проверка: `./scripts/check.sh` и `make openspec-validate`.
