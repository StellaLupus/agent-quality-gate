# Tasks: `harden-protected-targets`

## Пакет 1 — Обновление политик `protected-globs` и `mixed-manifests`

- [ ] 1.1 Добавить падающие интеграционные тесты в `tests/mixed_manifests.rs` на векторы обхода `justfile` / `Justfile` (правка тела `linter:` без заголовка, удаление `check:`, разрешение правки `dev:`, битый синтаксис → fail-closed) и `[tool.vulture]` в `pyproject.toml`. Проверка: `cargo test --locked --test mixed_manifests` (падает до реализации).
- [ ] 1.2 [unlock] Добавить `justfile`/`Justfile` (рецепты `lint`, `linter`, `check`, `ci`, `verify`) и `[tool.vulture*]` в `policies/mixed-manifests.json` и реализовать линейный in-memory парсер рецептов `justfile` в `src/guards/manifests.rs`. Проверка: `cargo test --locked --test mixed_manifests` и `./scripts/check.sh`.

## Пакет 2 — Защита `scripts/check*.py`, `tests/test_architecture*.py`, `openspec/` и `.gitignore`

- [ ] 2.1 Добавить падающие тесты в `tests/self_protection.rs` и `tests/path_escape.rs` на попытки изменить `scripts/check_structure.py`, `tests/test_architecture_hygiene.py`, `openspec/specs/**`, `openspec/config.yaml` (включая symlink/hardlink) и на удаление `.env*` / `**/local.yaml` из `.gitignore` (при разрешении добавления новых строк). Проверка: `cargo test --locked --test self_protection --test path_escape`.
- [ ] 2.2 [unlock] Расширить `policies/protected-globs.json` новыми глобами и добавить проверку удаления секрет-паттернов `.gitignore` в `src/guards/manifests.rs` и `check-diff`. Проверка: `./scripts/check.sh` и `make openspec-validate`.

## Пакет 3 — Финальная валидация и архивация

- [ ] 3.1 [human] Согласовать список защищённых глобов и рецептов `justfile` с `CODEOWNERS` и после зелёного CI заархивировать change в `openspec/specs/`. Проверка: `./scripts/check.sh` и `make openspec-validate`.
