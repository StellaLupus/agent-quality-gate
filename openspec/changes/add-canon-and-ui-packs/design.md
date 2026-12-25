# Design: OpenCode-адаптер, `canon-strict` и `ui-design` Pack

Пороги и состав профилей — в [`design.md` §8.1](../../../design.md#81-опциональные-профили-качества-canon-strict-и-ui-design); контракты — в [`specs/`](specs/).

## Технические решения

- **OpenCode (`src/clients/opencode.rs` + `templates/opencode/quality-gate.ts`):**
  - Разбор JSON `tool.execute.before` на `serde_json` (уже в плане `v0.1`: pure Rust, edition 2024, MSRV 1.85, статический `musl`).
  - Извлечение инструмента (`bash`, `edit`, `write`, мутирующие MCP) в общую модель гвардов; любой неизвестный мутирующий формат → `Deny`.
  - Тонкий TS-плагин (~25 строк) синхронно вызывает локальный `.quality-gate/run-hook.sh --client opencode` и при любом non-zero/ошибке спавна бросает `new Error(...)`.
- **Python `canon-strict` (`templates/python/canon-strict/`):**
  - Build vs Buy: шаблон `setup.cfg` + stdlib AST-скрипт `scripts/check_structure.py` (0 внешних зависимостей) + дублирующий `tests/test_architecture_hygiene.py`.
  - Защита самих файлов обеспечивается [`harden-protected-targets`](../harden-protected-targets/proposal.md).
- **UI `ui-design` (`templates/ui-design/`, `v0.3`):**
  - Build vs Buy: готовые защищённые конфиги `stylelint` / `ast-grep` для детерминированных правил и короткий визуальный блок в `REVIEW.md` для внешнего ревью (`llm-loop` + человек).

## Fail-Closed, деградация и оффлайн

- Плагин и хуки строго оффлайн; в Rust-коде сохраняются `forbid(unsafe_code, unwrap_used, expect_used, panic, todo, unimplemented, dbg_macro)` и `catch_unwind`.
- Деградация вердиктов следует [`decision-model`](../../specs/decision-model/spec.md): для `opencode` (`DenyOnly`) любой не-`Allow` вердикт → `Deny` (exit `1` + stderr).

## Risks / Trade-offs

- [Risk] Схема `tool.execute.before` в OpenCode или имена полей MCP могут меняться между версиями. -> Mitigation: fail-closed на неизвестной мутирующей схеме, allowlist только известных read-only инструментов и фикстуры payload в `tests/opencode_client.rs`.
- [Risk] Пороги `canon-strict` слишком строги для легаси-кода. -> Mitigation: профиль строго опциональный поверх `greenfield-strict`; для легаси используется `brownfield-ratchet`.
- [Risk] Запрет сырых `#hex` в `ui-design` может задеть сгенерированные SVG/canvas ассеты. -> Mitigation: правило применяется к стилевым файлам вне объявления `--*` токенов; точечные исключения вносит только человек через PR + `CODEOWNERS`.
