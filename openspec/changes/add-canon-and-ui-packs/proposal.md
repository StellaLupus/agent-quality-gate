# Proposal: Адаптер OpenCode, профиль `canon-strict` и пакет `ui-design` (`v0.1.1`)

## Why

1. **OpenCode (`v0.1`):** клиент уже объявлен в `src/decision.rs` (`DenyOnly`, exit `1`), но не зафиксированы контракт payload `tool.execute.before` и шаблон тонкого оффлайн-плагина.
2. **Анти-AI-slop (`v0.2` / `v0.3`):** защита конфигов не останавливает структурное раздувание кода агентами (файлы > 200 SLOC, 16-атрибутные контейнеры, каскады `except`, Data Clumps, `print()`).
3. **UI / HTML / CSS (`v0.3`):** в [`design.md` §8](../../../design.md#8-эталонные-полиглотные-language-packs-конец-2026-фокус-на-анти-ai-деградацию) нет проверок визуального качества, хотя агенты систематически ломают CSS-токены, `:focus` и тёмную тему.

## What Changes

Нормативные контракты разбиты по трём независимым capabilities (сводка порогов — в [`design.md` §8.1](../../../design.md#81-опциональные-профили-качества-canon-strict-и-ui-design)):
- [`specs/opencode-client-adapter/spec.md`](specs/opencode-client-adapter/spec.md)
- [`specs/structural-hygiene-pack/spec.md`](specs/structural-hygiene-pack/spec.md)
- [`specs/ui-design-canon-pack/spec.md`](specs/ui-design-canon-pack/spec.md)

## Scope & Out of Scope

- **Scope (`v0.1.1` → `v0.3`):** OpenCode-адаптер + TS-плагин, опциональный Python-профиль `canon-strict`, UI-стек `ui-design`.
- **Out of Scope:** изменение `clippy.toml` этого репозитория, самописный CSS/HTML-парсер на Rust (используются `stylelint`/`ast-grep` по Build vs Buy), правка базовых [`decision-model`](../../specs/decision-model/spec.md) и [`hook-cli-protocol`](../../specs/hook-cli-protocol/spec.md).

## Affected Clients, Forges & Trust Boundaries

- **Клиенты:** `opencode` (плагин `tool.execute.before`), `agy`, `claude`, `llm-loop` (единый `./scripts/check.sh` и `REVIEW.md`).
- **Форджи:** `GitHub`, `Forgejo`, `GitVerse`.
- **Trust boundaries:** OpenCode plugin host → `.quality-gate/run-hook.sh` → `quality-guard`; генерация кода/UI → `./scripts/check.sh` + `pytest` → CI (`origin/$BASE`).

## Protected Paths Notice

Реализация затронет защищённые пути из `.llm-loop.toml` (`Cargo.toml` при добавлении `serde_json`, `templates/`, `openspec/specs/**` при архивации) — отмечено `[unlock]` в [`tasks.md`](tasks.md).
