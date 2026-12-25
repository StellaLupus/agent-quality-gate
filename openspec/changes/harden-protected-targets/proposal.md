# Proposal: Закрытие пробелов в защищённых путях и смешанных манифестах (`v0.1.1`)

## Why

В [`design.md` §5](../../../design.md#5-пять-контуров-защиты-от-обходов-defense-in-depth) защищены `Makefile` и `scripts/check*.sh`, но остаются 4 реальных вектора обхода:
1. Репозитории на **`just`** не защищены — агент может ослабить рецепт `linter:` / `check:` в `justfile`.
2. Python-скрипты и архитектурные тесты проверок не попадают под `scripts/check*.sh`.
3. `openspec/specs/**` и `openspec/config.yaml` уже защищены в `.llm-loop.toml` и `CODEOWNERS` этого репо, но отсутствуют в базовом `protected-globs.json`.
4. В `pyproject.toml` пропущена секция `[tool.vulture*]`, а в `.gitignore` не ловится удаление правил игнора секретов.

## What Changes

Формальные контракты и сценарии заданы в [`specs/protected-targets-hardening/spec.md`](specs/protected-targets-hardening/spec.md) (синхронизировано с [`design.md` §5](../../../design.md#5-пять-контуров-защиты-от-обходов-defense-in-depth)).

## Scope & Out of Scope

- **Scope (`v0.1` / `v0.1.1`):** расширение `policies/protected-globs.json`, `policies/mixed-manifests.json` и проверок `hook` / `check-diff`.
- **Out of Scope:** базовые парсеры `toml_edit`/`Makefile` (этап `v0.1`), правка `clippy.toml` этого репо, Language Packs (см. [`add-canon-and-ui-packs`](../add-canon-and-ui-packs/proposal.md)).

## Affected Clients, Forges & Trust Boundaries

- **Клиенты:** `agy`, `claude`, `opencode`, `llm-loop`.
- **Форджи:** `GitHub`, `Forgejo`, `GitVerse` (`check-diff --base origin/$BASE`).
- **Trust boundaries:** правка рабочего дерева агентом → `PreToolUse` / `check-diff` → политика на `origin/$BASE`.

## Protected Paths Notice

Реализация затронет защищённые пути из `.llm-loop.toml` (`policies/`, `openspec/specs/**` при архивации) — отмечено тегом `[unlock]` в [`tasks.md`](tasks.md) и требует ревью `CODEOWNERS`.
