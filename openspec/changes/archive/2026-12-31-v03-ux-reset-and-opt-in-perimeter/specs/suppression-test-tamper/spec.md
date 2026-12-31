## MODIFIED Requirements

### Requirement: Контроль security-подавлений с содержательным обоснованием (Уровень 1)
Система MUST сравнивать мультимножество канонизированных security-подавлений *до* и *после* правки: при приросте необоснованных security-подавлений (или удалении обоснования `justification:`/`reason:` `>= 8` алфавитно-цифровых символов) возвращать безусловный `deny`, а при приросте обоснованных — `allow` в `interactive` `PreToolUse` (без `force_ask`), `deny` в `strict` и всегда `exit 3` (`protected_changes`) в `check-diff`.

#### Scenario: Security-подавление без причины или с фиктивной заглушкой
- **WHEN** в файле исходного кода добавляется `# noqa: S603`, `# nosec`, `nosemgrep`, `//nolint:gosec`, `biome-ignore lint/security`, `eslint-disable-next-line security/detect-eval` или `gitleaks:allow` без содержательного обоснования (либо с `# reason: ok`), либо у существующего маркера стирается обоснование
- **THEN** гвард возвращает безусловный `deny` (и `exit 2` в `check-diff`)

#### Scenario: Security-подавление с содержательным обоснованием в комментарии
- **WHEN** в файле исходного кода вырастает число обоснованных маркеров вроде `# nosec # justification: constant verified template path` и проверяется через `PreToolUse` (`agy`, `claude`, `opencode`) в `interactive`, в `strict` и через `check-diff --base`
- **THEN** в `interactive` `PreToolUse` все три клиента возвращают `allow` (без `force_ask`), в `strict` `PreToolUse` возвращается `deny`, а в `check-diff` всегда возвращается `exit 3` (`protected_changes`)

#### Scenario: Переформатирование существующего обоснованного security-подавления
- **WHEN** переформатируется строка с уже существовавшим обоснованным `# nosec # reason: verified template` без увеличения числа таких маркеров в файле
- **THEN** гвард возвращает `allow`
