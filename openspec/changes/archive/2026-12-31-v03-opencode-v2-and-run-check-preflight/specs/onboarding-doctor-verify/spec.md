## ADDED Requirements

### Requirement: Проверка соответствия `.opencode/plugins/quality-gate.ts` каноническому OpenCode v2 шаблону в `quality-guard doctor`
При наличии `.opencode/plugins/quality-gate.ts` команда `quality-guard doctor` MUST read-only проверять его побайтовое соответствие каноническому OpenCode v2 шаблону. Любое несовпадение (включая устаревший OpenCode v1 плагин или изменённую/повреждённую копию) MUST давать статус `fail` (`exit 2`) с подсказкой `quality-guard upgrade`, а точное совпадение — статус `ok`.

#### Scenario: Статус `fail` на устаревшем v1-плагине или любом отклонении от канонического OpenCode v2 шаблона
- **WHEN** `quality-guard doctor [--json]` запускается в репозитории с `.opencode/plugins/quality-gate.ts`, содержащим устаревший v1-шаблон (`export default QualityGatePlugin`), no-op заглушку либо любое иное отличие от канонического OpenCode v2 шаблона
- **THEN** проверка выполняется строго read-only без запуска Node/Bun, помечает `client_hooks` как `"fail"` (итоговый `exit 2`) и выводит подсказку `` `quality-guard upgrade` ``

#### Scenario: Статус `ok` на каноническом OpenCode v2 шаблоне
- **WHEN** `quality-guard doctor [--json]` запускается в репозитории с `.opencode/plugins/quality-gate.ts`, побайтово совпадающим с каноническим OpenCode v2 шаблоном
- **THEN** проверка плагина OpenCode проходит со статусом `"ok"`
