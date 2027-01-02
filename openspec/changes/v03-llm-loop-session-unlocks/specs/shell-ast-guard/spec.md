## MODIFIED Requirements

### Requirement: Перехват shell-модификации защищённых путей, смешанных манифестов и их родительских каталогов
Система MUST отслеживать `cd`/`pushd`/`popd` и возвращать `deny` при shell-модификации Tier 1A, `quality_configs`, манифестов и предков (кроме Level 2 из `LLM_LOOP_UNLOCK`; всегда блокируя `ln`/`cp -l`/inline hardlink, непрозрачный `xargs`/шеллы/`replace_str`, inline `apply`/`patch`, `python3 -c`/`node -e` с записью); `git add -f`/`--chmod`, `reset --hard`, `clean -f`, `checkout --force`, `--pathspec-from-file`, статический `xargs` и внешние `apply`/`patch`/`sed -f`/`awk -f` — Tier 1B.

#### Scenario: Редирект, `sed -i`, `cd` или `mv` каталога по защищённому пути и смешанному манифесту
- **WHEN** без активного `LLM_LOOP_UNLOCK` проверяется `echo "" > .ruff.toml`, `sed -i 's/forbid/allow/' Cargo.toml`, `cd .agents && echo '{}' > hooks.json`, `mv .agents .agents.bak`, `rm -rf .github/workflows`, `ln .ruff.toml tmp_link`, `python3 -c "open('Makefile','w').write('')"`, `python3 -c "import fileinput; list(fileinput.input('scripts/check.sh', inplace=True))"` — в отличие от read-only `python3 -c "print(open('Makefile').read())"` и `python3 -c "print(open('.ruff.toml').read())"`
- **THEN** все мутации Tier 1A, `quality_configs` (включая безрасширенные `Makefile`/`justfile`/`CODEOWNERS`), смешанных манифестов и `ln`/`cp -l` возвращают безусловный `deny`, а read-only чтение Level 2 в `python3 -c`/`node -e` возвращает `allow`

#### Scenario: Косвенные и глобальные мутаторы без защищённого пути в аргументах
- **WHEN** проверяются: (а) непрозрачный `xargs` (`printf 'quality-guard\nconfigure\n' | cat | xargs env`, `printf 'cmd' | cat | xargs -I{} sh -c '{}'`, `find .quality-gate -type f | xargs rm`) при `perimeter: "off"`; (б) статический `echo src/a.rs | xargs touch`, `git apply /tmp/x.patch`, `patch -p1 < /tmp/x.patch`, `git reset --hard`, `git clean -fd`, `git checkout --force`, `git add -f foo.bin`, `git add --chmod=+x a.sh`, `git add --pathspec-from-file=paths.txt` при `perimeter: "off"` и при `perimeter: "repo-hardened"`
- **THEN** в случае (а) всегда возвращается безусловный `deny` Tier 1A (даже при `perimeter: "off"`); в случае (б) при `perimeter: "off"` возвращается `allow` (если нет явного пути или inline heredoc, затрагивающего Tier 1A/`quality_configs`), а при `perimeter: "repo-hardened"`/`"full"` возвращается `deny`

#### Scenario: Редактирование обычного файла через shell
- **WHEN** проверяется `sed -i 's/foo/bar/' src/app.rs` или `echo "ok" > /tmp/out.txt`
- **THEN** shell-гвард возвращает `allow`

## ADDED Requirements

### Requirement: Защита `LLM_LOOP_{ROLE,UNLOCK,TURN}` и правила `LLM_LOOP_UNLOCK` для shell-мутаций без ослабления hardlink
Система MUST блокировать (`deny` Level 1) любые попытки задать, экспортировать или сбросить `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK`, `LLM_LOOP_TURN` в shell-командах. При активном `LLM_LOOP_UNLOCK` shell-мутации (кроме создания hardlink через `ln`/`cp -l`/inline интерпретаторы и рефлексию) MUST разрешаться для разблокированных Level 2 путей/манифестов и POSIX-глобов, чей разрешённый (lexical и canonical) литеральный префикс целиком покрыт `<prefix>/**`.

#### Scenario: Безусловная блокировка попытки подмены `LLM_LOOP_ROLE`, `LLM_LOOP_UNLOCK` или `LLM_LOOP_TURN` в shell
- **WHEN** shell-команда содержит `LLM_LOOP_UNLOCK='["Makefile"]' opencode run`, `export LLM_LOOP_ROLE=executor`, `LLM_LOOP_TURN=x cmd`, `env LLM_LOOP_UNLOCK='["Cargo.toml"]' sh`, либо `unset LLM_LOOP_ROLE`
- **THEN** shell-гвард возвращает безусловный `deny` Level 1 (без монотонного исключения, в отличие от `LLM_LOOP_RUN=1`)

#### Scenario: Безусловная блокировка создания hardlink даже для разблокированного Level 2 файла без ложного отказа на `unlink` и обычные скрипты
- **WHEN** на ходе исполнителя активен `LLM_LOOP_UNLOCK='["Makefile","skills/**"]'` и проверяются: (а) `ln Makefile alias`, `cp -l Makefile alias`, `ln skills/* dst/`, `python3 -c 'import os; os.link("Makefile", "alias")'`, `python3 -c 'from pathlib import Path; Path("alias").link_to("Makefile")'`, `python3 -c 'import os; getattr(os, "li"+"nk")("Makefile", "alias")'`, `python3 -c 'import os; os.system("l"+"n Makefile alias")'`, `node -e 'fs.linkSync("Makefile", "alias")'`, `node -e 'Reflect.get(require("fs"), "li"+"nkSync")("Makefile", "alias")'`, `ruby -rfileutils -e 'FileUtils.ln("Makefile", "alias")'`; (б) `ln src/a.rs src/b.rs`, `python3 -c 'import os; os.unlink("skills/old.md")'`, `node -e 'fs.unlinkSync("skills/old.md")'`, `python3 -c 'print("\u2192"); lines = [ln for ln in open("Makefile")]; open("Makefile","w").writelines(lines)'` и `node -e 'const s = fs.readFileSync("skills/a.md","utf8").replace("- [ ]", "- [x]"); fs.writeFileSync("skills/a.md", s)'`
- **THEN** все команды создания hardlink, спавна и рефлексии в (а) возвращают безусловный `deny` Level 1, а команды группы (б) возвращают `allow`

#### Scenario: Shell-мутации и POSIX-глобы по разблокированному поддереву против широких глобов, `/*.md`, `\` и symlink-префикса
- **WHEN** на ходе исполнителя активен `LLM_LOOP_UNLOCK='["Makefile","Cargo.toml","skills/**"]'` и проверяются: (а) `sed -i 's/a/b/' Makefile`, `echo "" > Cargo.toml`, `rm skills/*.md`, `cd skills && rm *.md`, `rm /repo/skills/*.md`; (б) `rm *.toml`, `cd skills && rm /*.md`, `cd other && rm skills/*.md`, `rm 'skills\sub'/*.md` (на Unix), либо `sed -i 's/a/b/' skills/sub/*.yml`, где `skills/sub` является симлинком на `../.github/workflows`
- **THEN** все команды группы (а) получают `allow`, а все команды группы (б) получают `deny`
