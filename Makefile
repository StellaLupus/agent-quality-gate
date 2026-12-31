.PHONY: check test fmt openspec-validate install-local sync-plugin install-global

check:
	./scripts/check.sh

test:
	cargo test --locked

fmt:
	cargo fmt

openspec-validate:
	@command -v openspec >/dev/null 2>&1 || { echo "openspec CLI not found (install @fission-ai/openspec@2.4.2)" >&2; exit 1; }
	OPENSPEC_TELEMETRY=0 openspec validate --all --strict --no-interactive
	OPENSPEC_TELEMETRY=0 openspec validate --archived --no-interactive
	OPENSPEC_TELEMETRY=0 openspec lifecycle actions

install-local: check
	@set -eu; \
	home_dir="$${HOME:-}"; \
	case "$$home_dir" in \
		/*) ;; \
		*) echo "install-local: HOME must be a non-empty absolute path" >&2; exit 2 ;; \
	esac; \
	while [ "$$home_dir" != "/" ] && [ "$${home_dir%/}" != "$$home_dir" ]; do \
		home_dir="$${home_dir%/}"; \
	done; \
	if [ "$$home_dir" = "/" ] || [ -L "$$home_dir" ] || [ ! -d "$$home_dir" ]; then \
		echo "install-local: HOME must be a non-symlink directory (not /): $$home_dir" >&2; exit 2; \
	fi; \
	for anc in "$$home_dir/.local" "$$home_dir/.local/bin"; do \
		if [ -L "$$anc" ] || ( [ -e "$$anc" ] && [ ! -d "$$anc" ] ); then \
			echo "install-local: invalid directory path: $$anc" >&2; exit 2; \
		fi; \
	done; \
	dst="$$home_dir/.local/bin/quality-guard"; \
	if [ -L "$$dst" ] || [ -d "$$dst" ]; then \
		echo "install-local: refusing to overwrite symlink or directory at $$dst" >&2; exit 2; \
	fi; \
	if [ -e "/usr/local/bin/quality-guard" ] || [ -L "/usr/local/bin/quality-guard" ]; then \
		echo "install-local: refusing to install shadowed copy while /usr/local/bin/quality-guard exists" >&2; exit 2; \
	fi
	cargo build --release --locked --target-dir target
	mkdir -p "$(HOME)/.local/bin"
	@set -eu; \
	tmp="$$(mktemp "$(HOME)/.local/bin/.quality-guard.XXXXXX")" || exit 1; \
	trap 'rm -f "$$tmp"' EXIT; \
	cp target/release/quality-guard "$$tmp"; \
	chmod 0555 "$$tmp"; \
	mv -f "$$tmp" "$(HOME)/.local/bin/quality-guard"; \
	echo "Installed $(HOME)/.local/bin/quality-guard (mode 0555)"

sync-plugin:
	@set -eu; \
	src_shim="templates/shim/run-hook.sh"; \
	src_skill="skills/setup-quality-gate"; \
	dst_plugin="plugins/quality-gate"; \
	dst_shim="plugins/quality-gate/run-hook.sh"; \
	dst_skills_dir="plugins/quality-gate/skills"; \
	dst_skill="plugins/quality-gate/skills/setup-quality-gate"; \
	if [ -L "$$src_shim" ] || [ ! -f "$$src_shim" ]; then \
		echo "sync-plugin: invalid source shim: $$src_shim" >&2; exit 2; \
	fi; \
	if [ -L "$$src_skill" ] || [ ! -d "$$src_skill" ]; then \
		echo "sync-plugin: invalid source skill directory: $$src_skill" >&2; exit 2; \
	fi; \
	bad="$$(find "$$src_skill" \( -type l -o \( ! -type d ! -type f \) \))"; \
	if [ -n "$$bad" ]; then \
		echo "sync-plugin: symlink or special file not allowed in $$src_skill" >&2; exit 2; \
	fi; \
	for p in plugins "$$dst_plugin" "$$dst_skills_dir"; do \
		if [ -L "$$p" ]; then \
			echo "sync-plugin: symlink not allowed at $$p" >&2; exit 2; \
		fi; \
		if [ -e "$$p" ] && [ ! -d "$$p" ]; then \
			echo "sync-plugin: expected directory at $$p" >&2; exit 2; \
		fi; \
	done; \
	if [ -L "$$dst_shim" ] || { [ -e "$$dst_shim" ] && [ ! -f "$$dst_shim" ]; }; then \
		echo "sync-plugin: invalid target shim path: $$dst_shim" >&2; exit 2; \
	fi; \
	if [ -L "$$dst_skill" ] || { [ -e "$$dst_skill" ] && [ ! -d "$$dst_skill" ]; }; then \
		echo "sync-plugin: invalid target skill path: $$dst_skill" >&2; exit 2; \
	fi; \
	mkdir -p "$$dst_skills_dir"; \
	for p in plugins "$$dst_plugin" "$$dst_skills_dir"; do \
		if [ -L "$$p" ] || [ ! -d "$$p" ]; then \
			echo "sync-plugin: target directory check failed: $$p" >&2; exit 2; \
		fi; \
	done; \
	tmp_shim=""; \
	stage_skill=""; \
	bak_skill=""; \
	backed_skill=0; \
	placed_skill=0; \
	done_ok=0; \
	cleanup() { \
		trap - EXIT HUP INT TERM; \
		if [ "$$done_ok" -eq 0 ]; then \
			if [ "$$placed_skill" -eq 1 ] && [ -e "$$dst_skill" ]; then \
				chmod -R u+w "$$dst_skill" 2>/dev/null || true; \
				rm -rf -- "$$dst_skill" 2>/dev/null || true; \
			fi; \
			if [ "$$backed_skill" -eq 1 ] && [ -n "$$bak_skill" ] && [ -d "$$bak_skill" ] && [ ! -e "$$dst_skill" ] && [ ! -L "$$dst_skill" ]; then \
				mv -- "$$bak_skill" "$$dst_skill" 2>/dev/null || true; \
			fi; \
		fi; \
		if [ -n "$$tmp_shim" ] && [ -e "$$tmp_shim" ]; then \
			rm -f -- "$$tmp_shim" 2>/dev/null || true; \
		fi; \
		if [ -n "$$stage_skill" ] && [ -e "$$stage_skill" ]; then \
			chmod -R u+w "$$stage_skill" 2>/dev/null || true; \
			rm -rf -- "$$stage_skill" 2>/dev/null || true; \
		fi; \
		if [ "$$backed_skill" -eq 0 ] && [ -n "$$bak_skill" ] && [ -d "$$bak_skill" ]; then \
			rmdir "$$bak_skill" 2>/dev/null || true; \
		fi; \
	}; \
	trap 'cleanup' EXIT; \
	trap 'cleanup; exit 129' HUP; \
	trap 'cleanup; exit 130' INT; \
	trap 'cleanup; exit 143' TERM; \
	tmp_shim="$$(mktemp "$$dst_plugin/.run-hook.sh.tmp.XXXXXX")"; \
	cp "$$src_shim" "$$tmp_shim"; \
	chmod 0755 "$$tmp_shim"; \
	stage_skill="$$(mktemp -d "$$dst_skills_dir/.setup-quality-gate.stage.XXXXXX")"; \
	cp -R "$$src_skill/." "$$stage_skill/"; \
	bad="$$(find "$$stage_skill" \( -type l -o \( ! -type d ! -type f \) \))"; \
	if [ -n "$$bad" ]; then \
		echo "sync-plugin: symlink or special file detected in staged skill" >&2; exit 2; \
	fi; \
	find "$$stage_skill" -type d -exec chmod 0755 {} +; \
	find "$$stage_skill" -type f -exec chmod 0644 {} +; \
	if [ -d "$$dst_skill" ]; then \
		bak_skill="$$(mktemp -d "$$dst_skills_dir/.setup-quality-gate.bak.XXXXXX")"; \
		rmdir "$$bak_skill"; \
		mv -- "$$dst_skill" "$$bak_skill"; \
		backed_skill=1; \
		[ ! -e "$$dst_skill" ] && [ ! -L "$$dst_skill" ]; \
	fi; \
	mv -- "$$stage_skill" "$$dst_skill"; \
	stage_skill=""; \
	placed_skill=1; \
	mv -f -- "$$tmp_shim" "$$dst_shim"; \
	tmp_shim=""; \
	done_ok=1; \
	if [ -n "$$bak_skill" ] && [ -e "$$bak_skill" ]; then \
		chmod -R u+w "$$bak_skill" 2>/dev/null || true; \
		rm -rf -- "$$bak_skill"; \
		bak_skill=""; \
	fi; \
	echo "Synced $$dst_plugin from $$src_shim and $$src_skill"

install-global:
	@set -eu; \
	home_dir="$${HOME:-}"; \
	case "$$home_dir" in \
		/*) ;; \
		*) echo "install-global: HOME must be a non-empty absolute path" >&2; exit 2 ;; \
	esac; \
	while [ "$$home_dir" != "/" ] && [ "$${home_dir%/}" != "$$home_dir" ]; do \
		home_dir="$${home_dir%/}"; \
	done; \
	if [ "$$home_dir" = "/" ] || [ -L "$$home_dir" ] || [ ! -d "$$home_dir" ]; then \
		echo "install-global: HOME must be a non-symlink directory (not /): $$home_dir" >&2; exit 2; \
	fi; \
	src_plugin="plugins/quality-gate"; \
	src_skill="skills/setup-quality-gate"; \
	for src in "$$src_plugin" "$$src_skill"; do \
		if [ -L "$$src" ] || [ ! -d "$$src" ]; then \
			echo "install-global: invalid source directory: $$src" >&2; exit 2; \
		fi; \
		bad="$$(find "$$src" \( -type l -o \( ! -type d ! -type f \) \))"; \
		if [ -n "$$bad" ]; then \
			echo "install-global: symlink or special file not allowed in $$src" >&2; exit 2; \
		fi; \
	done; \
	if [ -L "$$src_plugin/run-hook.sh" ] || [ ! -f "$$src_plugin/run-hook.sh" ]; then \
		echo "install-global: missing source shim: $$src_plugin/run-hook.sh" >&2; exit 2; \
	fi; \
	p1="$$home_dir/.gemini/config/plugins"; \
	p2="$$home_dir/.agents/skills"; \
	p3="$$home_dir/.claude/skills"; \
	t1="$$p1/quality-gate"; \
	t2="$$p2/setup-quality-gate"; \
	t3="$$p3/setup-quality-gate"; \
	for anc in \
		"$$home_dir/.gemini" \
		"$$home_dir/.gemini/config" \
		"$$p1" \
		"$$home_dir/.agents" \
		"$$p2" \
		"$$home_dir/.claude" \
		"$$p3"; do \
		if [ -L "$$anc" ]; then \
			echo "install-global: symlink ancestor not allowed: $$anc" >&2; exit 2; \
		fi; \
		if [ -e "$$anc" ] && [ ! -d "$$anc" ]; then \
			echo "install-global: ancestor is not a directory: $$anc" >&2; exit 2; \
		fi; \
	done; \
	for tgt in "$$t1" "$$t2" "$$t3"; do \
		if [ -L "$$tgt" ]; then \
			echo "install-global: symlink target not allowed: $$tgt" >&2; exit 2; \
		fi; \
		if [ -e "$$tgt" ] && [ ! -d "$$tgt" ]; then \
			echo "install-global: target exists and is not a directory: $$tgt" >&2; exit 2; \
		fi; \
	done; \
	g_cfg="$$home_dir/.config/agent-quality-gate/config.json"; \
	for cfg_dir in "$$home_dir/.config" "$$home_dir/.config/agent-quality-gate"; do \
		if [ -L "$$cfg_dir" ]; then \
			echo "install-global: symlink ancestor not allowed: $$cfg_dir" >&2; exit 2; \
		fi; \
		if [ -e "$$cfg_dir" ] && [ ! -d "$$cfg_dir" ]; then \
			echo "install-global: ancestor is not a directory: $$cfg_dir" >&2; exit 2; \
		fi; \
	done; \
	if [ -L "$$g_cfg" ]; then \
		echo "install-global: symlink config not allowed: $$g_cfg" >&2; exit 2; \
	fi; \
	if [ -e "$$g_cfg" ] && [ ! -f "$$g_cfg" ]; then \
		echo "install-global: config.json is not a regular file: $$g_cfg" >&2; exit 2; \
	fi; \
	mkdir -p "$$p1" "$$p2" "$$p3"; \
	for p in "$$p1" "$$p2" "$$p3"; do \
		if [ -L "$$p" ] || [ ! -d "$$p" ]; then \
			echo "install-global: parent directory check failed: $$p" >&2; exit 2; \
		fi; \
	done; \
	s1=""; s2=""; s3=""; \
	b1=""; b2=""; b3=""; \
	backed1=0; backed2=0; backed3=0; \
	placed1=0; placed2=0; placed3=0; \
	done_ok=0; \
	rollback_dir() { \
		if [ "$$1" -eq 1 ] && [ -e "$$4" ] && [ ! -L "$$4" ]; then \
			chmod -R u+w "$$4" 2>/dev/null || true; \
			rm -rf -- "$$4" 2>/dev/null || true; \
		fi; \
		if [ "$$2" -eq 1 ] && [ -n "$$3" ] && [ -d "$$3" ] && [ ! -e "$$4" ] && [ ! -L "$$4" ]; then \
			mv -- "$$3" "$$4" 2>/dev/null || true; \
		fi; \
	}; \
	cleanup() { \
		trap - EXIT HUP INT TERM; \
		if [ "$$done_ok" -eq 0 ]; then \
			rollback_dir "$$placed3" "$$backed3" "$$b3" "$$t3"; \
			rollback_dir "$$placed2" "$$backed2" "$$b2" "$$t2"; \
			rollback_dir "$$placed1" "$$backed1" "$$b1" "$$t1"; \
		fi; \
		for st in "$$s1" "$$s2" "$$s3"; do \
			if [ -n "$$st" ] && [ -e "$$st" ] && [ ! -L "$$st" ]; then \
				chmod -R u+w "$$st" 2>/dev/null || true; \
				rm -rf -- "$$st" 2>/dev/null || true; \
			fi; \
		done; \
		if [ "$$backed1" -eq 0 ] && [ -n "$$b1" ] && [ -d "$$b1" ]; then rmdir "$$b1" 2>/dev/null || true; fi; \
		if [ "$$backed2" -eq 0 ] && [ -n "$$b2" ] && [ -d "$$b2" ]; then rmdir "$$b2" 2>/dev/null || true; fi; \
		if [ "$$backed3" -eq 0 ] && [ -n "$$b3" ] && [ -d "$$b3" ]; then rmdir "$$b3" 2>/dev/null || true; fi; \
	}; \
	trap 'cleanup' EXIT; \
	trap 'cleanup; exit 129' HUP; \
	trap 'cleanup; exit 130' INT; \
	trap 'cleanup; exit 143' TERM; \
	s1="$$(mktemp -d "$$p1/.quality-gate.stage.XXXXXX")"; \
	cp -R "$$src_plugin/." "$$s1/"; \
	s2="$$(mktemp -d "$$p2/.setup-quality-gate.stage.XXXXXX")"; \
	cp -R "$$src_skill/." "$$s2/"; \
	s3="$$(mktemp -d "$$p3/.setup-quality-gate.stage.XXXXXX")"; \
	cp -R "$$src_skill/." "$$s3/"; \
	for st in "$$s1" "$$s2" "$$s3"; do \
		bad="$$(find "$$st" \( -type l -o \( ! -type d ! -type f \) \))"; \
		if [ -n "$$bad" ]; then \
			echo "install-global: symlink or special file detected in staging dir" >&2; exit 2; \
		fi; \
	done; \
	if [ -L "$$s1/run-hook.sh" ] || [ ! -f "$$s1/run-hook.sh" ]; then \
		echo "install-global: staged shim check failed" >&2; exit 2; \
	fi; \
	for st in "$$s1" "$$s2" "$$s3"; do \
		find "$$st" -type d -exec chmod 0755 {} +; \
		find "$$st" -type f -exec chmod 0644 {} +; \
	done; \
	chmod 0755 "$$s1/run-hook.sh"; \
	if [ -d "$$t1" ]; then \
		b1="$$(mktemp -d "$$p1/.quality-gate.bak.XXXXXX")"; \
		rmdir "$$b1"; \
		mv -- "$$t1" "$$b1"; \
		backed1=1; \
		[ ! -e "$$t1" ] && [ ! -L "$$t1" ]; \
	fi; \
	mv -- "$$s1" "$$t1"; \
	s1=""; \
	placed1=1; \
	if [ -d "$$t2" ]; then \
		b2="$$(mktemp -d "$$p2/.setup-quality-gate.bak.XXXXXX")"; \
		rmdir "$$b2"; \
		mv -- "$$t2" "$$b2"; \
		backed2=1; \
		[ ! -e "$$t2" ] && [ ! -L "$$t2" ]; \
	fi; \
	mv -- "$$s2" "$$t2"; \
	s2=""; \
	placed2=1; \
	if [ -d "$$t3" ]; then \
		b3="$$(mktemp -d "$$p3/.setup-quality-gate.bak.XXXXXX")"; \
		rmdir "$$b3"; \
		mv -- "$$t3" "$$b3"; \
		backed3=1; \
		[ ! -e "$$t3" ] && [ ! -L "$$t3" ]; \
	fi; \
	mv -- "$$s3" "$$t3"; \
	s3=""; \
	placed3=1; \
	if [ -e "$$g_cfg" ] || [ -L "$$g_cfg" ]; then \
		qg_bin=""; \
		for cand in "/usr/local/bin/quality-guard" "$$home_dir/.local/bin/quality-guard"; do \
			if [ -n "$$cand" ] && [ ! -L "$$cand" ] && [ -f "$$cand" ] && [ -x "$$cand" ]; then \
				qg_bin="$$cand"; \
				break; \
			fi; \
		done; \
		if [ -z "$$qg_bin" ]; then \
			cand="$$(command -v quality-guard 2>/dev/null || true)"; \
			case "$$cand" in \
			/*) \
				if [ -n "$$cand" ] && [ ! -L "$$cand" ] && [ -f "$$cand" ] && [ -x "$$cand" ]; then \
					qg_bin="$$cand"; \
				fi; \
				;; \
			esac; \
		fi; \
		if [ -z "$$qg_bin" ]; then \
			echo "install-global: quality-guard binary not found for configure --global --sync" >&2; exit 2; \
		fi; \
		if ! HOME="$$home_dir" "$$qg_bin" configure --global --sync </dev/null >/dev/null; then \
			echo "install-global: configure --global --sync failed (fail-closed)" >&2; exit 2; \
		fi; \
	fi; \
	done_ok=1; \
	for bak in "$$b1" "$$b2" "$$b3"; do \
		if [ -n "$$bak" ] && [ -e "$$bak" ]; then \
			chmod -R u+w "$$bak" 2>/dev/null || true; \
			rm -rf -- "$$bak"; \
		fi; \
	done; \
	echo "Installed global plugin and skill into $$home_dir"
