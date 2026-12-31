#!/bin/sh
set -eu

# Deterministic POSIX sh installer for `quality-guard`.
# Verifies SHA256SUMS before extracting and checks `--version` before atomic install.

DEFAULT_MIRROR_URL="https://github.com/StellaLupus/agent-quality-gate/releases"

tmp_dir=""
staging=""
g_t1=""
g_t2=""
g_t3=""
g_s1=""
g_s2=""
g_s3=""
g_b1=""
g_b2=""
g_b3=""
g_backed1=0
g_backed2=0
g_backed3=0
g_placed1=0
g_placed2=0
g_placed3=0
g_done_ok=0

rollback_dir() {
	if [ "$1" -eq 1 ] && [ -e "$4" ]; then
		if [ ! -L "$4" ]; then
			chmod -R u+w "$4" 2>/dev/null || true
		fi
		rm -rf -- "$4" 2>/dev/null || true
	fi
	if [ "$2" -eq 1 ] && [ -n "$3" ] && [ -d "$3" ] && [ ! -e "$4" ] && [ ! -L "$4" ]; then
		mv -- "$3" "$4" 2>/dev/null || true
	fi
}

cleanup() {
	trap - EXIT HUP INT TERM
	if [ "$g_done_ok" -eq 0 ]; then
		rollback_dir "$g_placed3" "$g_backed3" "$g_b3" "$g_t3"
		rollback_dir "$g_placed2" "$g_backed2" "$g_b2" "$g_t2"
		rollback_dir "$g_placed1" "$g_backed1" "$g_b1" "$g_t1"
	fi
	for st in "$g_s1" "$g_s2" "$g_s3"; do
		if [ -n "$st" ] && [ -e "$st" ]; then
			if [ ! -L "$st" ]; then
				chmod -R u+w "$st" 2>/dev/null || true
			fi
			rm -rf -- "$st" 2>/dev/null || true
		fi
	done
	if [ "$g_backed1" -eq 0 ] && [ -n "$g_b1" ] && [ -d "$g_b1" ]; then
		rmdir "$g_b1" 2>/dev/null || true
	fi
	if [ "$g_backed2" -eq 0 ] && [ -n "$g_b2" ] && [ -d "$g_b2" ]; then
		rmdir "$g_b2" 2>/dev/null || true
	fi
	if [ "$g_backed3" -eq 0 ] && [ -n "$g_b3" ] && [ -d "$g_b3" ]; then
		rmdir "$g_b3" 2>/dev/null || true
	fi
	if [ -n "$staging" ]; then
		rm -f -- "$staging" 2>/dev/null || true
	fi
	if [ -n "$tmp_dir" ]; then
		chmod -R u+w "$tmp_dir" 2>/dev/null || true
		rm -rf -- "$tmp_dir" 2>/dev/null || true
	fi
}

trap 'cleanup' EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

die() {
	printf 'install.sh: %s\n' "$1" >&2
	exit 2
}

usage() {
	printf 'Usage: install.sh [--version [v]X.Y.Z] [--install-dir DIR] [--global] [--help]\n'
}

is_digits() {
	case "$1" in
	"" | *[!0-9]*)
		return 1
		;;
	*)
		return 0
		;;
	esac
}

validate_semver() {
	ver_in="$1"
	case "$ver_in" in
	*.*.*.*)
		return 1
		;;
	*.*.*)
		;;
	*)
		return 1
		;;
	esac
	ver_major="${ver_in%%.*}"
	ver_rest="${ver_in#*.}"
	ver_minor="${ver_rest%%.*}"
	ver_patch="${ver_rest#*.}"
	is_digits "$ver_major" && is_digits "$ver_minor" && is_digits "$ver_patch"
}

normalize_version() {
	raw_ver="$1"
	case "$raw_ver" in
	v*)
		raw_ver="${raw_ver#v}"
		;;
	esac
	if ! validate_semver "$raw_ver"; then
		die "invalid version '$1' (expected [v]MAJOR.MINOR.PATCH)"
	fi
	printf '%s' "$raw_ver"
}

download_file() {
	dl_url="$1"
	dl_dest="$2"
	if [ "$tls_mode" = "https" ]; then
		if ! curl --fail --silent --show-error --location --max-redirs 5 --retry 3 --retry-delay 2 --connect-timeout 10 --max-time 60 --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$dl_dest" -- "$dl_url"; then
			die "failed to download ${dl_url}"
		fi
	else
		if ! curl --fail --silent --show-error --location --max-redirs 5 --retry 3 --retry-delay 2 --connect-timeout 10 --max-time 60 --proto '=http,https' --proto-redir '=http,https' -o "$dl_dest" -- "$dl_url"; then
			die "failed to download ${dl_url}"
		fi
	fi
}

verify_sha256_entry() {
	v_name="$1"
	v_file="$2"
	v_sums="$3"
	v_expected="$(awk -v target="$v_name" '{ sub(/\r$/, ""); f = $2; sub(/^\*/, "", f); if (NF == 2 && f == target) { c++; h = $1 } } END { if (c == 1 && length(h) == 64 && h ~ /^[0-9a-fA-F]+$/) print h }' "$v_sums")"
	if [ -z "$v_expected" ]; then
		die "failed to verify unique SHA-256 entry for ${v_name} in SHA256SUMS"
	fi
	if command -v sha256sum >/dev/null 2>&1; then
		if ! printf '%s  %s\n' "$v_expected" "$v_file" | sha256sum -c - >/dev/null 2>&1; then
			die "SHA-256 checksum mismatch for ${v_name}"
		fi
	elif command -v shasum >/dev/null 2>&1; then
		if ! printf '%s  %s\n' "$v_expected" "$v_file" | shasum -a 256 -c - >/dev/null 2>&1; then
			die "SHA-256 checksum mismatch for ${v_name}"
		fi
	else
		die "neither sha256sum nor shasum is available"
	fi
}

verify_global_home_paths() {
	if [ -L "$home_dir" ] || [ ! -d "$home_dir" ]; then
		die "HOME must be a non-symlink directory: ${home_dir}"
	fi
	for anc in \
		"${home_dir}/.gemini" \
		"${home_dir}/.gemini/config" \
		"$g_p1" \
		"${home_dir}/.agents" \
		"$g_p2" \
		"${home_dir}/.claude" \
		"$g_p3"; do
		if [ -L "$anc" ]; then
			die "symlink ancestor not allowed: ${anc}"
		fi
		if [ -e "$anc" ] && [ ! -d "$anc" ]; then
			die "ancestor is not a directory: ${anc}"
		fi
	done
	for config_dir in "${home_dir}/.config" "${home_dir}/.config/agent-quality-gate"; do
		if [ -L "$config_dir" ]; then
			die "symlink ancestor not allowed: ${config_dir}"
		fi
		if [ -e "$config_dir" ] && [ ! -d "$config_dir" ]; then
			die "ancestor is not a directory: ${config_dir}"
		fi
	done
	for local_anc in "${home_dir}/.local" "${home_dir}/.local/bin"; do
		if [ -L "$local_anc" ]; then
			die "symlink ancestor not allowed: ${local_anc}"
		fi
		if [ -e "$local_anc" ] && [ ! -d "$local_anc" ]; then
			die "ancestor is not a directory: ${local_anc}"
		fi
	done
	config_file="${home_dir}/.config/agent-quality-gate/config.json"
	if [ -L "$config_file" ]; then
		die "symlink config not allowed: ${config_file}"
	fi
	if [ -e "$config_file" ] && [ ! -f "$config_file" ]; then
		die "config.json is not a regular file: ${config_file}"
	fi
	for tgt in "$g_t1" "$g_t2" "$g_t3"; do
		if [ -L "$tgt" ]; then
			die "symlink target not allowed: ${tgt}"
		fi
		if [ -e "$tgt" ] && [ ! -d "$tgt" ]; then
			die "target exists and is not a directory: ${tgt}"
		fi
	done
}

verify_install_dir_safe() {
	if [ -L "$install_dir" ]; then
		die "symlink install directory not allowed: ${install_dir}"
	fi
	if [ -e "$install_dir" ] && [ ! -d "$install_dir" ]; then
		die "install directory path is not a directory: ${install_dir}"
	fi
}

validate_assets_archive() {
	a_file="$1"
	tz_list="${tmp_dir}/assets.tz"
	tvz_list="${tmp_dir}/assets.tvz"
	if ! LC_ALL=C tar -tzf "$a_file" >"$tz_list" 2>/dev/null; then
		die "failed to list entries in quality-guard-assets.tar.gz"
	fi
	if ! LC_ALL=C tar -tvzf "$a_file" >"$tvz_list" 2>/dev/null; then
		die "failed to inspect entries in quality-guard-assets.tar.gz"
	fi
	if [ ! -s "$tz_list" ] || [ ! -s "$tvz_list" ]; then
		die "quality-guard-assets.tar.gz is empty"
	fi
	if ! LC_ALL=C awk 'NR == FNR { n++; tz[n] = $0; next } { m++; if (m > n) { bad = 1; exit 1 } p = tz[m]; v = $0; if (p == "" || p !~ /^[A-Za-z0-9._\/-]+$/) { bad = 1; exit 1 } if (substr(p, 1, 1) == "/" || index(p, "//") > 0) { bad = 1; exit 1 } norm = p; sub(/\/$/, "", norm); if (norm == "") { bad = 1; exit 1 } k = split(norm, segs, "/"); for (i = 1; i <= k; i++) { if (segs[i] == "" || segs[i] == "." || segs[i] == "..") { bad = 1; exit 1 } } if (norm != "skills/setup-quality-gate" && index(norm, "skills/setup-quality-gate/") != 1 && norm != "plugins/quality-gate" && index(norm, "plugins/quality-gate/") != 1) { bad = 1; exit 1 } mc = substr(v, 1, 1); if (mc != "-" && mc != "d") { bad = 1; exit 1 } if (mc == "-" && substr(p, length(p), 1) == "/") { bad = 1; exit 1 } if (index(v, " -> ") > 0 || index(v, " link to ") > 0) { bad = 1; exit 1 } ok_end = 0; s1 = " " p; if (length(v) > length(s1) && substr(v, length(v) - length(s1) + 1) == s1) ok_end = 1; if (mc == "d" && !ok_end) { s2 = " " norm "/"; s3 = " " norm; if (length(v) > length(s2) && substr(v, length(v) - length(s2) + 1) == s2) ok_end = 1; if (length(v) > length(s3) && substr(v, length(v) - length(s3) + 1) == s3) ok_end = 1 } if (!ok_end) { bad = 1; exit 1 } } END { if (bad || n == 0 || m != n) exit 1 }' "$tz_list" "$tvz_list"; then
		die "quality-guard-assets.tar.gz failed pre-extraction safety validation"
	fi
}

version=""
version_set=0
custom_install_dir=""
install_dir_set=0
global_mode=0

while [ "$#" -gt 0 ]; do
	case "$1" in
	--help | -h)
		usage
		exit 0
		;;
	--global)
		if [ "$global_mode" -ne 0 ]; then
			die "duplicate --global flag"
		fi
		global_mode=1
		shift
		;;
	--version)
		if [ "$#" -lt 2 ]; then
			die "missing value for --version"
		fi
		if [ "$version_set" -ne 0 ]; then
			die "duplicate --version flag"
		fi
		version="$(normalize_version "$2")"
		version_set=1
		shift 2
		;;
	--version=*)
		if [ "$version_set" -ne 0 ]; then
			die "duplicate --version flag"
		fi
		version="$(normalize_version "${1#--version=}")"
		version_set=1
		shift
		;;
	--install-dir)
		if [ "$#" -lt 2 ]; then
			die "missing value for --install-dir"
		fi
		if [ "$install_dir_set" -ne 0 ]; then
			die "duplicate --install-dir flag"
		fi
		custom_install_dir="$2"
		if [ -z "$custom_install_dir" ]; then
			die "empty value for --install-dir"
		fi
		install_dir_set=1
		shift 2
		;;
	--install-dir=*)
		if [ "$install_dir_set" -ne 0 ]; then
			die "duplicate --install-dir flag"
		fi
		custom_install_dir="${1#--install-dir=}"
		if [ -z "$custom_install_dir" ]; then
			die "empty value for --install-dir"
		fi
		install_dir_set=1
		shift
		;;
	*)
		die "unsupported argument: $1"
		;;
	esac
done

os_name="$(uname -s)"
arch_name="$(uname -m)"
case "${os_name}:${arch_name}" in
Linux:x86_64)
	target_triple="x86_64-unknown-linux-musl"
	;;
Linux:aarch64 | Linux:arm64)
	target_triple="aarch64-unknown-linux-musl"
	;;
Darwin:arm64)
	target_triple="aarch64-apple-darwin"
	;;
*)
	die "unsupported platform: ${os_name}/${arch_name}"
	;;
esac

uid="$(id -u)"
chmod_dir_0755=0
skip_binary=0
home_dir=""
g_p1=""
g_p2=""
g_p3=""
g_cfg=""

if [ "$global_mode" -ne 0 ]; then
	if [ "$uid" = "0" ]; then
		die "refusing --global under root (uid 0)"
	fi
	home_dir="${HOME:-}"
	case "$home_dir" in
	/*)
		;;
	*)
		die "HOME must be a non-empty absolute path for --global installation"
		;;
	esac
	while [ "$home_dir" != "/" ] && [ "${home_dir%/}" != "$home_dir" ]; do
		home_dir="${home_dir%/}"
	done
	if [ "$home_dir" = "/" ]; then
		die "HOME must not be / for --global installation"
	fi
	g_p1="${home_dir}/.gemini/config/plugins"
	g_p2="${home_dir}/.agents/skills"
	g_p3="${home_dir}/.claude/skills"
	g_t1="${g_p1}/quality-gate"
	g_t2="${g_p2}/setup-quality-gate"
	g_t3="${g_p3}/setup-quality-gate"
	g_cfg="${home_dir}/.config/agent-quality-gate/config.json"
	verify_global_home_paths
	if [ "$install_dir_set" -ne 0 ]; then
		install_dir="$custom_install_dir"
		target_mode="0555"
	else
		install_dir="${home_dir}/.local/bin"
		target_mode="0555"
		if [ -e "/usr/local/bin/quality-guard" ] || [ -L "/usr/local/bin/quality-guard" ]; then
			if [ -L "/usr/local/bin/quality-guard" ] || [ ! -f "/usr/local/bin/quality-guard" ] || [ ! -x "/usr/local/bin/quality-guard" ]; then
				die "existing /usr/local/bin/quality-guard is not a regular executable file"
			fi
		fi
	fi
elif [ "$install_dir_set" -ne 0 ]; then
	install_dir="$custom_install_dir"
	if [ "$uid" = "0" ]; then
		target_mode="0755"
	else
		target_mode="0555"
	fi
elif [ "$uid" = "0" ]; then
	install_dir="/usr/local/bin"
	target_mode="0755"
	chmod_dir_0755=1
else
	home_dir="${HOME:-}"
	case "$home_dir" in
	/*)
		;;
	*)
		die "HOME must be a non-empty absolute path for non-root installation"
		;;
	esac
	while [ "$home_dir" != "/" ] && [ "${home_dir%/}" != "$home_dir" ]; do
		home_dir="${home_dir%/}"
	done
	if [ "$home_dir" = "/" ]; then
		die "HOME must not be / for non-root installation"
	fi
	if [ -L "$home_dir" ] || [ ! -d "$home_dir" ]; then
		die "HOME must be a non-symlink directory: ${home_dir}"
	fi
	for local_anc in "${home_dir}/.local" "${home_dir}/.local/bin"; do
		if [ -L "$local_anc" ]; then
			die "symlink ancestor not allowed: ${local_anc}"
		fi
		if [ -e "$local_anc" ] && [ ! -d "$local_anc" ]; then
			die "ancestor is not a directory: ${local_anc}"
		fi
	done
	if [ -e "/usr/local/bin/quality-guard" ] || [ -L "/usr/local/bin/quality-guard" ]; then
		die "refusing to install shadowed copy into ${home_dir}/.local/bin while /usr/local/bin/quality-guard exists; re-run with sudo"
	fi
	install_dir="${home_dir}/.local/bin"
	target_mode="0555"
fi

mirror_url="${QUALITY_GUARD_MIRROR_URL:-$DEFAULT_MIRROR_URL}"
base_url="$mirror_url"
while [ "${base_url%/}" != "$base_url" ]; do
	base_url="${base_url%/}"
done
case "$base_url" in
*/download)
	base_url="${base_url%/download}"
	while [ "${base_url%/}" != "$base_url" ]; do
		base_url="${base_url%/}"
	done
	;;
esac

case "$base_url" in
https://*)
	url_rest="${base_url#https://}"
	tls_mode="https"
	;;
http://*)
	url_rest="${base_url#http://}"
	tls_mode="http"
	;;
*)
	die "unsupported mirror URL scheme: ${base_url}"
	;;
esac

case "$base_url" in
*[[:space:]]* | *[[:cntrl:]]* | *\?* | *#* | *\\*)
	die "invalid mirror URL (forbidden whitespace, control, query, fragment, or backslash): ${base_url}"
	;;
esac

url_auth="${url_rest%%/*}"
case "$url_auth" in
"" | *@* | :*)
	die "invalid mirror URL authority (empty host or contains credentials): ${base_url}"
	;;
esac

if ! command -v curl >/dev/null 2>&1; then
	die "required command not found: curl"
fi

if [ "$tls_mode" = "http" ]; then
	printf 'warning: downloading quality-guard over plain HTTP mirror: %s\n' "$base_url" >&2
fi

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/quality-guard-install.XXXXXX")" || die "failed to create temporary directory"
chmod 0700 "$tmp_dir" || die "failed to set permissions on temporary directory"

if [ -z "$version" ]; then
	version_file="${tmp_dir}/VERSION"
	download_file "${base_url}/latest/download/VERSION" "$version_file"
	raw_latest="$(tr -d '\r' <"$version_file")"
	version="$(normalize_version "$raw_latest")"
fi

expected_ver="quality-guard ${version}"

if [ "$global_mode" -ne 0 ] && [ "$install_dir_set" -eq 0 ]; then
	if [ -e "/usr/local/bin/quality-guard" ] || [ -L "/usr/local/bin/quality-guard" ]; then
		if [ -L "/usr/local/bin/quality-guard" ] || [ ! -f "/usr/local/bin/quality-guard" ] || [ ! -x "/usr/local/bin/quality-guard" ]; then
			die "existing /usr/local/bin/quality-guard is not a regular executable file"
		fi
		if ! sys_ver="$("/usr/local/bin/quality-guard" --version </dev/null 2>/dev/null)"; then
			die "existing /usr/local/bin/quality-guard --version failed; update it with sudo first"
		fi
		if [ "$sys_ver" = "$expected_ver" ]; then
			skip_binary=1
		else
			die "existing /usr/local/bin/quality-guard does not match target ${expected_ver} (got '${sys_ver}'); update it with sudo first"
		fi
	fi
fi

target="${install_dir}/quality-guard"
if [ "$skip_binary" -eq 0 ]; then
	verify_install_dir_safe
	if [ -d "$target" ] || [ -L "$target" ]; then
		die "refusing to overwrite directory or symlink at ${target}"
	fi
fi

sums_url="${base_url}/download/v${version}/SHA256SUMS"
sums_file="${tmp_dir}/SHA256SUMS"
download_file "$sums_url" "$sums_file"

extracted=""
if [ "$skip_binary" -eq 0 ]; then
	archive_name="quality-guard-${target_triple}.tar.gz"
	archive_url="${base_url}/download/v${version}/${archive_name}"
	archive_file="${tmp_dir}/${archive_name}"
	download_file "$archive_url" "$archive_file"
	verify_sha256_entry "$archive_name" "$archive_file" "$sums_file"

	extract_dir="${tmp_dir}/extract"
	mkdir -p "$extract_dir" || die "failed to create extraction directory"
	if ! tar -xzof "$archive_file" -C "$extract_dir" quality-guard; then
		die "failed to extract quality-guard from ${archive_name}"
	fi

	extracted="${extract_dir}/quality-guard"
	if [ ! -f "$extracted" ] || [ -L "$extracted" ]; then
		die "extracted quality-guard is missing or not a regular file"
	fi
	chmod 0700 "$extracted" || die "failed to reset permissions on extracted binary"
fi

assets_extract=""
if [ "$global_mode" -ne 0 ]; then
	assets_name="quality-guard-assets.tar.gz"
	assets_url="${base_url}/download/v${version}/${assets_name}"
	assets_archive="${tmp_dir}/${assets_name}"
	download_file "$assets_url" "$assets_archive"
	verify_sha256_entry "$assets_name" "$assets_archive" "$sums_file"
	validate_assets_archive "$assets_archive"

	assets_extract="${tmp_dir}/assets-extract"
	mkdir -p "$assets_extract" || die "failed to create assets extraction directory"
	if ! tar -xzof "$assets_archive" -C "$assets_extract"; then
		die "failed to extract ${assets_name}"
	fi

	bad_types="$(find "$assets_extract" ! -type d ! -type f)" || die "failed to inspect extracted assets"
	if [ -n "$bad_types" ]; then
		die "assets archive extracted non-regular file or symlink"
	fi
	bad_links="$(find "$assets_extract" -type f -links +1)" || die "failed to inspect extracted assets"
	if [ -n "$bad_links" ]; then
		die "assets archive extracted hardlinked file"
	fi

	for req in \
		"skills/setup-quality-gate/SKILL.md" \
		"plugins/quality-gate/plugin.json" \
		"plugins/quality-gate/run-hook.sh" \
		"plugins/quality-gate/rules/AGENTS.md" \
		"plugins/quality-gate/skills/setup-quality-gate/SKILL.md"; do
		req_path="${assets_extract}/${req}"
		if [ -L "$req_path" ] || [ ! -f "$req_path" ]; then
			die "assets archive missing required file: ${req}"
		fi
	done

	find "$assets_extract" -type d -exec chmod 0755 {} + || die "failed to set directory permissions on extracted assets"
	find "$assets_extract" -type f -exec chmod 0644 {} + || die "failed to set file permissions on extracted assets"
	chmod 0755 "${assets_extract}/plugins/quality-gate/run-hook.sh" || die "failed to set 0755 on extracted run-hook.sh"
fi

if [ "$skip_binary" -eq 0 ]; then
	verify_install_dir_safe
	if [ ! -d "$install_dir" ]; then
		mkdir -p "$install_dir" || die "failed to create install directory: ${install_dir}"
		if [ "$chmod_dir_0755" -eq 1 ]; then
			chmod 0755 "$install_dir" || die "failed to set 0755 permissions on ${install_dir}"
		fi
	fi
	verify_install_dir_safe
	if [ -d "$target" ] || [ -L "$target" ]; then
		die "refusing to overwrite directory or symlink at ${target}"
	fi

	staging="$(mktemp "${install_dir}/.quality-guard.tmp.XXXXXX")" || die "failed to create staging file in ${install_dir}"
	cat "$extracted" >"$staging" || die "failed to copy binary into staging file"
	chmod 0700 "$staging" || die "failed to set executable permissions on staging file"

	if ! got_ver="$("$staging" --version </dev/null 2>/dev/null)"; then
		die "extracted binary failed --version check (non-zero exit)"
	fi
	if [ "$got_ver" != "$expected_ver" ]; then
		die "extracted binary failed --version check (expected '${expected_ver}', got '${got_ver}')"
	fi

	chmod "$target_mode" "$staging" || die "failed to set ${target_mode} permissions on staging file"
fi

if [ "$global_mode" -ne 0 ]; then
	verify_global_home_paths
	mkdir -p "$g_p1" "$g_p2" "$g_p3" || die "failed to create global parent directories"
	for p in "$g_p1" "$g_p2" "$g_p3"; do
		if [ -L "$p" ] || [ ! -d "$p" ]; then
			die "global parent directory check failed: ${p}"
		fi
	done

	g_s1="$(mktemp -d "${g_p1}/.quality-gate.stage.XXXXXX")" || die "failed to create staging directory in ${g_p1}"
	cp -R "${assets_extract}/plugins/quality-gate/." "${g_s1}/" || die "failed to stage plugin files"
	g_s2="$(mktemp -d "${g_p2}/.setup-quality-gate.stage.XXXXXX")" || die "failed to create staging directory in ${g_p2}"
	cp -R "${assets_extract}/skills/setup-quality-gate/." "${g_s2}/" || die "failed to stage agents skill files"
	g_s3="$(mktemp -d "${g_p3}/.setup-quality-gate.stage.XXXXXX")" || die "failed to create staging directory in ${g_p3}"
	cp -R "${assets_extract}/skills/setup-quality-gate/." "${g_s3}/" || die "failed to stage claude skill files"

	for st in "$g_s1" "$g_s2" "$g_s3"; do
		bad_st="$(find "$st" ! -type d ! -type f)" || die "failed to inspect staging directory"
		if [ -n "$bad_st" ]; then
			die "symlink or special file detected in staging directory"
		fi
	done
	find "$g_s1" "$g_s2" "$g_s3" -type d -exec chmod 0755 {} + || die "failed to set 0755 on staged directories"
	find "$g_s1" "$g_s2" "$g_s3" -type f -exec chmod 0644 {} + || die "failed to set 0644 on staged files"
	chmod 0755 "${g_s1}/run-hook.sh" || die "failed to set 0755 on staged run-hook.sh"
fi

if [ "$global_mode" -eq 0 ] && [ "$skip_binary" -eq 0 ]; then
	mv -f "$staging" "$target" || die "failed to move staging file to ${target}"
	staging=""
fi

if [ "$global_mode" -ne 0 ]; then
	if [ -L "$g_t1" ]; then
		die "symlink target not allowed: ${g_t1}"
	fi
	if [ -e "$g_t1" ] && [ ! -d "$g_t1" ]; then
		die "target exists and is not a directory: ${g_t1}"
	fi
	if [ -d "$g_t1" ]; then
		g_b1="$(mktemp -d "${g_p1}/.quality-gate.bak.XXXXXX")" || die "failed to reserve backup path for ${g_t1}"
		rmdir "$g_b1" || die "failed to prepare backup path for ${g_t1}"
		mv -- "$g_t1" "$g_b1" || die "failed to back up ${g_t1}"
		g_backed1=1
		if [ -e "$g_t1" ] || [ -L "$g_t1" ]; then
			die "backup target still exists: ${g_t1}"
		fi
	fi
	mv -- "$g_s1" "$g_t1" || die "failed to install ${g_t1}"
	g_s1=""
	g_placed1=1

	if [ -L "$g_t2" ]; then
		die "symlink target not allowed: ${g_t2}"
	fi
	if [ -e "$g_t2" ] && [ ! -d "$g_t2" ]; then
		die "target exists and is not a directory: ${g_t2}"
	fi
	if [ -d "$g_t2" ]; then
		g_b2="$(mktemp -d "${g_p2}/.setup-quality-gate.bak.XXXXXX")" || die "failed to reserve backup path for ${g_t2}"
		rmdir "$g_b2" || die "failed to prepare backup path for ${g_t2}"
		mv -- "$g_t2" "$g_b2" || die "failed to back up ${g_t2}"
		g_backed2=1
		if [ -e "$g_t2" ] || [ -L "$g_t2" ]; then
			die "backup target still exists: ${g_t2}"
		fi
	fi
	mv -- "$g_s2" "$g_t2" || die "failed to install ${g_t2}"
	g_s2=""
	g_placed2=1

	if [ -L "$g_t3" ]; then
		die "symlink target not allowed: ${g_t3}"
	fi
	if [ -e "$g_t3" ] && [ ! -d "$g_t3" ]; then
		die "target exists and is not a directory: ${g_t3}"
	fi
	if [ -d "$g_t3" ]; then
		g_b3="$(mktemp -d "${g_p3}/.setup-quality-gate.bak.XXXXXX")" || die "failed to reserve backup path for ${g_t3}"
		rmdir "$g_b3" || die "failed to prepare backup path for ${g_t3}"
		mv -- "$g_t3" "$g_b3" || die "failed to back up ${g_t3}"
		g_backed3=1
		if [ -e "$g_t3" ] || [ -L "$g_t3" ]; then
			die "backup target still exists: ${g_t3}"
		fi
	fi
	mv -- "$g_s3" "$g_t3" || die "failed to install ${g_t3}"
	g_s3=""
	g_placed3=1

	if [ -e "$g_cfg" ] || [ -L "$g_cfg" ]; then
		if [ "$skip_binary" -eq 0 ]; then
			sync_bin="$staging"
		else
			sync_bin="/usr/local/bin/quality-guard"
		fi
		if [ -L "$sync_bin" ] || [ ! -f "$sync_bin" ] || [ ! -x "$sync_bin" ]; then
			die "sync binary is not a regular executable file: ${sync_bin}"
		fi
		if ! HOME="$home_dir" "$sync_bin" configure --global --sync </dev/null >/dev/null; then
			die "configure --global --sync failed (fail-closed)"
		fi
	fi

	if [ "$skip_binary" -eq 0 ]; then
		mv -f "$staging" "$target" || die "failed to move staging file to ${target}"
		staging=""
	fi

	g_done_ok=1
	for bak in "$g_b1" "$g_b2" "$g_b3"; do
		if [ -n "$bak" ] && [ -e "$bak" ]; then
			if [ ! -L "$bak" ]; then
				chmod -R u+w "$bak" 2>/dev/null || true
			fi
			rm -rf -- "$bak"
		fi
	done
fi

if [ "$skip_binary" -eq 0 ] && [ "$global_mode" -ne 0 ]; then
	printf 'Installed %s to %s and global plugin/skill into %s\n' "$expected_ver" "$target" "$home_dir"
elif [ "$global_mode" -ne 0 ]; then
	printf 'Verified %s at /usr/local/bin/quality-guard and installed global plugin/skill into %s\n' "$expected_ver" "$home_dir"
else
	printf 'Installed %s to %s\n' "$expected_ver" "$target"
fi
