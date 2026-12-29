#!/bin/sh
set -eu

# Deterministic POSIX sh installer for `quality-guard`.
# Verifies SHA256SUMS before extracting and checks `--version` before atomic install.

DEFAULT_MIRROR_URL="https://github.com/StellaLupus/agent-quality-gate/releases"

tmp_dir=""
staging=""

cleanup() {
	if [ -n "$staging" ]; then
		rm -f -- "$staging"
	fi
	if [ -n "$tmp_dir" ]; then
		rm -rf -- "$tmp_dir"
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
	printf 'Usage: install.sh [--version [v]X.Y.Z] [--install-dir DIR] [--help]\n'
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

version=""
version_set=0
custom_install_dir=""
install_dir_set=0

while [ "$#" -gt 0 ]; do
	case "$1" in
	--help | -h)
		usage
		exit 0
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
if [ "$install_dir_set" -ne 0 ]; then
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
	if [ -e "/usr/local/bin/quality-guard" ] || [ -L "/usr/local/bin/quality-guard" ]; then
		die "refusing to install shadowed copy into ${home_dir}/.local/bin while /usr/local/bin/quality-guard exists; re-run with sudo"
	fi
	install_dir="${home_dir}/.local/bin"
	target_mode="0555"
fi

if [ -e "$install_dir" ] && [ ! -d "$install_dir" ]; then
	die "install directory path is not a directory: ${install_dir}"
fi

target="${install_dir}/quality-guard"
if [ -d "$target" ] || [ -L "$target" ]; then
	die "refusing to overwrite directory or symlink at ${target}"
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

archive_name="quality-guard-${target_triple}.tar.gz"
sums_url="${base_url}/download/v${version}/SHA256SUMS"
archive_url="${base_url}/download/v${version}/${archive_name}"
sums_file="${tmp_dir}/SHA256SUMS"
archive_file="${tmp_dir}/${archive_name}"

download_file "$sums_url" "$sums_file"
download_file "$archive_url" "$archive_file"

expected_sha="$(awk -v target="$archive_name" '{ sub(/\r$/, ""); f = $2; sub(/^\*/, "", f); if (NF == 2 && f == target) { c++; h = $1 } } END { if (c == 1 && length(h) == 64 && h ~ /^[0-9a-fA-F]+$/) print h }' "$sums_file")"
if [ -z "$expected_sha" ]; then
	die "failed to verify unique SHA-256 entry for ${archive_name} in SHA256SUMS"
fi

if command -v sha256sum >/dev/null 2>&1; then
	if ! printf '%s  %s\n' "$expected_sha" "$archive_file" | sha256sum -c - >/dev/null 2>&1; then
		die "SHA-256 checksum mismatch for ${archive_name}"
	fi
elif command -v shasum >/dev/null 2>&1; then
	if ! printf '%s  %s\n' "$expected_sha" "$archive_file" | shasum -a 256 -c - >/dev/null 2>&1; then
		die "SHA-256 checksum mismatch for ${archive_name}"
	fi
else
	die "neither sha256sum nor shasum is available"
fi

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

if [ ! -d "$install_dir" ]; then
	mkdir -p "$install_dir" || die "failed to create install directory: ${install_dir}"
	if [ "$chmod_dir_0755" -eq 1 ]; then
		chmod 0755 "$install_dir" || die "failed to set 0755 permissions on ${install_dir}"
	fi
fi

if [ -d "$target" ] || [ -L "$target" ]; then
	die "refusing to overwrite directory or symlink at ${target}"
fi

staging="$(mktemp "${install_dir}/.quality-guard.tmp.XXXXXX")" || die "failed to create staging file in ${install_dir}"
cat "$extracted" >"$staging" || die "failed to copy binary into staging file"
chmod 0700 "$staging" || die "failed to set executable permissions on staging file"

got_ver="$("$staging" --version </dev/null 2>/dev/null || true)"
expected_ver="quality-guard ${version}"
if [ "$got_ver" != "$expected_ver" ]; then
	die "extracted binary failed --version check (expected '${expected_ver}', got '${got_ver}')"
fi

chmod "$target_mode" "$staging" || die "failed to set ${target_mode} permissions on staging file"
mv -f "$staging" "$target" || die "failed to move staging file to ${target}"
staging=""

printf 'Installed %s to %s\n' "$expected_ver" "$target"
