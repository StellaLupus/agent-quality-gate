#!/bin/sh
set -eu

# Offline POSIX sh wrapper for `quality-guard hook`.
# Strictly zero network calls and fail-closed on missing binary or crashes.

client=""
client_set=0
scope=""
scope_set=0
invalid_arg=""
install_hint="curl -fsSL --proto '=https' --proto-default https --tlsv1.2 github.com/StellaLupus/agent-quality-gate/releases/latest/download/install.sh | sh"

fail_closed() {
    reason="$1"
    case "$client" in
        agy)
            printf '{"decision":"deny","reason":"%s"}\n' "$reason"
            exit 0
            ;;
        opencode)
            printf '%s\n' "$reason" >&2
            exit 1
            ;;
        *)
            printf '%s\n' "$reason" >&2
            exit 2
            ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --client)
            if [ "$#" -lt 2 ]; then
                invalid_arg="missing value for --client"
                break
            fi
            if [ "$client_set" -ne 0 ]; then
                invalid_arg="duplicate --client flag"
            fi
            client="$2"
            client_set=1
            shift 2
            ;;
        --client=*)
            if [ "$client_set" -ne 0 ]; then
                invalid_arg="duplicate --client flag"
            fi
            client="${1#--client=}"
            client_set=1
            shift
            ;;
        --scope)
            if [ "$#" -lt 2 ]; then
                invalid_arg="missing value for --scope"
                break
            fi
            if [ "$scope_set" -ne 0 ]; then
                invalid_arg="duplicate --scope flag"
            fi
            scope="$2"
            scope_set=1
            shift 2
            ;;
        --scope=*)
            if [ "$scope_set" -ne 0 ]; then
                invalid_arg="duplicate --scope flag"
            fi
            scope="${1#--scope=}"
            scope_set=1
            shift
            ;;
        *)
            invalid_arg="unsupported argument: $1"
            shift
            ;;
    esac
done

case "$client" in
    agy|claude|opencode)
        ;;
    *)
        printf 'quality-guard shim: missing or unsupported --client (expected agy, claude, or opencode)\n' >&2
        exit 2
        ;;
esac

if [ -n "$invalid_arg" ]; then
    fail_closed "quality-guard shim argument error"
fi

if [ "$scope_set" -eq 0 ]; then
    scope="repo"
fi

case "$scope" in
    repo|global)
        ;;
    *)
        fail_closed "quality-guard shim: unsupported --scope value (expected repo or global)"
        ;;
esac

bin=""
home_dir="${HOME:-}"
case "$home_dir" in
    /*)
        ;;
    *)
        home_dir=""
        ;;
esac

if [ -f "/usr/local/bin/quality-guard" ] && [ -x "/usr/local/bin/quality-guard" ]; then
    bin="/usr/local/bin/quality-guard"
elif [ -n "$home_dir" ] && [ -f "${home_dir}/.local/bin/quality-guard" ] && [ -x "${home_dir}/.local/bin/quality-guard" ]; then
    bin="${home_dir}/.local/bin/quality-guard"
else
    old_ifs="${IFS:-}"
    has_ifs="${IFS+1}"
    IFS=:
    set -f
    for path_dir in ${PATH:-}; do
        case "$path_dir" in
            /*)
                if [ -f "${path_dir}/quality-guard" ] && [ -x "${path_dir}/quality-guard" ]; then
                    bin="${path_dir}/quality-guard"
                    break
                fi
                ;;
        esac
    done
    set +f
    if [ -n "$has_ifs" ]; then
        IFS="$old_ifs"
    else
        unset IFS
    fi
    if [ -z "$bin" ] && [ -n "$home_dir" ] && [ -f "${home_dir}/.cache/agent-quality-gate/bin/quality-guard" ] && [ -x "${home_dir}/.cache/agent-quality-gate/bin/quality-guard" ]; then
        bin="${home_dir}/.cache/agent-quality-gate/bin/quality-guard"
    fi
fi

if [ -z "$bin" ]; then
    fail_closed "quality-guard binary not found (install: ${install_hint})"
fi

case "$client" in
    agy)
        rc=0
        out=$("$bin" hook --client agy --scope "$scope" 2>/dev/null) || rc=$?
        if [ "$rc" -ne 0 ] || [ -z "$out" ]; then
            fail_closed "quality-guard binary failed or returned empty output (install: ${install_hint})"
        fi
        printf '%s\n' "$out"
        exit 0
        ;;
    claude)
        err_file=$(mktemp "${TMPDIR:-/tmp}/quality-guard-err.XXXXXX" 2>/dev/null || true)
        if [ -z "$err_file" ]; then
            printf 'quality-guard shim: failed to create temporary stderr file\n' >&2
            exit 2
        fi
        trap 'rm -f -- "$err_file"' EXIT
        trap 'rm -f -- "$err_file"; printf "quality-guard shim: interrupted\n" >&2; exit 2' HUP INT TERM
        rc=0
        out=$("$bin" hook --client claude --scope "$scope" 2>"$err_file") || rc=$?
        if [ "$rc" -eq 0 ]; then
            if [ -n "$out" ]; then
                printf '%s\n' "$out"
            fi
            rm -f -- "$err_file"
            exit 0
        fi
        if [ -s "$err_file" ]; then
            cat -- "$err_file" >&2 || printf 'quality-guard failed with exit code %s (install: %s)\n' "$rc" "$install_hint" >&2
        else
            printf 'quality-guard failed with exit code %s (install: %s)\n' "$rc" "$install_hint" >&2
        fi
        rm -f -- "$err_file"
        exit 2
        ;;
    opencode)
        rc=0
        err=$("$bin" hook --client opencode --scope "$scope" 2>&1 >/dev/null) || rc=$?
        if [ "$rc" -eq 0 ]; then
            exit 0
        fi
        if [ -n "$err" ]; then
            printf '%s\n' "$err" >&2
        else
            printf 'quality-guard failed with exit code %s (install: %s)\n' "$rc" "$install_hint" >&2
        fi
        exit 1
        ;;
esac
