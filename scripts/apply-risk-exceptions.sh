#!/usr/bin/env bash
# Write a finished review run's reports without the findings an active risk exception covers.
#
#   scripts/apply-risk-exceptions.sh --run <run-id|run-dir> --exceptions <toml> --as-of <YYYY-MM-DD> [options]
#
# Delegates to `python -m appsec_review.reporting exceptions`. No review job, model or container runs, and
# the run directory is only read. See docs/operations/risk-exceptions.md.
#
# Works from any current directory. Exit status: 0 success, 2 usage or input error.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$script_dir/.." && pwd)"

usage() {
  cat <<EOF
Usage: scripts/apply-risk-exceptions.sh --run <run-id|run-dir> --exceptions <toml> --as-of <YYYY-MM-DD> [options]

Write a finished run's reports without the findings an active risk exception covers.

Required:
  --run <id|dir>         run id (looked up in --runs-dir) or a run directory
  --exceptions <toml>    file with a [risk_exceptions] table (e.g. data/local-exclusions.toml)
  --as-of <YYYY-MM-DD>   the date on which expiry is decided

Options:
  --runs-dir <dir>       directory holding run directories (default: <repo>/runs)
  --output-dir <dir>     new or empty directory outside the run
                         (default: <repo>/runs/reports/<run-id>-exceptions-<as-of>)
  -h, --help             show this help

Environment:
  APPSEC_PYTHON          Python 3.11+ interpreter to use (default: <repo>/.venv, then python3)
EOF
}

die() { echo "apply-risk-exceptions: $*" >&2; exit 2; }
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value"; }

run="" exceptions="" as_of="" runs_dir="$repo/runs" output_dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --*=*) option="${1%%=*}"; value="${1#*=}"; shift; set -- "$option" "$value" "$@" ;;
  esac
  case "$1" in
    --run) need_value "$@"; run="$2"; shift 2 ;;
    --exceptions) need_value "$@"; exceptions="$2"; shift 2 ;;
    --as-of) need_value "$@"; as_of="$2"; shift 2 ;;
    --runs-dir) need_value "$@"; runs_dir="$2"; shift 2 ;;
    --output-dir) need_value "$@"; output_dir="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument '$1'" ;;
  esac
done

[[ -n "$run" ]] || { usage >&2; die "--run is required"; }
[[ -n "$exceptions" ]] || die "--exceptions is required"
[[ -f "$exceptions" ]] || die "'$exceptions' is not a file"
[[ "$as_of" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "--as-of must be a date such as 2026-01-31"

python_bin="${APPSEC_PYTHON:-}"
if [[ -z "$python_bin" ]]; then
  for candidate in "$repo/.venv/bin/python" "$repo/.venv/Scripts/python.exe" python3 python; do
    command -v "$candidate" >/dev/null 2>&1 || continue
    if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' </dev/null 2>/dev/null; then
      python_bin="$candidate"; break
    fi
  done
fi
[[ -n "$python_bin" ]] || die "no Python 3.11+ interpreter found; set APPSEC_PYTHON"
export PYTHONPATH="$repo/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1

if [[ -d "$run/data" ]]; then
  run_dir="$(cd "$run" && pwd)"
elif [[ -d "$runs_dir/$run/data" ]]; then
  run_dir="$(cd "$runs_dir/$run" && pwd)"
else
  die "run '$run' not found: neither '$run/data' nor '$runs_dir/$run/data' is a directory"
fi
[[ -n "$output_dir" ]] || output_dir="$repo/runs/reports/$(basename "$run_dir")-exceptions-$as_of"

exec "$python_bin" -m appsec_review.reporting exceptions --run "$run_dir" --exceptions "$exceptions" \
  --as-of "$as_of" --output-dir "$output_dir"
