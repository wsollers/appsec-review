#!/usr/bin/env bash
# Make a finished review run's reports again without the rules and findings you list.
#
#   scripts/apply-risk-exceptions.sh --run <run-id|run-dir> --suppress-rule pe.guard_cf --suppress-finding <id>
#   scripts/apply-risk-exceptions.sh --run <run-id|run-dir> --exceptions data/local-exclusions.toml
#
# Delegates to `python -m appsec_review.reporting exceptions`. No review job or model runs, and the run
# directory is only read. See docs/operations/risk-exceptions.md.
#
# Works from any current directory. Exit status: 0 success, 2 usage or input error.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$script_dir/.." && pwd)"

usage() {
  cat <<EOF
Usage: scripts/apply-risk-exceptions.sh --run <run-id|run-dir> <what to leave out> [options]

Make a finished run's reports again without the rules and findings you list.

Required:
  --run <id|dir>           run id (looked up in --runs-dir) or a run directory

What to leave out (at least one; all can be combined):
  --suppress-rule <rule>   everything this rule reports, e.g. pe.guard_cf (repeatable)
  --suppress-finding <id>  one finding, by the id shown in a report or tracker (repeatable)
  --exceptions <toml>      a file with a [risk_exceptions] table (e.g. data/local-exclusions.toml)

Options:
  --as-of <YYYY-MM-DD>   the date on which expiry is decided, for a file with expiry dates
                         (default: the file's evaluation_date, else the run's date)
  --runs-dir <dir>       directory holding run directories (default: <repo>/runs)
  --output-dir <dir>     new or empty directory outside the run
                         (default: <repo>/runs/reports/<run-id>-exceptions[-<as-of>])
  -h, --help             show this help

Environment:
  APPSEC_PYTHON          Python 3.11+ interpreter to use (default: <repo>/.venv, then python3)
EOF
}

die() { echo "apply-risk-exceptions: $*" >&2; exit 2; }
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value"; }

run="" as_of="" runs_dir="$repo/runs" output_dir=""
listed=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --*=*) option="${1%%=*}"; value="${1#*=}"; shift; set -- "$option" "$value" "$@" ;;
  esac
  case "$1" in
    --run) need_value "$@"; run="$2"; shift 2 ;;
    --exceptions) need_value "$@"; [[ -f "$2" ]] || die "'$2' is not a file"; listed+=("$1" "$2"); shift 2 ;;
    --suppress-rule|--suppress-finding) need_value "$@"; listed+=("$1" "$2"); shift 2 ;;
    --as-of) need_value "$@"; as_of="$2"; shift 2 ;;
    --runs-dir) need_value "$@"; runs_dir="$2"; shift 2 ;;
    --output-dir) need_value "$@"; output_dir="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument '$1'" ;;
  esac
done

[[ -n "$run" ]] || { usage >&2; die "--run is required"; }
[[ ${#listed[@]} -gt 0 ]] || die "nothing to leave out: give --suppress-rule, --suppress-finding or --exceptions"
[[ -z "$as_of" || "$as_of" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "--as-of must be a date such as 2026-01-31"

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
[[ -n "$output_dir" ]] || output_dir="$repo/runs/reports/$(basename "$run_dir")-exceptions${as_of:+-$as_of}"

[[ -z "$as_of" ]] || listed+=(--as-of "$as_of")

exec "$python_bin" -m appsec_review.reporting exceptions --run "$run_dir" --output-dir "$output_dir" "${listed[@]}"
