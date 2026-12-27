#!/usr/bin/env bash
# Find the known vulnerabilities of the libraries in a finished review run and trace who can reach them.
#
#   scripts/library-reachability.sh --run <run-id|run-dir>
#   scripts/library-reachability.sh --run <run-id|run-dir> --shipped <folder with the shipped binaries>
#
# Delegates to `python -m appsec_review.library_reachability`. No review job or model runs, and the run
# directory is only read. See docs/operations/job_library_reachability.md.
#
# Works from any current directory. Exit status: 0 success, 2 usage or input error.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$script_dir/.." && pwd)"

usage() {
  cat <<EOF
Usage: scripts/library-reachability.sh --run <run-id|run-dir> [options]

Find the known vulnerabilities of the libraries in a finished run and trace who can reach them.

Required:
  --run <id|dir>              run id (looked up in --runs-dir) or a run directory

Options:
  --shipped <dir>             folder with the binaries that ship, and their PDB files if there are any
  --environment <metric:value>  CVSS 3 environmental metric of this product, e.g. CR:H (repeatable)
  --feeds-root <dir>          synced vulnerability feeds (default: <repo>/data/feeds)
  --releases <dir>            official library sources as <library>/<version>/ (default: <repo>/data/library-releases)
  --signatures <json>         file with more libraries, in the format of signatures.json
  --declared-entry-points <toml>  functions that receive input from outside, as [[declared_entry_points.entries]]
                              (a host's data/local-exclusions.toml has this table)
  --fix-commits <jsonl>       other result of refresh-library-fix-commits.sh than the one in the repository
  --program-store <sqlite>    whole-program call store; it can only add reachable results (repeatable)
  --cache-dir <dir>           reusable intermediate files (default: <repo>/data/caches/library-reachability)
  --processes <n>             worker processes at most (default: what the host allows, up to 8)
  --memory-gb <n>             memory of all workers together (default: 4)
  --runs-dir <dir>            directory holding run directories (default: <repo>/runs)
  --output-dir <dir>          new or empty directory outside the run
                              (default: <repo>/runs/reports/<run-id>-libraries)
  -h, --help                  show this help

Environment:
  APPSEC_PYTHON               Python 3.11+ interpreter to use (default: <repo>/.venv, then python3)
EOF
}

die() { echo "library-reachability: $*" >&2; exit 2; }
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value"; }

run="" runs_dir="$repo/runs" output_dir=""
passed=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --*=*) option="${1%%=*}"; value="${1#*=}"; shift; set -- "$option" "$value" "$@" ;;
  esac
  case "$1" in
    --run) need_value "$@"; run="$2"; shift 2 ;;
    --shipped) need_value "$@"; [[ -d "$2" ]] || die "'$2' is not a directory"; passed+=("$1" "$2"); shift 2 ;;
    --environment|--feeds-root|--releases|--signatures|--declared-entry-points|--fix-commits|--program-store|--cache-dir|--processes|--memory-gb)
      need_value "$@"; passed+=("$1" "$2"); shift 2 ;;
    --runs-dir) need_value "$@"; runs_dir="$2"; shift 2 ;;
    --output-dir) need_value "$@"; output_dir="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument '$1'" ;;
  esac
done
[[ -n "$run" ]] || { usage >&2; die "--run is required"; }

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

if [[ -d "$run/jobs" ]]; then
  run_dir="$(cd "$run" && pwd)"
elif [[ -d "$runs_dir/$run/jobs" ]]; then
  run_dir="$(cd "$runs_dir/$run" && pwd)"
else
  die "run '$run' not found: neither '$run/jobs' nor '$runs_dir/$run/jobs' is a directory"
fi
[[ -n "$output_dir" ]] || output_dir="$repo/runs/reports/$(basename "$run_dir")-libraries"

exec "$python_bin" -m appsec_review.library_reachability --run "$run_dir" --output-dir "$output_dir" ${passed[@]+"${passed[@]}"}
