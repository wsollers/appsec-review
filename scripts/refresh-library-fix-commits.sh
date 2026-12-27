#!/usr/bin/env bash
# Read the public fix commits of the supported libraries and pin what they changed.
#
#   scripts/refresh-library-fix-commits.sh
#   scripts/refresh-library-fix-commits.sh --offline
#
# Delegates to `python -m appsec_review.library_reachability.fix_commit_refresh`. This goes online: it asks osv.dev by CVE id
# and clones the libraries' own public repositories. It always asks for every CVE of every supported library and reads no run,
# so nothing about a reviewed product leaves the machine. See docs/operations/job_library_reachability.md.
#
# Works from any current directory. Exit status: 0 success, 2 usage or input error.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$script_dir/.." && pwd)"

usage() {
  cat <<EOF
Usage: scripts/refresh-library-fix-commits.sh [options]

Read the public fix commits of the supported libraries and pin what they changed.

Options:
  --feeds-root <dir>   synced vulnerability feeds (default: <repo>/data/feeds)
  --cache-dir <dir>    clones and answers, about 1.2 GB (default: <repo>/data/caches/library-fix-commits)
  --output <file>      file to write (default: the pinned file that the library check reads)
  --library <name>     only this library, for a trial; needs --output (repeatable)
  --offline            use only what the cache holds
  -h, --help           show this help

Environment:
  APPSEC_PYTHON        Python 3.11+ interpreter to use (default: <repo>/.venv, then python3)
EOF
}

die() { echo "refresh-library-fix-commits: $*" >&2; exit 2; }

passed=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --feeds-root|--cache-dir|--output|--library)
      [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value"; passed+=("$1" "$2"); shift 2 ;;
    --offline) passed+=("$1"); shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument '$1'" ;;
  esac
done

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

exec "$python_bin" -m appsec_review.library_reachability.fix_commit_refresh ${passed[@]+"${passed[@]}"}
