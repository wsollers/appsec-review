#!/usr/bin/env bash
# scripts/review-restart.sh - see `scripts/review-restart.sh --help` and docs/operations/operator-scripts.md.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/lib/common.sh"
ops_main review-restart "$@"
