#!/usr/bin/env bash
# scripts/host-limits.sh - see `scripts/host-limits.sh --help` and docs/operations/job-tuning.md.
set -euo pipefail
# shellcheck source=lib/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/lib/common.sh"
ops_main host-limits "$@"
