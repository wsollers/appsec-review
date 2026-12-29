#!/usr/bin/env bash
# Idempotently provision and verify the four appsecreview systemd slice units on native WSL/Linux.
# Ensures host slice ceilings always exceed Docker Compose service and action container limits.
set -euo pipefail

UNIT_DIR="/etc/systemd/system"
NO_RELOAD=0
CHECK_ONLY=0
ENV_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/deploy/dagster/.env"

usage() {
  cat <<'EOF'
usage: scripts/configure-wsl-slices.sh [--unit-dir DIR] [--env-file FILE] [--no-reload] [--check]

Provision or verify the appsecreview systemd slice hierarchy (defaults shown):
  appsecreview.slice           CPUQuota=2400%  MemoryMax=28G  MemorySwapMax=0  TasksMax=20480
  appsecreview-services.slice  CPUQuota=1600%  MemoryMax=20G  MemorySwapMax=0  TasksMax=16384
  appsecreview-actions.slice   CPUQuota=800%   MemoryMax=10G  MemorySwapMax=0  TasksMax=2048
  appsecreview-engine.slice    CPUQuota=200%   MemoryMax=2G   MemorySwapMax=0  TasksMax=2048

The services TasksMax stays above the sum of the pids_limit values in deploy/dagster/compose.yaml:
a container sees only its own limit, so that one has to be the first it reaches.

Options:
  --unit-dir DIR  Target directory for .slice files (default: /etc/systemd/system)
  --env-file FILE Per-host settings file (default: deploy/dagster/.env of this checkout). It may set
                  APPSEC_REVIEW_SLICE_MEMORY (root), APPSEC_REVIEW_SERVICES_SLICE_MEMORY and
                  APPSEC_REVIEW_ACTIONS_SLICE_MEMORY as whole gibibytes, for example 42G
  --no-reload     Skip 'systemctl daemon-reload' even when targeting /etc/systemd/system
  --check         Dry-run check only: exit 0 if all slice units match, 1 if any are missing or differ
  -h, --help      Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --unit-dir)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "error: --unit-dir requires a directory argument" >&2
        exit 2
      fi
      UNIT_DIR="$2"
      shift 2
      ;;
    --unit-dir=*)
      UNIT_DIR="${1#--unit-dir=}"
      if [[ -z "${UNIT_DIR}" ]]; then
        echo "error: --unit-dir requires a non-empty directory argument" >&2
        exit 2
      fi
      shift
      ;;
    --env-file)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "error: --env-file requires a file argument" >&2
        exit 2
      fi
      ENV_FILE="$2"
      shift 2
      ;;
    --no-reload)
      NO_RELOAD=1
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

slice_memory() {
  local key="$1" default="$2" value=""
  if [[ -f "${ENV_FILE}" ]]; then
    value="$(sed -n "s/^${key}=//p" "${ENV_FILE}" | tail -n 1 | tr -d '[:space:]')"
  fi
  value="${value:-${default}}"
  if [[ ! "${value}" =~ ^[1-9][0-9]*[Gg]$ ]]; then
    echo "error: ${key} must be whole gibibytes such as ${default}, not '${value}'" >&2
    return 2
  fi
  echo "${value^^}"
}

ROOT_MEMORY="$(slice_memory APPSEC_REVIEW_SLICE_MEMORY 28G)"
SERVICES_MEMORY="$(slice_memory APPSEC_REVIEW_SERVICES_SLICE_MEMORY 20G)"
ACTIONS_MEMORY="$(slice_memory APPSEC_REVIEW_ACTIONS_SLICE_MEMORY 10G)"
for value in "${SERVICES_MEMORY}" "${ACTIONS_MEMORY}"; do
  if (( ${value%G} > ${ROOT_MEMORY%G} )); then
    echo "error: a child slice of ${value} exceeds the root slice of ${ROOT_MEMORY}" >&2
    exit 2
  fi
done

slice_content() {
  local name="$1"
  case "${name}" in
    appsecreview.slice)
      cat <<EOF
[Unit]
Description=Aggregate application security review budget

[Slice]
CPUQuota=2400%
MemoryMax=${ROOT_MEMORY}
MemorySwapMax=0
TasksMax=20480
EOF
      ;;
    appsecreview-services.slice)
      cat <<EOF
[Unit]
Description=Application security review service budget

[Slice]
CPUQuota=1600%
MemoryMax=${SERVICES_MEMORY}
MemorySwapMax=0
TasksMax=16384
EOF
      ;;
    appsecreview-actions.slice)
      cat <<EOF
[Unit]
Description=Application security review action budget

[Slice]
CPUQuota=800%
MemoryMax=${ACTIONS_MEMORY}
MemorySwapMax=0
TasksMax=2048
EOF
      ;;
    appsecreview-engine.slice)
      cat <<'EOF'
[Unit]
Description=Application security review engine budget

[Slice]
CPUQuota=200%
MemoryMax=2G
MemorySwapMax=0
TasksMax=2048
EOF
      ;;
    *)
      echo "error: unknown slice unit: ${name}" >&2
      return 1
      ;;
  esac
}

SLICES=(
  "appsecreview.slice"
  "appsecreview-services.slice"
  "appsecreview-actions.slice"
  "appsecreview-engine.slice"
)

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  drift=0
  for name in "${SLICES[@]}"; do
    target="${UNIT_DIR%/}/${name}"
    if [[ ! -f "${target}" ]]; then
      echo "missing: ${target}" >&2
      drift=1
    elif ! slice_content "${name}" | cmp -s - "${target}"; then
      echo "out-of-sync: ${target}" >&2
      drift=1
    else
      echo "ok: ${target}"
    fi
  done
  exit "${drift}"
fi

NEED_SUDO_WRITE=0
CANONICAL_SYSTEMD_DIR="/etc/systemd/system"
if [[ "${UNIT_DIR%/}" == "${CANONICAL_SYSTEMD_DIR}" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    NEED_SUDO_WRITE=1
  fi
elif [[ -d "${UNIT_DIR}" && ! -w "${UNIT_DIR}" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    NEED_SUDO_WRITE=1
  fi
fi

if [[ "${NEED_SUDO_WRITE}" -eq 1 ]]; then
  sudo mkdir -p "${UNIT_DIR}"
else
  mkdir -p "${UNIT_DIR}"
fi

updated=0
for name in "${SLICES[@]}"; do
  target="${UNIT_DIR%/}/${name}"
  if [[ -f "${target}" ]] && slice_content "${name}" | cmp -s - "${target}"; then
    echo "unchanged: ${target}"
    continue
  fi
  staged="${UNIT_DIR%/}/.${name}.tmp.$$"
  if [[ "${NEED_SUDO_WRITE}" -eq 1 ]]; then
    slice_content "${name}" | sudo tee "${staged}" >/dev/null
    sudo chmod 0644 "${staged}"
    sudo mv -f "${staged}" "${target}"
  else
    slice_content "${name}" > "${staged}"
    chmod 0644 "${staged}"
    mv -f "${staged}" "${target}"
  fi
  echo "updated: ${target}"
  updated=1
done

if [[ "${NO_RELOAD}" -eq 0 && "${UNIT_DIR%/}" == "${CANONICAL_SYSTEMD_DIR}" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    systemctl daemon-reload
  else
    sudo systemctl daemon-reload
  fi
  echo "reloaded: systemctl daemon-reload (updated=${updated})"
fi
