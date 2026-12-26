#!/usr/bin/env bash
# Keep the Linux disk cache in WSL below a limit, so Windows containers on the same host get the memory.
set -euo pipefail

UNIT="appsecreview-cache-limit.service"
UNIT_DIR="/etc/systemd/system"
ENV_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/deploy/dagster/.env"
CHECK_ONLY=0

usage() {
  cat <<'USAGE'
usage: scripts/configure-wsl-cache-limit.sh [--unit-dir DIR] [--env-file FILE] [--check]

Install, update or remove the service that drops the WSL disk cache when it grows past
APPSEC_REVIEW_WSL_CACHE_LIMIT (whole gibibytes, for example 12G) in deploy/dagster/.env. An unset value
removes the service. Dropping clean cache loses no data; later reads come from disk again.

  --check   Exit 0 when the installed service matches the setting, 1 when it does not
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --unit-dir) UNIT_DIR="${2:?--unit-dir needs a directory}"; shift 2 ;;
    --env-file) ENV_FILE="${2:?--env-file needs a file}"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

LIMIT=""
if [[ -f "${ENV_FILE}" ]]; then
  LIMIT="$(sed -n 's/^APPSEC_REVIEW_WSL_CACHE_LIMIT=//p' "${ENV_FILE}" | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -n "${LIMIT}" && ! "${LIMIT}" =~ ^[1-9][0-9]*[Gg]$ ]]; then
  echo "error: APPSEC_REVIEW_WSL_CACHE_LIMIT must be whole gibibytes such as 12G, not '${LIMIT}'" >&2
  exit 2
fi

content() {
  local kib=$(( ${LIMIT%[Gg]} * 1024 * 1024 ))
  cat <<EOF_UNIT
[Unit]
Description=Limit the WSL disk cache to ${LIMIT^^} for application security reviews

[Service]
ExecStart=/bin/sh -c 'while sleep 10; do while read -r key kib unit; do if [ "\$\$key" = Cached: ] && [ "\$\$kib" -gt ${kib} ]; then echo 1 > /proc/sys/vm/drop_caches; fi; done < /proc/meminfo; done'
Restart=always

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

TARGET="${UNIT_DIR%/}/${UNIT}"
if [[ -z "${LIMIT}" ]]; then
  matches() { [[ ! -e "${TARGET}" ]]; }
else
  matches() { [[ -f "${TARGET}" ]] && content | cmp -s - "${TARGET}"; }
fi

if matches; then
  echo "unchanged: ${TARGET} (limit ${LIMIT:-not set})"
  exit 0
fi
if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  echo "out-of-sync: ${TARGET} (limit ${LIMIT:-not set})" >&2
  exit 1
fi

SUDO=(sudo)
[[ "$(id -u)" -ne 0 && ! -w "${UNIT_DIR}" ]] || SUDO=()
LIVE=0
[[ "${UNIT_DIR%/}" != "/etc/systemd/system" ]] || LIVE=1

if [[ -z "${LIMIT}" ]]; then
  [[ "${LIVE}" -eq 0 ]] || "${SUDO[@]}" systemctl disable --now "${UNIT}"
  "${SUDO[@]}" rm -f "${TARGET}"
  [[ "${LIVE}" -eq 0 ]] || "${SUDO[@]}" systemctl daemon-reload
  echo "removed: ${TARGET}"
  exit 0
fi
content | "${SUDO[@]}" tee "${TARGET}" >/dev/null
"${SUDO[@]}" chmod 0644 "${TARGET}"
if [[ "${LIVE}" -eq 1 ]]; then
  "${SUDO[@]}" systemctl daemon-reload
  "${SUDO[@]}" systemctl enable "${UNIT}"
  "${SUDO[@]}" systemctl restart "${UNIT}"
fi
echo "updated: ${TARGET} (limit ${LIMIT^^})"
