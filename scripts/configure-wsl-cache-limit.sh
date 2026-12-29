#!/usr/bin/env bash
# Keep the Linux disk cache in WSL below a limit while Windows needs the memory for its own containers.
set -euo pipefail

UNIT="appsecreview-cache-limit.service"
LOOP="appsecreview-cache-limit.sh"
UNIT_DIR="/etc/systemd/system"
ENV_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/deploy/dagster/.env"
CHECK_ONLY=0

usage() {
  cat <<'USAGE'
usage: scripts/configure-wsl-cache-limit.sh [--unit-dir DIR] [--env-file FILE] [--check]

Install, update or remove the service that trims the WSL disk cache to APPSEC_REVIEW_WSL_CACHE_LIMIT (whole
gibibytes, for example 12G) in deploy/dagster/.env. It trims only while less than an eighth of the Windows
memory is free, or less than a quarter while Windows containers run, and always when it cannot find that out. An
unset value removes the service. Trimming clean cache loses no data; later reads come from disk again.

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

unit_content() {
  cat <<EOF_UNIT
[Unit]
Description=Limit the WSL disk cache to ${LIMIT^^} for application security reviews

[Service]
ExecStart=/bin/sh ${UNIT_DIR%/}/${LOOP}
Restart=always

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

loop_content() {
  cat <<EOF_LIMIT
#!/bin/sh
# Installed by scripts/configure-wsl-cache-limit.sh; do not edit.
limit_kib=$(( ${LIMIT%[Gg]} * 1024 * 1024 ))
EOF_LIMIT
  cat <<'EOF_LOOP'
powershell=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
# CExecSvc runs once in each process-isolated Windows container.
query='$ErrorActionPreference = "Stop"
$os = Get-CimInstance Win32_OperatingSystem -Property FreePhysicalMemory, TotalVisibleMemorySize
$containers = @(Get-Process | Where-Object ProcessName -eq CExecSvc).Count
$share = if ($containers) { 4 } else { 8 }
if ($os.FreePhysicalMemory * $share -lt $os.TotalVisibleMemorySize) { "needed" }
elseif ($containers) { "watch" } else { "spare" }'

excess_kib() {
  cached=0 shared=0
  while read -r key kib _; do
    case "$key" in Cached:) cached=$kib ;; Shmem:) shared=$kib ;; esac
  done < /proc/meminfo
  echo $(( cached - shared - limit_kib ))
}

windows_memory() {
  (cd /mnt/c/Windows && timeout -k 5 20 "$powershell" -NoProfile -NonInteractive -Command "$query" \
    </dev/null 2>/dev/null) | tr -d '[:space:]'
}

# The top cgroup covers all page cache, whichever cgroup it is charged to. The kernel refuses the write when it
# cannot reclaim that much.
trim() {
  if [ -w /sys/fs/cgroup/memory.reclaim ] \
    && echo "$(( $1 * 1024 ))" 2>/dev/null > /sys/fs/cgroup/memory.reclaim; then
    return
  fi
  [ "$(excess_kib)" -le 0 ] || echo 1 > /proc/sys/vm/drop_caches
}

while :; do
  excess=$(excess_kib)
  pause=10
  if [ "$excess" -gt 0 ]; then
    case "$(windows_memory)" in
      spare) pause=30 ;;
      watch) ;; # A container can grow quickly, so ask again soon.
      *) trim "$excess" ;;
    esac
  fi
  sleep "$pause"
done
EOF_LOOP
}

TARGET="${UNIT_DIR%/}/${UNIT}"
LOOP_TARGET="${UNIT_DIR%/}/${LOOP}"
if [[ -z "${LIMIT}" ]]; then
  matches() { [[ ! -e "${TARGET}" && ! -e "${LOOP_TARGET}" ]]; }
else
  matches() {
    [[ -f "${TARGET}" && -f "${LOOP_TARGET}" ]] && unit_content | cmp -s - "${TARGET}" \
      && loop_content | cmp -s - "${LOOP_TARGET}"
  }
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
  "${SUDO[@]}" rm -f "${TARGET}" "${LOOP_TARGET}"
  [[ "${LIVE}" -eq 0 ]] || "${SUDO[@]}" systemctl daemon-reload
  echo "removed: ${TARGET}"
  exit 0
fi
loop_content | "${SUDO[@]}" tee "${LOOP_TARGET}" >/dev/null
unit_content | "${SUDO[@]}" tee "${TARGET}" >/dev/null
"${SUDO[@]}" chmod 0644 "${LOOP_TARGET}" "${TARGET}"
if [[ "${LIVE}" -eq 1 ]]; then
  "${SUDO[@]}" systemctl daemon-reload
  "${SUDO[@]}" systemctl enable "${UNIT}"
  "${SUDO[@]}" systemctl restart "${UNIT}"
fi
echo "updated: ${TARGET} (limit ${LIMIT^^})"
