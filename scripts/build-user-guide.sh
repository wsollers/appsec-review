#!/usr/bin/env bash
# scripts/build-user-guide.sh - render docs/user-guide.tex to docs/user-guide.pdf
# using the offline appsec-review/tool-report-latex:1.0.0 container image.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="${APPSEC_LATEX_IMAGE:-appsec-review/tool-report-latex:1.0.0}"
DOCKER_BIN="${APPSEC_DOCKER_BIN:-docker}"
INPUT_TEX="$REPO_ROOT/docs/user-guide.tex"
PALETTE_TEX="$REPO_ROOT/containers/report/latex/template/appsec-palette.tex"
OUTPUT_PDF="$REPO_ROOT/docs/user-guide.pdf"
KEEP_ARTIFACTS_DIR=""

usage() {
  cat <<'EOF'
usage: scripts/build-user-guide.sh [--keep-artifacts DIR] [-h|--help]

Render docs/user-guide.tex into docs/user-guide.pdf inside the isolated
appsec-review/tool-report-latex:1.0.0 container (--network none, --read-only,
--cap-drop ALL, --security-opt no-new-privileges, -no-shell-escape).

Options:
  --keep-artifacts DIR  Copy user-guide.log, user-guide.pdfinfo.txt,
                        and user-guide.txt into DIR (must be under repo)
  -h, --help            Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --keep-artifacts)
      [ "$#" -ge 2 ] || { echo "error: --keep-artifacts requires a directory path" >&2; exit 2; }
      KEEP_ARTIFACTS_DIR="$2"
      shift 2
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

[ -f "$INPUT_TEX" ] || { echo "error: missing $INPUT_TEX" >&2; exit 2; }
[ -f "$PALETTE_TEX" ] || { echo "error: missing $PALETTE_TEX" >&2; exit 2; }

if ! "$DOCKER_BIN" image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "error: required image not found locally: $IMAGE" >&2
  echo "hint: build it with: containers/build-all.sh build tool-report-latex" >&2
  exit 1
fi

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct -- docs/user-guide.tex 2>/dev/null || true)"
  fi
  SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765990800}"
fi

BUILD_DIR="$REPO_ROOT/test/tmp/userguide-build-$$"
mkdir -p "$BUILD_DIR"
cleanup() {
  rm -rf "$BUILD_DIR"
}
trap cleanup EXIT

"$DOCKER_BIN" run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 256 \
  --memory 2g \
  --cpus 2 \
  --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:rw,noexec,nosuid,mode=1777,size=512m \
  -e "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
  -e "FORCE_SOURCE_DATE=1" \
  -e "TEXINPUTS=/template//:/input//:" \
  -e "XDG_CACHE_HOME=/tmp/cache" \
  -e "TEXMFVAR=/tmp/texmf-var" \
  -e "TEXMFCONFIG=/tmp/texmf-config" \
  -e "TEXMFHOME=/tmp/texmf" \
  -v "$INPUT_TEX:/input/user-guide.tex:ro" \
  -v "$PALETTE_TEX:/template/appsec-palette.tex:ro" \
  -v "$BUILD_DIR:/scratch:rw" \
  --entrypoint /bin/sh \
  "$IMAGE" -c '
    set -eu
    mkdir -p "$XDG_CACHE_HOME" "$TEXMFVAR" "$TEXMFCONFIG" "$TEXMFHOME" /scratch/build
    cp /input/user-guide.tex /scratch/build/user-guide.tex
    cd /scratch/build

    pass=1
    while [ "$pass" -le 3 ]; do
      if ! xelatex -interaction=nonstopmode -halt-on-error -file-line-error -no-shell-escape \
          -output-directory /scratch/build user-guide.tex > "/scratch/build/pass-$pass.log" 2>&1; then
        tail -n 60 "/scratch/build/pass-$pass.log" >&2
        cp "/scratch/build/pass-$pass.log" /scratch/user-guide.log 2>/dev/null || true
        echo "build-user-guide: xelatex failed on pass $pass" >&2
        exit 1
      fi
      cp /scratch/build/user-guide.log /scratch/user-guide.log
      if [ "$pass" -ge 2 ] && ! grep -q "Rerun to get\|Label(s) may have changed" /scratch/user-guide.log; then
        break
      fi
      pass=$((pass + 1))
    done

    cp /scratch/build/user-guide.pdf /scratch/user-guide.pdf
    pdfinfo /scratch/user-guide.pdf > /scratch/user-guide.pdfinfo.txt
    pdftotext -layout /scratch/user-guide.pdf /scratch/user-guide.txt
    cat /scratch/user-guide.pdfinfo.txt
    overfull="$(grep -c "Overfull" /scratch/user-guide.log || true)"
    echo "overfull-boxes: $overfull"
    echo "build-user-guide: rendered after $pass pass(es)"
  '

mv -f "$BUILD_DIR/user-guide.pdf" "$OUTPUT_PDF"

if [ -n "$KEEP_ARTIFACTS_DIR" ]; then
  mkdir -p "$KEEP_ARTIFACTS_DIR"
  cp "$BUILD_DIR/user-guide.log" "$KEEP_ARTIFACTS_DIR/user-guide.log"
  cp "$BUILD_DIR/user-guide.pdfinfo.txt" "$KEEP_ARTIFACTS_DIR/user-guide.pdfinfo.txt"
  cp "$BUILD_DIR/user-guide.txt" "$KEEP_ARTIFACTS_DIR/user-guide.txt"
fi

echo "wrote: $OUTPUT_PDF"
