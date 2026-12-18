#!/usr/bin/env bash
# scripts/build-developer-guide.sh - render docs/developer-guide.tex to docs/developer-guide.pdf
# using the offline appsec-review/tool-report-latex:1.0.0 container image.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="${APPSEC_LATEX_IMAGE:-appsec-review/tool-report-latex:1.0.0}"
DOCKER_BIN="${APPSEC_DOCKER_BIN:-docker}"
INPUT_TEX="$REPO_ROOT/docs/developer-guide.tex"
JOBS_TEX="$REPO_ROOT/docs/generated/developer-guide-jobs.tex"
DOSSIERS_DIR="$REPO_ROOT/docs/jobs/pdf"
PALETTE_TEX="$REPO_ROOT/containers/report/latex/template/appsec-palette.tex"
OUTPUT_PDF="$REPO_ROOT/docs/developer-guide.pdf"
KEEP_ARTIFACTS_DIR=""

usage() {
  cat <<'EOF'
usage: scripts/build-developer-guide.sh [--keep-artifacts DIR] [-h|--help]

Render docs/developer-guide.tex into docs/developer-guide.pdf inside the isolated
appsec-review/tool-report-latex:1.0.0 container (--network none, --read-only,
--cap-drop ALL, --security-opt no-new-privileges, -no-shell-escape).

Options:
  --keep-artifacts DIR  Copy developer-guide.log, developer-guide.pdfinfo.txt,
                        and developer-guide.txt into DIR (must be under repo)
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
[ -f "$JOBS_TEX" ] || { echo "error: missing $JOBS_TEX (run scripts/generate-job-dossiers.py)" >&2; exit 2; }
[ -d "$DOSSIERS_DIR" ] || { echo "error: missing $DOSSIERS_DIR (run scripts/generate-job-dossiers.py)" >&2; exit 2; }
[ -f "$PALETTE_TEX" ] || { echo "error: missing $PALETTE_TEX" >&2; exit 2; }

if ! "$DOCKER_BIN" image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "error: required image not found locally: $IMAGE" >&2
  echo "hint: build it with: containers/build-all.sh build tool-report-latex" >&2
  exit 1
fi

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct -- docs/developer-guide.tex 2>/dev/null || true)"
  fi
  SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765893600}"
fi

BUILD_DIR="$REPO_ROOT/test/tmp/devguide-build-$$"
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
  -v "$INPUT_TEX:/input/developer-guide.tex:ro" \
  -v "$JOBS_TEX:/input/developer-guide-jobs.tex:ro" \
  -v "$DOSSIERS_DIR:/dossiers:ro" \
  -v "$PALETTE_TEX:/template/appsec-palette.tex:ro" \
  -v "$BUILD_DIR:/scratch:rw" \
  --entrypoint /bin/sh \
  "$IMAGE" -c '
    set -eu
    mkdir -p "$XDG_CACHE_HOME" "$TEXMFVAR" "$TEXMFCONFIG" "$TEXMFHOME" /scratch/build
    cp /input/developer-guide.tex /scratch/build/developer-guide.tex
    cp /input/developer-guide-jobs.tex /scratch/build/developer-guide-jobs.tex
    cd /scratch/build

    pass=1
    while [ "$pass" -le 3 ]; do
      if ! xelatex -interaction=nonstopmode -halt-on-error -file-line-error -no-shell-escape \
          -output-directory /scratch/build developer-guide.tex > "/scratch/build/pass-$pass.log" 2>&1; then
        tail -n 60 "/scratch/build/pass-$pass.log" >&2
        cp "/scratch/build/pass-$pass.log" /scratch/developer-guide.log 2>/dev/null || true
        echo "build-developer-guide: xelatex failed on pass $pass" >&2
        exit 1
      fi
      cp /scratch/build/developer-guide.log /scratch/developer-guide.log
      if [ "$pass" -ge 2 ] && ! grep -q "Rerun to get\|Label(s) may have changed" /scratch/build/developer-guide.log; then
        break
      fi
      pass=$((pass + 1))
    done

    cp /scratch/build/developer-guide.pdf /scratch/developer-guide.pdf
    pdfinfo /scratch/developer-guide.pdf > /scratch/developer-guide.pdfinfo.txt
    pdftotext -layout /scratch/developer-guide.pdf /scratch/developer-guide.txt
    cat /scratch/developer-guide.pdfinfo.txt
    overfull="$(grep -c "Overfull" /scratch/developer-guide.log || true)"
    echo "overfull-boxes: $overfull"
    echo "build-developer-guide: rendered after $pass pass(es)"
  '

mv -f "$BUILD_DIR/developer-guide.pdf" "$OUTPUT_PDF"

if [ -n "$KEEP_ARTIFACTS_DIR" ]; then
  mkdir -p "$KEEP_ARTIFACTS_DIR"
  cp "$BUILD_DIR/developer-guide.log" "$KEEP_ARTIFACTS_DIR/developer-guide.log"
  cp "$BUILD_DIR/developer-guide.pdfinfo.txt" "$KEEP_ARTIFACTS_DIR/developer-guide.pdfinfo.txt"
  cp "$BUILD_DIR/developer-guide.txt" "$KEEP_ARTIFACTS_DIR/developer-guide.txt"
fi

echo "wrote: $OUTPUT_PDF"
