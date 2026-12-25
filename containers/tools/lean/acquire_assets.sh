#!/usr/bin/env bash
# Acquire deterministic host-local bundles for tool-lean into downloads/.
#
# 1. Resolves the Ubuntu 24.04 .deb closure for zstd, git, ca-certificates, and libgmp10 against
#    immutable snapshot 20261015T070000Z inside the Dockerfile's digest-pinned base, writing
#    downloads/lean-debs.tar and downloads/packages.manifest.
# 2. Optionally builds lean4checker v4.37.1 (--with-lean4checker or WITH_LEAN4CHECKER=1) and stages
#    pre-compiled Mathlib4 v4.37.1 .olean/.ilean files (--with-mathlib4 or WITH_MATHLIB4_CACHE=1)
#    under strict --cpus=2, --memory=4g, --memory-swap=4g, and LEAN_NUM_THREADS=2 caps so runtime
#    review containers execute 100% offline (--network=none) without compiling Mathlib. These two
#    run Lean in a container on this machine with network access, which the server fleet does not
#    offer, so they also need LEAN_BUILD_ON_THIS_MACHINE=1. Set it only on a machine meant for that.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
with_lean4checker="${WITH_LEAN4CHECKER:-0}"
with_mathlib4="${WITH_MATHLIB4_CACHE:-0}"
for arg in "$@"; do
  case "$arg" in
    --with-lean4checker) with_lean4checker=1 ;;
    --with-mathlib4) with_mathlib4=1 ;;
    *) echo "unknown option: $arg (expected --with-lean4checker or --with-mathlib4)" >&2; exit 2 ;;
  esac
done
if [[ "$with_lean4checker" == "1" || "$with_mathlib4" == "1" ]] && [[ "${LEAN_BUILD_ON_THIS_MACHINE:-0}" != "1" ]]; then
  echo "building lean4checker or Mathlib runs Lean on this machine; set LEAN_BUILD_ON_THIS_MACHINE=1 on a machine meant for that" >&2
  exit 2
fi

base="$(sed -n 's/^FROM \(ubuntu:24\.04@sha256:[0-9a-f]\{64\}\)$/\1/p' "$here/Dockerfile")"
[[ -n "$base" ]] || { echo "pinned Ubuntu base not found in Dockerfile" >&2; exit 1; }
ca_bundle="${APPSEC_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
[[ -r "$ca_bundle" ]] || { echo "CA bundle not readable: $ca_bundle" >&2; exit 1; }
mkdir -p "$here/downloads"

snapshot="20261015T070000Z"
packages="zstd git curl ca-certificates libgmp10 xz-utils"

docker run --rm --pull=missing --platform linux/amd64 --cpus=2 --memory=4g --memory-swap=4g --pids-limit=256 \
  -e DEBIAN_FRONTEND=noninteractive -e SNAPSHOT="$snapshot" -e PACKAGES="$packages" -e LEAN_NUM_THREADS=2 \
  -v "$ca_bundle:/etc/ssl/certs/ca-certificates.crt:ro" \
  -v "$here/downloads:/out" "$base" bash -euo pipefail -c '
    printf "APT::Snapshot \"%s\";\n" "$SNAPSHOT" > /etc/apt/apt.conf.d/50snapshot
    apt-get -o APT::Update::Error-Mode=any update -qq
    apt-get install -y -qq --download-only --no-install-recommends $PACKAGES >/dev/null
    cd /var/cache/apt/archives
    shopt -s nullglob
    mapfile -t debs < <(printf "%s\n" *.deb | LC_ALL=C sort)
    [[ "${#debs[@]}" -gt 0 ]]
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu \
      -cf /out/lean-debs.tar.partial "${debs[@]}"
    for deb in "${debs[@]}"; do
      printf "%s=%s %s %s\n" "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" \
        "$(sha256sum "$deb" | cut -d" " -f1)" "$deb"
    done > /out/packages.manifest
    mv /out/lean-debs.tar.partial /out/lean-debs.tar
    chown "$(stat -c %u:%g /out)" /out/lean-debs.tar /out/packages.manifest
  '

echo "packages: $(wc -l < "$here/downloads/packages.manifest")"
echo "bytes:    $(stat -c %s "$here/downloads/lean-debs.tar")"
echo "sha256:   $(sha256sum "$here/downloads/lean-debs.tar" | cut -d' ' -f1)"

if [[ "$with_lean4checker" == "1" || "$with_mathlib4" == "1" ]]; then
  lean_archive="$here/downloads/lean-4.37.1-linux.tar.zst"
  [[ -f "$lean_archive" ]] || {
    echo "missing $lean_archive; run python3 containers/build.py fetch tool-lean first" >&2
    exit 1
  }
  docker run --rm --pull=missing --platform linux/amd64 --cpus=2 --memory=4g --memory-swap=4g --pids-limit=256 \
    -e DEBIAN_FRONTEND=noninteractive -e LEAN_NUM_THREADS=2 \
    -e WITH_LEAN4CHECKER="$with_lean4checker" -e WITH_MATHLIB4_CACHE="$with_mathlib4" \
    -e LEAN4CHECKER_REV="${LEAN4CHECKER_REV:-v4.37.1}" \
    -e MATHLIB4_REV="${MATHLIB4_REV:-v4.37.1}" \
    -v "$ca_bundle:/tmp/host-ca.crt:ro" \
    -e SSL_CERT_FILE=/tmp/host-ca.crt -e GIT_SSL_CAINFO=/tmp/host-ca.crt \
    -v "$here/downloads:/out" "$base" bash -euo pipefail -c '
      mkdir /tmp/debs /opt/lean
      tar -xf /out/lean-debs.tar -C /tmp/debs
      cp /tmp/debs/*.deb /var/cache/apt/archives/
      apt-get install -y --no-download --no-install-recommends /tmp/debs/*.deb >/dev/null
      tar --zstd -xf /out/lean-4.37.1-linux.tar.zst --strip-components=1 -C /opt/lean
      export PATH="/opt/lean/bin:$PATH"
      export LEAN_NUM_THREADS=2

      if [[ "$WITH_LEAN4CHECKER" == "1" ]]; then
        git clone --depth 1 --branch "$LEAN4CHECKER_REV" https://github.com/leanprover/lean4checker.git /tmp/lean4checker
        (cd /tmp/lean4checker && lake build -- -M 3072 -T 200000)
        install -D -m 0555 /tmp/lean4checker/.lake/build/bin/lean4checker /tmp/checker-out/lean4checker
        ln -s lean4checker /tmp/checker-out/leanchecker
        tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu \
          -C /tmp/checker-out -cf /out/lean4checker-bin.tar.partial lean4checker leanchecker
        mv /out/lean4checker-bin.tar.partial /out/lean4checker-bin.tar
        chown "$(stat -c %u:%g /out)" /out/lean4checker-bin.tar
      fi

      if [[ "$WITH_MATHLIB4_CACHE" == "1" ]]; then
        git clone --depth 1 --branch "$MATHLIB4_REV" https://github.com/leanprover-community/mathlib4.git /tmp/mathlib4
        (
          cd /tmp/mathlib4
          lake exe cache get || lake build -- -M 3072 -T 200000
        )
        mkdir -p /tmp/mathlib4-stage
        cp -a /tmp/mathlib4/lakefile.* /tmp/mathlib4/lean-toolchain /tmp/mathlib4/lake-manifest.json /tmp/mathlib4-stage/ 2>/dev/null || true
        mkdir -p /tmp/mathlib4-stage/.lake/build/lib
        cp -a /tmp/mathlib4/.lake/build/lib/. /tmp/mathlib4-stage/.lake/build/lib/
        tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu --zstd \
          -C /tmp/mathlib4-stage -cf /out/mathlib4-cache.tar.zst.partial .
        mv /out/mathlib4-cache.tar.zst.partial /out/mathlib4-cache.tar.zst
        chown "$(stat -c %u:%g /out)" /out/mathlib4-cache.tar.zst
      fi
    '
fi
