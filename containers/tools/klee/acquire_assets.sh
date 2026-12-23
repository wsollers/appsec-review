#!/usr/bin/env bash
# Resolve the two APT closures used by the offline Dockerfile against the same pinned Ubuntu base:
# "runtime" is what the image keeps (clang, LLVM tools, headers, solver, Python), "build" is what
# compiling KLEE, klee-uclibc and libc++ needs on top of it. Nothing is installed on the host.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
base="$(sed -n 's/^FROM \(ubuntu:24.04@sha256:[0-9a-f]\{64\}\) AS runtime$/\1/p' "$here/Dockerfile")"
[[ -n "$base" ]] || { echo "pinned Ubuntu base not found in Dockerfile" >&2; exit 1; }
ca_bundle="${APPSEC_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
[[ -r "$ca_bundle" ]] || { echo "CA bundle not readable: $ca_bundle" >&2; exit 1; }
mkdir -p "$here/downloads"

docker run --rm --pull=missing --platform linux/amd64 --cpus 2 --memory 1g --pids-limit 256 \
  -e DEBIAN_FRONTEND=noninteractive -e SNAPSHOT=20261015T070000Z \
  -v "$ca_bundle:/etc/ssl/certs/ca-certificates.crt:ro" \
  -v "$here/downloads:/out" "$base" bash -euo pipefail -c '
    printf "APT::Snapshot \"%s\";\n" "$SNAPSHOT" > /etc/apt/apt.conf.d/50snapshot
    apt-get -o APT::Update::Error-Mode=any update -qq
    closure() {
      local name="$1"; shift
      rm -f /var/cache/apt/archives/*.deb
      apt-get install -y -qq --download-only --no-install-recommends "$@" >/dev/null
      mkdir -p "/work/$name"
      mv /var/cache/apt/archives/*.deb "/work/$name/"
    }
    closure runtime clang-18 llvm-18 libstdc++-13-dev libc6-dev libz3-4 libsqlite3-0 libzstd1 zlib1g \
      python3 python3-tabulate
    # The build closure is resolved with the runtime closure installed, so the tar holds only its additions.
    apt-get install -y -qq --no-install-recommends /work/runtime/*.deb >/dev/null
    closure build llvm-18-dev libz3-dev libsqlite3-dev libzstd-dev zlib1g-dev libncurses-dev \
      cmake make binutils file gcc patch xz-utils
    cd /work
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu --mode=u=rwX,go=rX \
      -cf /out/klee-debs.tar.partial build runtime
    for deb in */*.deb; do
      printf "%s=%s %s %s\n" "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" \
        "$(sha256sum "$deb" | cut -d" " -f1)" "$deb"
    done > /out/packages.manifest
    mv /out/klee-debs.tar.partial /out/klee-debs.tar
    chown "$(stat -c %u:%g /out)" /out/klee-debs.tar /out/packages.manifest
  '
echo "packages: $(wc -l < "$here/downloads/packages.manifest")"
echo "bytes:    $(stat -c %s "$here/downloads/klee-debs.tar")"
echo "sha256:   $(sha256sum "$here/downloads/klee-debs.tar" | cut -d' ' -f1)"
