# syntax=docker/dockerfile:1
# DDNet's build dependencies on top of the repository's C++ build image. appsec-review and the
# GitHub-style scan both derive their CodeQL image from the result.
# The review build runs without network, so the snapshot's locked crates are vendored here.
# The context holds only Cargo manifests; no DDNet source enters the image.
ARG BASE
FROM ${BASE}
ARG BASE_USER
USER root
# The first package group is the list in DDNet's own .github/workflows/codeql-analysis.yml. The
# second is what ubuntu-latest runners already carry, plus Rust 1.85 (Cargo.lock needs edition 2024).
#
# The base pins apt to a dated snapshot.ubuntu.com index, which allows one slow connection. Versions
# and hashes still come from that index; packages are tried on the regular mirror first, and apt
# fetches from the snapshot whatever the mirror no longer has under the same hash.
RUN --mount=type=cache,id=ddnet-apt-archives,target=/var/cache/apt/archives,sharing=locked \
    --mount=type=cache,id=ddnet-apt-lists,target=/var/lib/apt/lists,sharing=locked <<'SH'
set -eu
export DEBIAN_FRONTEND=noninteractive
packages="pkg-config cmake ninja-build libfreetype6-dev libnotify-dev libsdl2-dev libsqlite3-dev
  libavcodec-dev libavformat-dev libavutil-dev libswresample-dev libswscale-dev libx264-dev
  libmariadb-dev libwebsockets-dev libvulkan-dev glslang-tools spirv-tools libglew-dev
  rustc-1.85 cargo-1.85 libcurl4-openssl-dev libssl-dev zlib1g-dev libpng-dev libopus-dev
  libopusfile-dev libogg-dev libwavpack-dev python3 git ca-certificates gcc g++"
printf 'Binary::apt-get::APT::Keep-Downloaded-Packages "true";\nDPkg::Post-Invoke "";\nAPT::Update::Post-Invoke "";\n' \
  > /tmp/keep.conf
rm -f /etc/apt/apt.conf.d/docker-clean
apt-get update -qq
apt-get install -y -qq --no-install-recommends --print-uris $packages | tr -d "'" > /tmp/uris
mirrored=0
while read -r uri name size hash; do
  [ -f "/var/cache/apt/archives/$name" ] && continue
  path=${uri#*/pool/}
  if /usr/lib/apt/apt-helper -qq download-file "http://archive.ubuntu.com/ubuntu/pool/$path" \
      "/var/cache/apt/archives/$name" "$hash" >/dev/null 2>&1; then mirrored=$((mirrored + 1))
  else rm -f "/var/cache/apt/archives/$name" "/var/cache/apt/archives/$name.FAILED"; fi
done < /tmp/uris
echo "packages: $(wc -l < /tmp/uris), from regular mirror: $mirrored"
APT_CONFIG=/tmp/keep.conf apt-get install -y -qq --no-install-recommends $packages
ln -sf /usr/bin/rustc-1.85 /usr/local/bin/rustc
# /usr/bin/cargo-1.85 is a shell script. The review trusts a compiler only if it can hash the binary itself.
ln -sf /usr/lib/rust-1.85/bin/cargo /usr/local/bin/cargo
rm -f /tmp/keep.conf /tmp/uris
SH
COPY manifests/ /tmp/manifests/
RUN mkdir -p /opt/ddnet-cargo && cd /tmp/manifests \
 && find src -name Cargo.toml -execdir touch lib.rs ';' \
 && CARGO_HOME=/tmp/cargo cargo vendor --locked --quiet /opt/ddnet-cargo/vendor \
 && printf '%s\n' '[source.crates-io]' 'replace-with = "vendored-sources"' '' '[source.vendored-sources]' \
      'directory = "/opt/ddnet-cargo/vendor"' '' '[net]' 'offline = true' > /opt/ddnet-cargo/config.toml \
 && chmod -R a+rX /opt/ddnet-cargo && rm -rf /tmp/manifests /tmp/cargo
ENV CARGO_HOME=/opt/ddnet-cargo
USER ${BASE_USER}
