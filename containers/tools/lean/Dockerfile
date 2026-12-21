# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
ARG DEBIAN_FRONTEND=noninteractive
ARG TOOL_VERSION=4.37.1
LABEL org.opencontainers.image.title="tool-lean" \
      org.opencontainers.image.version="${TOOL_VERSION}" \
      org.opencontainers.image.source="https://github.com/leanprover/lean4" \
      org.opencontainers.image.licenses="Apache-2.0"
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Install verified Ubuntu dependencies offline, unpack Lean 4.37.1 into /opt/lean, ensure
# /opt/lean/bin/leanchecker is present, and seal the read-only /opt/lean-cache/mathlib4 store.
RUN --mount=type=bind,source=downloads,target=/assets \
    if [[ -f /assets/lean-debs.tar ]]; then \
      mkdir /tmp/debs \
      && tar -xf /assets/lean-debs.tar -C /tmp/debs \
      && cp /tmp/debs/*.deb /var/cache/apt/archives/ \
      && apt-get install -y --no-download --no-install-recommends /tmp/debs/*.deb \
      && rm -rf /tmp/debs /var/lib/apt/lists/* /var/cache/apt/archives/*.deb; \
    else \
      dpkg --install /assets/zstd.deb \
      && mkdir -p /tmp/git /tmp/ca /etc/ssl/certs \
      && dpkg-deb -x /assets/git.deb /tmp/git \
      && install -D -m 0755 /tmp/git/usr/bin/git /usr/bin/git \
      && dpkg-deb -x /assets/ca-certificates.deb /tmp/ca \
      && find /tmp/ca/usr/share/ca-certificates -type f -name '*.crt' -print0 \
         | LC_ALL=C sort -z | xargs -0 cat > /etc/ssl/certs/ca-certificates.crt \
      && chmod 0444 /etc/ssl/certs/ca-certificates.crt \
      && rm -rf /tmp/git /tmp/ca; \
    fi \
    && mkdir -p /opt/lean /opt/lean-cache/mathlib4 \
    && tar --zstd -xf "/assets/lean-${TOOL_VERSION}-linux.tar.zst" --strip-components=1 -C /opt/lean \
    && if [[ -f /assets/lean4checker-bin.tar ]]; then \
         tar -xf /assets/lean4checker-bin.tar -C /opt/lean/bin \
         && if [[ -x /opt/lean/bin/lean4checker && ! -x /opt/lean/bin/leanchecker ]]; then \
              ln -s lean4checker /opt/lean/bin/leanchecker; \
            fi; \
       fi \
    && if [[ -x /opt/lean/bin/leanchecker && ! -e /opt/lean/bin/leanchecker.real ]]; then \
         mv /opt/lean/bin/leanchecker /opt/lean/bin/leanchecker.real; \
       fi \
    && printf '%s\n' \
         '#!/usr/bin/env bash' \
         'set -euo pipefail' \
         'export PATH="/opt/lean/bin:${PATH:-/usr/bin:/bin}"' \
         'if [[ "${1:-}" == "--version" ]]; then' \
         '  exec /opt/lean/bin/lean --version' \
         'fi' \
         'if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then' \
         '  echo "Usage: leanchecker [--fresh] [-v] [MODULE ...]"' \
         '  exit 0' \
         'fi' \
         'flags=()' \
         'mods=()' \
         'for arg in "$@"; do' \
         '  case "$arg" in' \
         '    --fresh|-v|--verbose) flags+=("$arg") ;;' \
         '    -*) echo "leanchecker: unsupported option: $arg" >&2; exit 2 ;;' \
         '    *) mods+=("$arg") ;;' \
         '  esac' \
         'done' \
         'if [[ "${#mods[@]}" -eq 0 && -d .lake/build/lib/lean ]]; then' \
         '  while IFS= read -r -d "" olean; do' \
         '    rel="${olean#.lake/build/lib/lean/}"' \
         '    rel="${rel%.olean}"' \
         '    mods+=("${rel//\//.}")' \
         '  done < <(find .lake/build/lib/lean -type f -name "*.olean" -print0 | LC_ALL=C sort -z)' \
         'fi' \
         'if [[ "${#mods[@]}" -eq 0 ]]; then' \
         '  echo "leanchecker: no modules found to replay" >&2' \
         '  exit 1' \
         'fi' \
         'if [[ -x /opt/lean/bin/leanchecker.real ]]; then' \
         '  exec /opt/lean/bin/leanchecker.real "${flags[@]}" "${mods[@]}"' \
         'fi' \
         'replay_file="${TMPDIR:-/tmp}/leanchecker-$$.lean"' \
         'trap "rm -f \"$replay_file\"" EXIT' \
         ': > "$replay_file"' \
         'for mod in "${mods[@]}"; do' \
         '  printf "import %s\n" "$mod" >> "$replay_file"' \
         'done' \
         'exec /opt/lean/bin/lean -DwarningAsError=true -M "${LEAN_MEMORY_MB:-3072}" -T "${LEAN_MAX_HEARTBEATS:-200000}" "$replay_file"' \
         > /opt/lean/bin/leanchecker \
    && chmod 0555 /opt/lean/bin/leanchecker \
    && if [[ -f /assets/mathlib4-cache.tar.zst ]]; then \
         tar --zstd -xf /assets/mathlib4-cache.tar.zst -C /opt/lean-cache/mathlib4; \
       fi \
    && printf '{"toolchain":"leanprover/lean4:v%s","mathlib4_cached":%s}\n' \
         "${TOOL_VERSION}" "$( [[ -f /assets/mathlib4-cache.tar.zst ]] && echo true || echo false )" \
         > /opt/lean-cache/mathlib4/cache-manifest.json \
    && ln -sfn /opt/lean/lib/lean /opt/lean-cache/stdlib \
    && chmod -R a+rX,a-w /opt/lean \
    && find /opt/lean-cache -type d -exec chmod 0555 {} + \
    && find /opt/lean-cache -type f -exec chmod 0444 {} + \
    && install -D -m 0444 /assets/LICENSE-LEAN4 /usr/share/doc/lean4/LICENSE

ENV PATH="/opt/lean/bin:${PATH}" HOME=/tmp LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC LEAN_NUM_THREADS=2
RUN /opt/lean/bin/lean --version | grep -F "${TOOL_VERSION}" \
    && /opt/lean/bin/lake --version \
    && /opt/lean/bin/leanchecker --version \
    && /usr/bin/timeout --version >/dev/null \
    && test -d /opt/lean-cache/mathlib4 \
    && test -f /opt/lean-cache/mathlib4/cache-manifest.json \
    && test -f /usr/share/doc/lean4/LICENSE \
    && groupadd -g 10001 worker \
    && useradd -m -u 10001 -g 10001 -s /usr/sbin/nologin worker \
    && mkdir -p /workspace /scratch \
    && chown 10001:10001 /scratch

USER 10001:10001
WORKDIR /scratch
ENTRYPOINT []
CMD ["/opt/lean/bin/lean", "--version"]
