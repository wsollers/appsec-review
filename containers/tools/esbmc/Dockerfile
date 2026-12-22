# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3 AS unpack
ARG DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# The release executable carries about 690 MB of debug symbols. They are removed here, so
# /usr/share/doc/esbmc/UPSTREAM-SHA256 records the digest of the executable as published.
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir /tmp/debs \
    && tar -xf /assets/esbmc-debs.tar -C /tmp/debs \
    && apt-get install -y --no-install-recommends /tmp/debs/build/*.deb \
    && unzip -q /assets/esbmc-linux.zip -d /tmp/esbmc \
    && install -d /opt/esbmc/bin /opt/esbmc/doc \
    && (cd /tmp/esbmc/release/bin && sha256sum esbmc) > /opt/esbmc/doc/UPSTREAM-SHA256 \
    && strip --strip-all -o /opt/esbmc/bin/esbmc /tmp/esbmc/release/bin/esbmc \
    && chmod 0755 /opt/esbmc/bin/esbmc \
    && install -m 0444 /tmp/esbmc/release/license/* /assets/COPYING-bitwuzla /assets/COPYING-cvc5 \
        /opt/esbmc/doc/

FROM ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
ARG DEBIAN_FRONTEND=noninteractive
ARG TOOL_VERSION=8.9
LABEL org.opencontainers.image.title="tool-esbmc" \
      org.opencontainers.image.version="${TOOL_VERSION}" \
      org.opencontainers.image.source="https://github.com/esbmc/esbmc" \
      org.opencontainers.image.licenses="Apache-2.0 AND BSD-4-Clause AND BSD-3-Clause AND MIT AND BSL-1.0 AND LGPL-3.0-or-later"
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Acquisition verifies the release and the complete APT closure before this offline install.
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir /tmp/debs \
    && tar -xf /assets/esbmc-debs.tar -C /tmp/debs \
    && apt-get install -y --no-install-recommends /tmp/debs/runtime/*.deb \
    && rm -rf /tmp/debs /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
COPY --from=unpack /opt/esbmc/bin/esbmc /usr/bin/esbmc
COPY --from=unpack /opt/esbmc/doc /usr/share/doc/esbmc
RUN esbmc --version | grep -E "^ESBMC version ${TOOL_VERSION//./\\.}(\.0)? " \
    && solvers="$(esbmc --list-solvers 2>&1)" \
    && for name in bitwuzla boolector z3; do grep -qw "$name" <<< "$solvers"; done \
    && if grep -qiE 'mathsat|yices' <<< "$solvers"; then echo "non-free solver present" >&2; exit 1; fi \
    && python3 --version \
    && groupadd -g 10001 worker \
    && useradd -m -u 10001 -g 10001 -s /usr/sbin/nologin worker \
    && mkdir /scratch \
    && chown 10001:10001 /scratch
ENV HOME=/tmp LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC
USER 10001:10001
WORKDIR /scratch
ENTRYPOINT []
CMD ["esbmc", "--help"]
