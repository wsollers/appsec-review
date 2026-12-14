# syntax=docker/dockerfile:1
# The release archive is fetched and SHA-256 verified by containers/build.py before
# this network-free image build. Runtime execution is separately forced offline.
FROM appsec-review/base-ubuntu:24.04
ARG TOOL_VERSION
LABEL org.opencontainers.image.title="tool-exe-viewer" org.opencontainers.image.version="${TOOL_VERSION}"
ADD downloads/peelf_viewer_1.1.0_linux_amd64.tar.gz /opt/exe-viewer/
RUN test -x /opt/exe-viewer/bin/peelf_viewer \
    && /opt/exe-viewer/bin/peelf_viewer --version 2>&1 | grep -F "peelf_viewer 1.0.0" \
    && /opt/exe-viewer/bin/peelf_viewer --headless
USER 10001
WORKDIR /scratch
