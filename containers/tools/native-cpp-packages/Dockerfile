# syntax=docker/dockerfile:1
# tool-native-cpp with a few library packages. job_lean_model_generation configures projects in it that the
# review did not build. containers/build.py downloads and checks the packages. The build has no network access.
# The packages come from the same Ubuntu snapshot as the base image, so no library of the base image changes.
FROM appsec-review/tool-native-cpp:1.0.0
ARG TOOL_VERSION
LABEL org.opencontainers.image.title="tool-native-cpp-packages" \
      org.opencontainers.image.version="${TOOL_VERSION}" \
      org.opencontainers.image.licenses="MIT AND BSD-3-Clause AND IJG AND Zlib"
USER 0
COPY downloads/*.deb /tmp/debs/
RUN dpkg --install /tmp/debs/*.deb \
    && rm -rf /tmp/debs /var/lib/apt/lists/* \
    && test "$(pkg-config --modversion cpp-httplib)" = 0.14.3 \
    && test "$(pkg-config --modversion libturbojpeg)" = 2.1.5 \
    && test "$(pkg-config --modversion libzip)" = 1.7.3 \
    && test "$(pkg-config --modversion nlohmann_json)" = 3.11.3 \
    && test "$(dpkg-query -W -f '${Version}' libssl-dev)" = 3.0.13-0ubuntu3.16
USER 10001:10001
WORKDIR /scratch
