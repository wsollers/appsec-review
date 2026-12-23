# syntax=docker/dockerfile:1
# KLEE 3.3 from source. Upstream's own image copies prebuilt ghcr.io/klee layers and gives its user
# passwordless sudo, so nothing here comes from it. Every input is in the hash-locked downloads cache.
FROM ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3 AS runtime
ARG DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir /tmp/debs \
    && tar -xf /assets/klee-debs.tar -C /tmp/debs runtime \
    && apt-get install -y --no-install-recommends /tmp/debs/runtime/*.deb \
    && rm -rf /tmp/debs /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

FROM runtime AS build
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir /tmp/debs \
    && tar -xf /assets/klee-debs.tar -C /tmp/debs build \
    && apt-get install -y --no-install-recommends /tmp/debs/build/*.deb \
    && rm -rf /tmp/debs
ENV LLVM_COMPILER=clang LLVM_COMPILER_PATH=/usr/lib/llvm-18/bin PYTHONPATH=/src/wllvm

# klee-uclibc: KLEE's C library as bitcode. Its makefile would download the locale tables; the locked
# copy is placed where that rule looks, so the rule does not run.
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir -p /src/uclibc \
    && tar -xzf /assets/klee-uclibc-1.4.tar.gz -C /src/uclibc --strip-components=1 \
    && cp /assets/uClibc-locale-030818.tgz /src/uclibc/extra/locale/ \
    && cd /src/uclibc \
    && ./configure --make-llvm-lib --with-cc /usr/bin/clang-18 --with-llvm-config /usr/bin/llvm-config-18 \
    && sed -i 's/^UCLIBC_DOWNLOAD_PREGENERATED_LOCALE_DATA=y$/# UCLIBC_DOWNLOAD_PREGENERATED_LOCALE_DATA is not set/' .config \
    && make -j2 \
    && test -s lib/libc.a

# libc++ as bitcode, at the LLVM version Ubuntu ships. Upstream KLEE builds it without threads; this
# build keeps them in libc++, because std::mutex does not exist otherwise. libc++abi stays without
# them: its threaded build starts exception handling through pthread_once, whose callback KLEE would
# hand to native code. The standalone runtimes build takes LLVM's CMake modules from llvm-18-dev,
# which leaves out GetHostTriple.
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir -p /src/wllvm /src/llvm/llvm/cmake \
    && python3 -m zipfile -e /assets/wllvm-1.3.1-py3-none-any.whl /src/wllvm \
    && for pair in wllvm=wllvm wllvm++=wllvmpp extract-bc=extractor; do \
         printf '#!/usr/bin/python3\nimport sys\nfrom wllvm.%s import main\nsys.exit(main())\n' "${pair#*=}" \
           > "/usr/local/bin/${pair%%=*}"; \
         chmod 0755 "/usr/local/bin/${pair%%=*}"; \
       done \
    && for part in runtimes cmake libcxx libcxxabi libunwind; do \
         mkdir "/src/llvm/$part"; \
         tar -xJf "/assets/$part-18.1.3.src.tar.xz" -C "/src/llvm/$part" --strip-components=1; \
       done \
    && ln -s /usr/lib/llvm-18/lib/cmake/llvm /src/llvm/llvm/cmake/modules \
    && printf 'function(get_host_triple var)\n  set(${var} x86_64-unknown-linux-gnu PARENT_SCOPE)\nendfunction()\n' \
         > /src/llvm/llvm/cmake/GetHostTriple.cmake \
    && CC=wllvm CXX=wllvm++ cmake -S /src/llvm/runtimes -B /src/libcxx-build -G "Unix Makefiles" \
         -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/klee/libcxx \
         "-DLLVM_ENABLE_RUNTIMES=libcxx;libcxxabi;libunwind" -DLLVM_INCLUDE_TESTS=OFF \
         -DLIBCXX_ENABLE_SHARED=ON -DLIBCXX_ENABLE_STATIC_ABI_LIBRARY=ON -DLIBCXX_ENABLE_THREADS=ON \
         -DLIBCXX_INCLUDE_TESTS=OFF -DLIBCXX_INCLUDE_BENCHMARKS=OFF \
         -DLIBCXXABI_ENABLE_THREADS=OFF -DLIBCXXABI_USE_LLVM_UNWINDER=ON -DLIBCXXABI_INCLUDE_TESTS=OFF \
         -DLIBUNWIND_INCLUDE_TESTS=OFF \
    && cmake --build /src/libcxx-build -j2 \
    && cmake --install /src/libcxx-build \
    && extract-bc /opt/klee/libcxx/lib/libc++.a \
    && test -s /opt/klee/libcxx/lib/libc++.bca

# KLEE stores libc++'s bitcode under its full build path inside the runtime directory and looks it up
# the same way, so the install prefix above is also the path in the finished image.
RUN --mount=type=bind,source=downloads,target=/assets \
    mkdir /src/klee \
    && tar -xzf /assets/klee-3.3.tar.gz -C /src/klee --strip-components=1 \
    && CC=clang-18 CXX=clang++-18 cmake -S /src/klee -B /src/klee-build -G "Unix Makefiles" \
         -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_INSTALL_PREFIX=/opt/klee -DCMAKE_INSTALL_LIBDIR=lib \
         -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm -DLLVMCC=/usr/bin/clang-18 -DLLVMCXX=/usr/bin/clang++-18 \
         -DENABLE_SOLVER_Z3=ON -DENABLE_SOLVER_STP=OFF -DENABLE_SOLVER_METASMT=OFF -DENABLE_TCMALLOC=OFF \
         -DENABLE_UNIT_TESTS=OFF -DENABLE_SYSTEM_TESTS=OFF -DENABLE_DOCS=OFF -DENABLE_DOXYGEN=OFF \
         -DKLEE_RUNTIME_BUILD_TYPE=Debug+Asserts \
         -DENABLE_POSIX_RUNTIME=ON -DKLEE_UCLIBC_PATH=/src/uclibc \
         -DENABLE_KLEE_LIBCXX=ON -DKLEE_LIBCXX_DIR=/opt/klee/libcxx \
         -DKLEE_LIBCXX_INCLUDE_DIR=/opt/klee/libcxx/include \
         -DENABLE_KLEE_EH_CXX=ON -DKLEE_LIBCXXABI_SRC_DIR=/src/llvm/libcxxabi \
    && cmake --build /src/klee-build -j2 \
    && cmake --install /src/klee-build --strip \
    && rm -rf /opt/klee/libcxx/lib \
    && install -d /opt/klee/doc \
    && install -m 0444 /src/klee/LICENSE.TXT /opt/klee/doc/LICENSE-klee.TXT \
    && install -m 0444 /src/uclibc/COPYING.LIB /opt/klee/doc/COPYING.LIB-klee-uclibc \
    && install -m 0444 /src/llvm/libcxx/LICENSE.TXT /opt/klee/doc/LICENSE-libcxx.TXT \
    && install -m 0444 /src/llvm/libcxxabi/LICENSE.TXT /opt/klee/doc/LICENSE-libcxxabi.TXT

FROM runtime
ARG TOOL_VERSION=3.3
LABEL org.opencontainers.image.title="tool-klee" \
      org.opencontainers.image.version="${TOOL_VERSION}" \
      org.opencontainers.image.source="https://github.com/klee/klee" \
      org.opencontainers.image.licenses="NCSA AND LGPL-2.1-or-later AND Apache-2.0 WITH LLVM-exception AND MIT"
COPY --from=build /opt/klee /opt/klee
ENV HOME=/tmp LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC PATH=/opt/klee/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN klee --version | grep -F "KLEE ${TOOL_VERSION}" \
    && clang-18 --version | grep -F 'clang version 18.1.3' \
    && ! ldd /opt/klee/bin/klee | grep -F 'not found' \
    && test -s /opt/klee/lib/klee/runtime/klee-uclibc.bca \
    && test -s /opt/klee/lib/klee/runtime/opt/klee/libcxx/lib/libc++.bca \
    && groupadd -g 10001 worker \
    && useradd -m -u 10001 -g 10001 -s /usr/sbin/nologin worker \
    && mkdir /scratch \
    && chown 10001:10001 /scratch
USER 10001:10001
WORKDIR /scratch
ENTRYPOINT []
CMD ["klee", "--help"]
