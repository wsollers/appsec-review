#!/usr/bin/env bash
# Build, test, and stage Rust heavy-IO kernels using the pinned audit-buildenv-rust-wasm:local
# toolchain image. Downloaded Cargo packages (build/rust/cargo-home), build intermediates
# (build/rust/target), and compiled binaries (build/rust/bin) live strictly under gitignored
# /build/rust/ and are never committed to Git.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_SRC="${REPO_ROOT}/rust"
BUILD_ROOT="${APPSEC_RUST_BUILD_ROOT:-${REPO_ROOT}/build/rust}"
CARGO_HOME_DIR="${BUILD_ROOT}/cargo-home"
TARGET_DIR="${BUILD_ROOT}/target"
BIN_DIR="${BUILD_ROOT}/bin"
TOOLCHAIN_IMAGE="${APPSEC_RUST_TOOLCHAIN_IMAGE:-audit-buildenv-rust-wasm:local}"

ACTION="${1:-build}"
shift || true

mkdir -p "${CARGO_HOME_DIR}" "${TARGET_DIR}" "${BIN_DIR}"

DOCKER_ARGS=(
  docker run --pull=never --rm
  --user "$(id -u):$(id -g)"
  -e HOME=/build
  -e USER=builder
  -e CARGO_HOME=/build/cargo-home
  -e CARGO_TARGET_DIR=/build/target
  -e CARGO_TERM_COLOR=never
  -v "${RUST_SRC}:/workspace/rust:ro"
  -v "${BUILD_ROOT}:/build"
  -w /workspace/rust
)

case "${ACTION}" in
  build)
    "${DOCKER_ARGS[@]}" "${TOOLCHAIN_IMAGE}" \
      cargo build --release --locked --bin appsec-kernel "$@"
    staged="$(mktemp "${BIN_DIR}/.appsec-kernel.XXXXXX")"
    trap 'rm -f -- "${staged}"' EXIT
    install -m 0755 "${TARGET_DIR}/release/appsec-kernel" "${staged}"
    "${staged}" probe
    mv -fT -- "${staged}" "${BIN_DIR}/appsec-kernel"
    ;;
  test)
    "${DOCKER_ARGS[@]}" "${TOOLCHAIN_IMAGE}" \
      cargo test --release --locked --workspace "$@"
    ;;
  check)
    "${DOCKER_ARGS[@]}" "${TOOLCHAIN_IMAGE}" \
      cargo check --locked --workspace "$@"
    ;;
  probe)
    "${BIN_DIR}/appsec-kernel" probe
    ;;
  clean)
    rm -rf "${TARGET_DIR}" "${BIN_DIR}"
    ;;
  *)
    echo "Usage: $0 {build|test|check|probe|clean} [cargo-args...]" >&2
    exit 2
    ;;
esac
