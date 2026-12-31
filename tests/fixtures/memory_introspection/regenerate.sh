#!/usr/bin/env bash
# Rebuild the compiled code, the object file and the source facts after a change under source/ or in source_scan.py.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository="$(cd "$here/../../.." && pwd)"
run() { docker run --rm --network none --user "$(id -u):$(id -g)" "$@" </dev/null; }

mkdir -p "$here/compiled"
run -v "$here/source:/target/source:ro" -v "$here/library/mini:/usr/include/mini:ro" -v "$here/compiled:/out" \
  --workdir /target/source --entrypoint bash appsec-review/tool-native-cpp:1.0.0 -euc '
    for name in allocators calls server client; do
      clang++-18 -std=c++17 -g -O0 -isystem /usr/include/mini -emit-llvm -S "/target/source/$name.cpp" -o "/out/$name.ll"
    done
    clang++-18 -std=c++17 -g -O1 -c /target/source/calls.cpp -o /out/calls.o'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cat >"$work/request.json" <<'JSON'
{"schema": "appsec-review/memory-source-request/1", "root": "/target",
 "paths": ["allocators.cpp", "calls.cpp", "client.cpp", "other_system.cpp", "server.cpp", "types.h"],
 "workers": 2, "seconds_per_file": 60, "max_file_bytes": 1000000, "worker_memory_bytes": 1000000000}
JSON
run -v "$here/source:/target:ro" -v "$work:/work" -v "$repository/src/appsec_review/memory_introspection:/code:ro" \
  --entrypoint /usr/local/bin/python appsec-review/tool-tree-sitter:1.0.0 \
  /code/source_scan.py /work/request.json /work/facts.jsonl
sort "$work/facts.jsonl" >"$here/source-facts.jsonl"
