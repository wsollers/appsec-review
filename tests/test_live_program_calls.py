"""The whole-program query pack on a small program that is built with fortified C library headers."""
from __future__ import annotations

import csv
from pathlib import Path
import subprocess
import uuid

import pytest

from appsec_review.codeql.runtime import CodeQLImageResolver
from appsec_review.config import load_config
from appsec_review.container_runtime import profiles_from_settings

ROOT = Path(__file__).parents[1]
# With these flags glibc defines read, recv, fread and fgets inline in its headers: they have a body in the database.
BUILD = "g++ -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -c main.cpp -o /tmp/main.o"
PROGRAM = """\
#include <cstdio>
#include <sys/socket.h>
#include <unistd.h>

int from_network(int s, char *out, size_t size) { return recv(s, out, size, 0); }
int from_file(int fd, char *out, size_t size) { return read(fd, out, size); }
size_t from_stream(FILE *f, char *out, size_t size) { return fread(out, 1, size, f); }
char *from_line(FILE *f, char *out, int size) { return fgets(out, size, f); }

struct Buffer { int recv(char *out, size_t size) { out[0] = 0; return size; } };
int own_recv(Buffer &b, char *out, size_t size) { return b.recv(out, size); }

int main(int argc, char **argv) {
  char buffer[64];
  Buffer b;
  return from_network(argc, buffer, argc) + from_file(argc, buffer, argc) + from_stream(stdin, buffer, argc)
      + (from_line(stdin, buffer, argc) != nullptr) + own_recv(b, buffer, argc);
}
"""


def _available(reference: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", reference], capture_output=True, check=False).returncode == 0


@pytest.mark.time_budget(900, reason="builds a CodeQL database and compiles two queries of the pack")
def test_live_input_functions_with_a_body_in_a_hardened_header_are_inputs(tmp_path: Path) -> None:
    config = load_config(ROOT / "appsec-review.toml")
    settings = config.job("job_codeql_analysis").typed_settings
    assert settings is not None
    native = profiles_from_settings(config.job("job_project_build").settings["profiles"])["native"]
    if not (_available(settings.source_image_tag) and _available(native.tag)):
        pytest.skip("the CodeQL image or the C++ build image is not on this machine")
    image = CodeQLImageResolver(
        repository_root=ROOT, metadata_root=tmp_path / "metadata", settings=settings, releases=config.review_policy.releases,
    ).resolve(build_image_tag=native.tag, build_image_id=native.image_id, runtime_user="1000:1000")[0]
    work = tmp_path / "work"
    (work / "source").mkdir(parents=True)
    (work / "source" / "main.cpp").write_text(PROGRAM)
    script = f"""set -e
cd /work
/opt/codeql/codeql database create db --language=cpp --source-root=source --command='{BUILD}' --ram=3000 --threads=2
for query in inputs functions; do
  /opt/codeql/codeql query run --common-caches=/work/cache --ram=3000 --threads=2 --database=db --output=$query.bqrs /pack/$query.ql
  /opt/codeql/codeql bqrs decode --format=csv --result-set=$query --output=$query.csv $query.bqrs
done
"""
    name = f"live-program-calls-{uuid.uuid4().hex[:8]}"
    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "--name", name, "--network", "none", "--memory", "5g", "--memory-swap", "5g", "--cpus", "2",
             "--user", "1000:1000", "-e", "HOME=/tmp", "-v", f"{work}:/work", "-v", f"{ROOT / 'rules/codeql-program-calls/cpp'}:/pack:ro",
             "--entrypoint", "sh", image.image_id, "-c", script],
            capture_output=True, text=True, timeout=850, check=False)
    finally:
        subprocess.run(["docker", "kill", name], capture_output=True, check=False)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]

    def rows(query: str) -> list[dict[str, str]]:
        with (work / f"{query}.csv").open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))

    bodies = {row["name"] for row in rows("functions") if row["has_body"] == "true" and row["path"].endswith((".h", ".hpp"))}
    assert bodies & {"read", "recv", "fread", "fgets"}, "the headers weren't hardened, so this shows nothing"
    inputs = {(row["function_key"].split("(")[0].split()[-1].lstrip("*"), row["api"], row["kind"]) for row in rows("inputs")
              if row["path"].endswith("main.cpp")}
    assert {(function, kind) for function, _, kind in inputs} >= {
        ("from_network", "network"), ("from_file", "file"), ("from_stream", "file"), ("from_line", "file")}, inputs
    assert not [row for row in inputs if row[0] == "own_recv"]
