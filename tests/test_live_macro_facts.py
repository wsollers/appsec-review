"""The macro query on a small program that is built in the same container."""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
from typing import Any
import uuid

import pytest

from appsec_review.codeql.macro_facts import Asked, Build, TABLES, entry, main
from appsec_review.codeql.runtime import CodeQLImageResolver
from appsec_review.config import load_config
from appsec_review.container_runtime import profiles_from_settings

ROOT = Path(__file__).parents[1]
# A comment `// ask: NAME ?` asks for these macros in its line.
FILES = {
    "shared.h": """\
inline void shared() {
  SAY("shared"); // ask: SAY
}
inline void through() {
  WRAPPED("through"); // ask: WRAPPED
}
#ifdef GONE
inline void loud() { SAY("loud"); } // ask: SAY
#endif
""",
    "wrap.h": "#define WRAPPED(x) SAY(x) // ask: SAY WRAPPED\n",
    "forced.h": "void forced(const char *);\n#define FORCED(x) forced(x)\n",
    "ready.h": "void ready(const char *);\n#define READY(x) ready(x)\n",
    "one.cpp": """\
void out(const char *);
void silent(const char *) {}
int number();
#define SAY(x) out(x)
#define GONE(x)
#include "wrap.h"
#include "shared.h"
#define AGAIN(x) out(x)
void first() { AGAIN("1"); } // ask: AGAIN
#undef AGAIN
#define AGAIN(x) silent(x)
void second() { AGAIN("2"); } // ask: AGAIN
#define VOID(x) ((void)0)
#define QUIET(x) GONE(x) /* nothing */
#define PASS(x) x
#define KIND int
#define CONSTANT(x) do { if (0) { out(x); } } while (0)
#define DROP(x) ((void)0)
#define LEVEL_1(x)
#define LEVEL(n, x) LEVEL_ ## n(x)
#define PLACE(x) out(x), out(__FILE__)
#define BEGIN if (number()) {
#define VALUE 7
#ifdef SWITCH
#define MAYBE(x) out(x)
#else
#define MAYBE(x)
#endif
#ifdef SWITCH
#define NEVER(x) out(x)
#endif
struct Sink { virtual void put(int); };
#define PUT(s, x) (s)->put(x)
void third(Sink *s, void (*p)(int)) {
  VOID("3"); // ask: VOID
  GONE("4"); // ask: GONE
  CONSTANT("5"); // ask: CONSTANT
  AGAIN("6"); VOID("7"); // ask: AGAIN VOID
  DROP(VALUE); // ask: DROP VALUE
  MAYBE("8"); // ask: MAYBE
  FORCED("9"); // ask: FORCED
  READY("10"); // ask: READY
  PUT(s, number()); // ask: PUT
  LINE(p); // ask: LINE
  BEGIN } // ask: BEGIN
  QUIET("15"); // ask: QUIET
  PASS(AGAIN("16")); // ask: AGAIN PASS
  KIND unused; // ask: KIND
  LEVEL(1, "17"); // ask: LEVEL
  PLACE("18"); // ask: PLACE
#ifdef SWITCH
  NEVER("11"); // ask: NEVER
#endif
#ifdef VALUE // ask: VALUE
#endif
#if VALUE > 3 // ask: VALUE
#endif
}
template <class T> void unused(T t) {
  AGAIN(t.name()); // ask: AGAIN
}
template <class T> void used(T t) {
  AGAIN(t); // ask: AGAIN
}
void fourth() { used("13"); }
void fifth() { out("\u00e4\u20ac\U0001f600"); AGAIN("14"); } // ask: AGAIN
void sixth() { out("a"); } // ask: out
""",
    "two.cpp": """\
#define SAY(x) ((void)0)
#include "wrap.h"
#include "shared.h"
void seventh() { shared(); through(); }
""",
    "broken.cpp": """\
void out(const char *);
#define AGAIN(x) out(x)
void eighth() {
  AGAIN(missing); // ask: AGAIN
}
""",
    "absent.cpp": "void ninth() { SAY(1); } // ask: SAY\n",
}
BUILD = """\
mkdir -p ../made
g++ -x c++-header ready.h -o ../made/ready.h.gch
g++ -I../made -include ready.h -include forced.h '-DLINE(p)=p(3)' -c one.cpp -o ../made/one.o
g++ -c two.cpp -o ../made/two.o
g++ -c broken.cpp -o ../made/broken.o || true
"""


def _available(reference: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", reference], capture_output=True, check=False).returncode == 0


def _questions() -> dict[str, Asked]:
    return {f"{file}:{number}:{macro}": Asked(file, number, line.index(macro) + 1, macro, ("app",))
            for file, text in FILES.items() for number, line in enumerate(text.splitlines(), 1)
            for macro in line.partition("// ask: ")[2].split()}


@pytest.fixture(scope="module")
def found(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    folder = tmp_path_factory.mktemp("macro-facts")
    config = load_config(ROOT / "appsec-review.toml")
    settings = config.job("job_codeql_analysis").typed_settings
    assert settings is not None
    native = profiles_from_settings(config.job("job_project_build").settings["profiles"])["native"]
    if not (_available(settings.source_image_tag) and _available(native.tag)):
        pytest.skip("the CodeQL image or the C++ build image is not on this machine")
    image = CodeQLImageResolver(
        repository_root=ROOT, metadata_root=folder / "metadata", settings=settings, releases=config.review_policy.releases,
    ).resolve(build_image_tag=native.tag, build_image_id=native.image_id, runtime_user="1000:1000")[0]
    return _results(folder, image.image_id)


def _results(folder: Path, image: str) -> dict[str, dict[str, Any]]:
    work = folder / "work"
    (work / "source").mkdir(parents=True)
    (work / "results").mkdir()
    (work / "home").mkdir()
    for path, text in (FILES | {"build.sh": BUILD}).items():
        (work / "source" / path).write_text(text, encoding="utf-8")
    asked = work / "asked.jsonl"
    asked.write_text("".join(json.dumps(asdict(question)) + "\n" for question in _questions().values()))
    main(["places", "--asked", str(asked), "--output", str(work / "places.csv")])
    script = """set -e
cd /work
/opt/codeql/codeql database create db --language=cpp --source-root=source --command='sh build.sh' --ram=3000 --threads=2
/opt/codeql/codeql query run --common-caches=/work/cache --ram=3000 --threads=2 --database=db --external=askedPlaces=places.csv \
  --output=macros.bqrs /pack/macros.ql
"""
    for table in TABLES:
        script += f"/opt/codeql/codeql bqrs decode --format=csv --result-set={table} --output=results/{table}.csv macros.bqrs\n"
    container = f"live-macro-facts-{uuid.uuid4().hex[:8]}"
    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "--name", container, "--network", "none", "--memory", "5g", "--memory-swap", "5g", "--cpus", "2",
             "--user", "1000:1000", "-e", "HOME=/work/home", "-v", f"{work}:/work", "-v", f"{ROOT / 'rules/codeql-macro-facts/cpp'}:/pack:ro",
             "--entrypoint", "sh", image, "-c", script],
            capture_output=True, text=True, timeout=850, check=False)
    finally:
        subprocess.run(["docker", "kill", container], capture_output=True, check=False)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
    build = Build("app", work / "db", work / "results")
    return {key: entry(question, build) for key, question in _questions().items()}


def _line(file: str, text: str) -> int:
    return next(number for number, line in enumerate(FILES[file].splitlines(), 1) if text in line)


def _at(found: dict[str, dict[str, Any]], file: str, text: str, macro: str) -> dict[str, Any]:
    return found[f"{file}:{_line(file, text)}:{macro}"]


pytestmark = pytest.mark.time_budget(900, reason="builds a CodeQL database and compiles the query")


def test_live_units_that_disagree_about_a_macro_or_a_nested_one(found: dict[str, dict[str, Any]]) -> None:
    direct = _at(found, "shared.h", 'SAY("shared")', "SAY")
    assert {(use["definition"]["path"], use["definition"]["body"], tuple(use["generated"]["calls"])) for use in direct["expansions"]} == {
        ("one.cpp", "out(x)", ("out",)), ("two.cpp", "((void)0)", ())}
    assert (direct["state"], direct["units"], direct["reasons"]) == ("expanded", None, [])
    nested = _at(found, "shared.h", 'WRAPPED("through")', "WRAPPED")
    assert {(use["definition"]["path"], use["nested"][0]["definition"]["body"]) for use in nested["expansions"]} == {
        ("wrap.h", "out(x)"), ("wrap.h", "((void)0)")}
    text = _at(found, "wrap.h", "#define WRAPPED", "SAY")
    assert [use["generated"] for use in text["expansions"]] == [None, None] and text["reasons"] == ["in_text_of_another_macro"]
    assert _at(found, "wrap.h", "#define WRAPPED", "WRAPPED")["reasons"] == ["definition"]
    some = _at(found, "shared.h", 'SAY("loud")', "SAY")
    assert ([use["definition"]["body"] for use in some["expansions"]], some["reasons"]) == (["out(x)"], ["switched_off_in_some_units"])


@pytest.mark.parametrize(("text", "macro", "body", "calls"), [
    ('AGAIN("1")', "AGAIN", "out(x)", {"calls": ["out"]}),
    ('AGAIN("2")', "AGAIN", "silent(x)", {"calls": ["silent"]}),
    ('VOID("3")', "VOID", "((void)0)", {}),
    ('GONE("4")', "GONE", "", {}),
    ('CONSTANT("5")', "CONSTANT", "do { if (0) { out(x); } } while (0)", {"never_run_calls": ["out"]}),
    ('AGAIN("6")', "AGAIN", "silent(x)", {"calls": ["silent"]}),
    ('AGAIN("6")', "VOID", "((void)0)", {}),
    ('MAYBE("8")', "MAYBE", "", {}),
    ('FORCED("9")', "FORCED", "forced(x)", {"calls": ["forced"]}),
    ('READY("10")', "READY", "ready(x)", {"calls": ["ready"]}),
    ("PUT(s, number())", "PUT", "(s)->put(x)", {"calls": ["Sink::put"], "argument_calls": ["number"]}),
    ("BEGIN }", "BEGIN", "if (number()) {", {"calls": ["number"]}),
    ('QUIET("15")', "QUIET", "GONE(x)", {}),
    ('LEVEL(1, "17")', "LEVEL", "LEVEL_ ## n(x)", {}),
    ('PLACE("18")', "PLACE", "out(x), out(__FILE__)", {"calls": ["out"]}),
    ('AGAIN("16")', "AGAIN", "silent(x)", {"calls": ["silent"]}),
    ('AGAIN("16")', "PASS", "x", {"calls": ["silent"]}),
    ("AGAIN(t);", "AGAIN", "silent(x)", {"calls": ["silent"]}),
    ('AGAIN("14")', "AGAIN", "silent(x)", {"calls": ["silent"]}),
])
def test_live_one_definition(found: dict[str, dict[str, Any]], text: str, macro: str, body: str, calls: dict[str, list[str]]) -> None:
    one = _at(found, "one.cpp", text, macro)
    assert (one["state"], one["units"], one["reasons"]) == ("expanded", {"compiled": 1, "expanded": 1}, [])
    (use,) = one["expansions"]
    assert (use["definition"]["origin"], use["definition"]["body"]) == ("file", body)
    kinds = ("calls", "argument_calls", "never_run_calls")
    assert {kind: use["generated"][kind] for kind in kinds} == dict.fromkeys(kinds, []) | calls
    assert not use["generated"]["calls_through_pointer"]
    assert (use["generated"]["statements"] + use["generated"]["expressions"] > 0) == (macro not in ("GONE", "LEVEL", "MAYBE", "QUIET"))


def test_live_definition_on_the_command_line(found: dict[str, dict[str, Any]]) -> None:
    line = _at(found, "one.cpp", "LINE(p)", "LINE")
    (use,) = line["expansions"]
    assert use["definition"] == {"origin": "command_line", "path": None, "line": None, "head": "LINE(p)", "body": "p(3)"}
    assert (line["reasons"], use["generated"]) == (["nothing_recorded"], None)


def test_live_macro_that_is_only_a_part_of_code(found: dict[str, dict[str, Any]]) -> None:
    kind = _at(found, "one.cpp", "KIND unused", "KIND")
    assert (kind["state"], kind["reasons"], kind["expansions"][0]["generated"]) == ("expanded", ["part_of_code"], None)


def test_live_template_without_an_instance_is_named(found: dict[str, dict[str, Any]]) -> None:
    unused = _at(found, "one.cpp", "AGAIN(t.name())", "AGAIN")
    assert (unused["reasons"], [use["generated"] for use in unused["expansions"]]) == (["uninstantiated_template"], [None])


@pytest.mark.parametrize(("file", "text", "macro", "state", "reasons"), [
    ("one.cpp", "DROP(VALUE)", "VALUE", "no_invocation", ["not_expanded_in_argument"]),
    ("one.cpp", 'NEVER("11")', "NEVER", "no_invocation", ["switched_off", "macro_not_defined"]),
    ("one.cpp", "#ifdef VALUE", "VALUE", "no_invocation", ["only_tested_by_directive"]),
    ("one.cpp", 'out("a")', "out", "no_invocation", ["function_or_variable", "macro_not_defined"]),
    ("absent.cpp", "SAY(1)", "SAY", "not_in_database", []),
])
def test_live_reasons(found: dict[str, dict[str, Any]], file: str, text: str, macro: str, state: str, reasons: list[str]) -> None:
    none = _at(found, file, text, macro)
    assert (none["state"], none["reasons"], none["expansions"]) == (state, reasons, [])


def test_live_a_directive_expands_and_a_file_with_errors_is_incomplete(found: dict[str, dict[str, Any]]) -> None:
    (tested,) = _at(found, "one.cpp", "#if VALUE > 3", "VALUE")["expansions"]
    assert tested["definition"]["body"] == "7" and tested["generated"]["expressions"] == 0
    broken = _at(found, "broken.cpp", "AGAIN(missing)", "AGAIN")
    assert broken["expansions"][0]["generated"] is None
    assert (broken["state"], broken["extraction_errors"], len(broken["expansions"])) == ("incomplete", 1, 1)
