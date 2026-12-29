"""The macro query on a small program that is built in the same container."""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import re
import subprocess
from typing import Any
import uuid

import pytest

from appsec_review.codeql.macro_facts import Asked, Build, TABLES, branches_row, entry, main
from appsec_review.codeql.runtime import CodeQLImageResolver
from appsec_review.config import load_config
from appsec_review.container_runtime import profiles_from_settings

ROOT = Path(__file__).parents[1]
# A comment `// ask: NAME` asks for these macros in its line, and `NAME#2` for the second time that the name is there.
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
    "drop.h": 'inline void dropped() { WRAP(SAY("drop")); } // ask: SAY WRAP\n',
    "keep.cpp": 'void out(const char *);\n#define SAY(x) out(x)\n#define WRAP(x) x\n#include "drop.h"\n',
    "lose.cpp": 'void out(const char *);\n#define SAY(x) out(x)\n#define WRAP(x)\n#include "drop.h"\n',
    "again.h": 'inline void again() { WRAP(SAY("again")); } // ask: SAY WRAP\n',
    "again.cpp": """\
void out(const char *);
#define SAY(x) out(x)
#define WRAP(x) x
namespace a {
#include "again.h"
}
#undef WRAP
#define WRAP(x)
namespace b {
#include "again.h"
}
#define SECOND(x, y) y
void pair() { SECOND(SAY("x"), SAY("y")); } // ask: SAY SAY#2
""",
    "check.h": """\
#define CHECK(x) x
inline void checked() { CHECK(SAY("check")); } // ask: SAY CHECK
inline void typed() { WIDE value = WIDE(); } // ask: WIDE
""",
    "macro.cpp": 'void out(const char *);\n#define SAY(x) out(x)\n#define WIDE long\n#include "check.h"\n',
    "plain.cpp": 'void SAY(const char *);\nstruct WIDE {};\n#include "check.h"\n',
    "fast.cpp": """\
void out(const char *);
#define SAY(x) out(x)
#ifndef FAST
#define FAST 0
void slow() { SAY("slow"); } // ask: SAY
#endif
""",
    "guard.h": '#ifndef GUARD_H\n#define GUARD_H\ninline void guarded() { SAY("guarded"); } // ask: SAY\n#endif\n',
    "guard.cpp": 'void out(const char *);\n#define SAY(x) out(x)\n#include "guard.h"\n#include "guard.h"\n',
    "dead.cpp": """\
void out(const char *);
int give(const char *);
int number();
struct Logger { Logger(const char *); };
#define INIT(x) if (0) { int r = give(x); (void)r; }
#define LOGGER(x) if (0) { Logger l(x); }
#define LAMBDA(x) if (0) { auto l = [] { out(x); }; l(); }
#define LOOP(x) for (; 0;) { out(x); }
#define LEFT(x) if (0 && number()) { out(x); }
#define RIGHT(x) if (number() && 0) { out(x); }
#define TEXT(x) if ("0") { out(x); }
#define INNER(x) if (0) { switch (number()) { case 1: out(x); } }
#define JUMP(x) goto in; if (0) { in: out(x); }
#define CASE(x) switch (number()) { default: while (0) { case 1: out(x); } }
#define EITHER(x) if (on) { out(x); }
#define CALLED(x) { auto l = [] { out(x); }; l(); }
#define SIZE(x) do { constexpr int n = sizeof(decltype(give(x))); (void)n; } while (0)
struct Temporary { Temporary(const char *); ~Temporary(); Temporary &add(int); };
#define SKIPPED(x) if (0) { Temporary(x).add(1); Temporary t(x); }
#define ADDED(x) if (number()) { Temporary(x).add(1); Temporary t(x); }
#define GENERIC(x) if (0) { auto l = [](auto) { out(x); }; l(1); }
#define GLOBAL(x) static int global = give(x) + (0 && number());
#define FIELD(x) int field = give(x);
#define DEFAULT(x) int value = give(x)
#define HANDLER(x) auto handler = [] { out(x); };
#define CAST(x) if ((int)0.5) {} else { out(x); }
#define NARROW(x) if ((unsigned char)256) {} else { out(x); }
struct Stream { Stream(int); Stream &operator<<(const char *); };
#define START Stream(1) <<
#define END << "24"
#define DECLARE Logger logger
struct Range { int *begin(); int *end(); };
#define EACH for (int each :
GLOBAL("17") // ask: GLOBAL
struct Fields { FIELD("18") }; // ask: FIELD
Fields fields;
void defaults(DEFAULT("19")) {} // ask: DEFAULT
HANDLER("20") // ask: HANDLER
void init() { INIT("1") } // ask: INIT
void logger() { LOGGER("2") } // ask: LOGGER
void lambda() { LAMBDA("3") } // ask: LAMBDA
void loop() { LOOP("4") } // ask: LOOP
void left() { LEFT("5") } // ask: LEFT
void right() { RIGHT("6") } // ask: RIGHT
void text() { TEXT("7") } // ask: TEXT
void inner() { INNER("8") } // ask: INNER
void jump() { JUMP("9") } // ask: JUMP
void cases() { CASE("10") } // ask: CASE
template <int on> void either() { EITHER("11") } // ask: EITHER
void both() { either<0>(); either<1>(); }
void called() { CALLED("12") } // ask: CALLED
void size() { SIZE("14"); } // ask: SIZE
void skipped() { SKIPPED("15") } // ask: SKIPPED
void added() { ADDED("16") } // ask: ADDED
void generic() { GENERIC("13") } // ask: GENERIC
void cast() { CAST("21") } // ask: CAST
void narrow() { NARROW("22") } // ask: NARROW
void started() { START "23"; } // ask: START
void ended() { Stream(2) END; } // ask: END
void declared() { DECLARE("25"); } // ask: DECLARE
void ranged(Range r) { EACH r) {} } // ask: EACH
""",
    "either.h": 'const int on = ON;\n#define EITHER(x) if (on) { out(x); }\ninline void either() { EITHER("either") } // ask: EITHER\n',
    "zero.cpp": 'void out(const char *);\n#define ON 0\n#include "either.h"\n',
    "nonzero.cpp": 'void out(const char *);\n#define ON 1\n#include "either.h"\n',
    "some.h": '#define SOME(x) out(x)\ntemplate <class T> void some(T t) { SOME(t.name()); } // ask: SOME\n',
    "none.cpp": 'void out(const char *);\n#include "some.h"\n',
    "used.cpp": 'void out(const char *);\n#include "some.h"\nstruct Named { const char *name(); };\nvoid named() { some(Named()); }\n',
    "both.h": '#define BOTH(x) out(x)\nvoid out(const char *);\ninline void both() { BOTH("both"); } // ask: BOTH\n',
    "includes.cpp": '#include "both.h"\n',
    "forces.cpp": 'void forces() { both(); }\n',
    "only.h": '#define ONLY(x) out(x)\nvoid out(const char *);\ninline void only() { ONLY("only"); } // ask: ONLY\n',
    "cached.h": '#define CACHED(x) out(x)\nvoid out(const char *);\ninline void cached() { CACHED("cached"); } // ask: CACHED\n',
    "pch.h": '#include "cached.h"\n',
    "cached.cpp": '#include "pch.h"\n#define OWN(x) out(x)\nvoid uses() { cached(); CACHED("1"); OWN("2"); } // ask: CACHED OWN\n',
    "absent.cpp": "void absent() { SAY(1); } // ask: SAY\n",
    "lines.cpp": """\
void out(const char *);
#define SAY(x) out(x)
void joined() { \\
  SAY( \\
  "1"); SAY("2"); } // ask: SAY
#line 100 "elsewhere.y"
void renamed() { SAY("3"); } // ask: SAY
""",
}
BUILD = """\
mkdir -p ../made
g++ -x c++-header ready.h -o ../made/ready.h.gch
g++ -I../made -include ready.h -include forced.h '-DLINE(p)=p(3)' -c one.cpp -o ../made/one.o
for unit in two keep lose again macro plain fast guard dead zero nonzero none used includes lines; do
  g++ -c $unit.cpp -o ../made/$unit.o
done
g++ -DFAST=1 -c fast.cpp -o ../made/fast1.o
g++ -include both.h -include only.h -c forces.cpp -o ../made/forces.o
g++ -x c++-header pch.h -o ../made/pch.h.gch
g++ -I../made -c cached.cpp -o ../made/cached.o
"""
BROKEN_FILES = {
    "broken.cpp": """\
void out(const char *);
#define AGAIN(x) out(x)
void first() {
  AGAIN(missing); // ask: AGAIN
}
""",
    "choice.h": 'void out(const char *);\n#if FEATURE(1)\n#define TALK(x) out(x)\n#else\n#define TALK(x)\n#endif\n',
    "choice.cpp": '#include "choice.h"\nvoid second() { TALK("choice"); } // ask: TALK\n',
    "late.h": 'void late(const char *);\n#define LATE(x) late(x)\ninline void third() { LATE("late"); } // ask: LATE\n',
    "stops.cpp": '#include "nowhere.h"\n#include "late.h"\nvoid fourth() { LATE("stops"); } // ask: LATE\n',
    "early.h": 'void early(const char *);\n#define EARLY(x) early(x)\ninline void fifth() { EARLY("early"); } // ask: EARLY\n',
    "stopped.cpp": '#include "early.h"\n#include "nowhere.h"\n',
    "lost.cpp": '#include "nowhere.h"\n#define SAY(x)\n#ifdef UNSET\nvoid lost() { SAY("lost"); } // ask: SAY\n#endif\n',
    "option.cpp": 'void out(const char *);\n#define SAY(x) out(x)\nvoid sixth() { SAY("option"); } // ask: SAY\n',
    "healthy.cpp": '#include "late.h"\nvoid seventh() { LATE("healthy"); } // ask: LATE\n',
}
BROKEN_BUILD = """\
mkdir -p ../made
for unit in broken choice stops stopped healthy lost; do g++ -c $unit.cpp -o ../made/$unit.o || true; done
g++ -include nowhere.h -c option.cpp -o ../made/option.o || true
"""
BRANCH_FILES = {
    "chain.cpp": """\
void out(const char *);
#define SAY(x) out(x)
#define MODE 2
#if MODE == 1
void one() { SAY("one"); } // ask: SAY
#elif MODE == 2
void two() { SAY("two"); } // ask: SAY
#if 0
void inner() { SAY("inner"); } // ask: SAY
#else
void inner() { SAY("other"); } // ask: SAY
#endif
#elif MODE == 3
void three() { SAY("three"); } // ask: SAY
#ifdef MODE
void deep() { SAY("deep"); } // ask: SAY
#endif
#else // of MODE
void last() { SAY("last"); } // ask: SAY
#endif
""",
    "both.cpp": """\
void out(const char *);
#define SAY(x) out(x)
#ifdef MORE
void more() { SAY("more"); } // ask: SAY
#ifdef MOST
void most() { SAY("most"); } // ask: SAY
#endif
#else
void less() { SAY("less"); } // ask: SAY
#endif
""",
    "twice.h": """\
#ifdef PART
inline void part() { SAY("part"); } // ask: SAY
#endif
#ifdef UNSET
inline void gone() { SAY("gone"); } // ask: SAY
#endif
""",
    "twice.cpp": 'void out(const char *);\n#define SAY(x) out(x)\n#include "twice.h"\n#define PART\n#include "twice.h"\n',
    "place.cpp": """\
void out(const char *);
#define SAY(x) out(x)
#define TWO(x) \\
  SAY(x)
#define NOTHING(x)
#define BEHIND(x) NOTHING(x)
#ifdef UNSET
void far() { TWO( // ask: TWO
  SAY("far")); } // ask: SAY
#endif
void near() { TWO("near"); } // ask: TWO
void empty() { NOTHING("a"); BEHIND("b"); } // ask: NOTHING BEHIND
""",
    "open.h": "#ifndef OPEN_H\n#define OPEN_H\n#endif\nint opened(int);\n",
    "open.cpp": '#include "open.h"\n#include "open.h"\n',
    "windows.cpp": '#define SAY(x)\r\n#ifdef UNSET\r\nvoid windows() { SAY("windows"); } // ask: SAY\r\n#endif\r\nint windows;\r\n',
}
BRANCH_BUILD = """\
for unit in chain both twice place windows open; do g++ -c $unit.cpp -o ../made/$unit.o; done
g++ -DMORE -c both.cpp -o ../made/more.o
"""
ASKED_FILES = [("chain.cpp", "app"), ("both.cpp", "app"), ("twice.h", "app"), ("windows.cpp", "app"), ("guard.h", "app"),
               ("open.h", "app"), ("absent.cpp", "app"), ("lost.cpp", "broken")]
PROGRAMS = {"app": (FILES | BRANCH_FILES, BUILD + BRANCH_BUILD), "broken": (BROKEN_FILES, BROKEN_BUILD)}


def _available(reference: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", reference], capture_output=True, check=False).returncode == 0


def _questions() -> dict[str, Asked]:
    questions = {}
    for program, (files, _) in PROGRAMS.items():
        for file, text in files.items():
            for number, line in enumerate(text.split("\n"), 1):
                for name in line.partition("// ask: ")[2].split():
                    macro, _, time = name.partition("#")
                    column = [use.start() + 1 for use in re.finditer(rf"\b{macro}\b", line)][int(time or 1) - 1]
                    questions[f"{file}:{number}:{name}"] = Asked(file, number, column, macro, (program,))
    return questions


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
    script = "set -e\n"
    for program, (files, build) in PROGRAMS.items():
        work = folder / "work" / program
        for name in ("source", "results", "home"):
            (work / name).mkdir(parents=True)
        for path, text in (files | {"build.sh": build}).items():
            (work / "source" / path).write_text(text, encoding="utf-8")
        questions = [question for question in _questions().values() if program in question.builds]
        (work / "asked.jsonl").write_text("".join(json.dumps(asdict(question)) + "\n" for question in questions))
        (work / "files.jsonl").write_text(
            "".join(json.dumps({"path": path, "builds": [build]}) + "\n" for path, build in ASKED_FILES if build == program))
        main(["places", "--asked", str(work / "asked.jsonl"), "--files", str(work / "files.jsonl"), "--output", str(work / "places.csv")])
        script += f"""cd /work/{program}
/opt/codeql/codeql database create db --language=cpp --source-root=source --command='sh build.sh' --ram=3000 --threads=2
/opt/codeql/codeql query run --common-caches=/work/cache --ram=3000 --threads=2 --database=db --external=askedPlaces=places.csv \
  --output=macros.bqrs /pack/macros.ql
"""
        for table in TABLES:
            script += f"/opt/codeql/codeql bqrs decode --format=csv --result-set={table} --output=results/{table}.csv macros.bqrs\n"
    container, work = f"live-macro-facts-{uuid.uuid4().hex[:8]}", folder / "work"
    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "--name", container, "--network", "none", "--memory", "5g", "--memory-swap", "5g", "--cpus", "2",
             "--user", "1000:1000", "-e", "HOME=/work/app/home", "-v", f"{work}:/work",
             "-v", f"{ROOT / 'rules/codeql-macro-facts/cpp'}:/pack:ro", "--entrypoint", "sh", image, "-c", script],
            capture_output=True, text=True, timeout=850, check=False)
    finally:
        subprocess.run(["docker", "kill", container], capture_output=True, check=False)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
    for program in PROGRAMS:
        folders = ["--database", str(work / program / "db"), "--results", str(work / program / "results")]
        main(["seal", "--places", str(work / program / "places.csv"), *folders])
    builds = {program: Build(program, work / program / "db", work / program / "results", work / program / "source")
              for program in PROGRAMS}
    questions = _questions()
    found = {key: entry(question, builds[question.builds[0]]) for key, question in questions.items()}
    found |= {f"branches {path}": branches_row(path, builds[build]) for path, build in ASKED_FILES}
    source = folder / "work/app/source"
    (source / "forced.h").write_text(FILES["forced.h"].replace("forced(x)\n", "((void)0)\n"), encoding="utf-8")
    (source / "cached.h").unlink()
    changed = Build("app", folder / "work/app/db", folder / "work/app/results", source)
    return found | {f"changed {key}": entry(question, changed) for key, question in questions.items() if "app" in question.builds}


def _line(file: str, text: str) -> int:
    text_of_file = (FILES | BRANCH_FILES | BROKEN_FILES)[file]
    return next(number for number, line in enumerate(text_of_file.splitlines(), 1) if text in line)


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
    assert (one["settled"], one["not_settled_because"], one["source_matches"]) == (True, [], True)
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


@pytest.mark.parametrize(("file", "text", "macro", "directive"), [
    ("one.cpp", 'NEVER("11")', "NEVER", "#ifdef SWITCH"),
    ("chain.cpp", 'SAY("one")', "SAY", "#if MODE == 1"),
    ("chain.cpp", 'SAY("two")', "SAY", None),
    ("chain.cpp", 'SAY("inner")', "SAY", "#if 0"),
    ("chain.cpp", 'SAY("other")', "SAY", None),
    # The front end doesn't look at a condition after the branch that it takes, or inside one that it skips.
    ("chain.cpp", 'SAY("three")', "SAY", "#elif MODE == 3"),
    ("chain.cpp", 'SAY("deep")', "SAY", "#elif MODE == 3"),
    ("chain.cpp", 'SAY("last")', "SAY", "#else // of MODE"),
    # One compilation takes the first branch, and the other one the `#else`. None takes the inner one.
    ("both.cpp", 'SAY("more")', "SAY", None),
    ("both.cpp", 'SAY("less")', "SAY", None),
    ("both.cpp", 'SAY("most")', "SAY", "#ifdef MOST"),
    # The same unit reads the header twice, with and without the branch. No header is ever sure.
    ("twice.h", 'SAY("part")', "SAY", None),
    ("twice.h", 'SAY("gone")', "SAY", None),
    ("place.cpp", "TWO( //", "TWO", "#ifdef UNSET"),
    ("place.cpp", 'SAY("far")', "SAY", "#ifdef UNSET"),
    ("place.cpp", 'TWO("near")', "TWO", None),
    ("windows.cpp", 'SAY("windows")', "SAY", "#ifdef UNSET"),
    ("absent.cpp", "SAY(1)", "SAY", None),
    ("lost.cpp", 'SAY("lost")', "SAY", None),
])
def test_live_lines_that_are_not_compiled(
    found: dict[str, dict[str, Any]], file: str, text: str, macro: str, directive: str | None,
) -> None:
    before = (FILES | BRANCH_FILES | BROKEN_FILES)[file].splitlines()[:_line(file, text)]
    # The nearest one above, as the same directive can be in the file more than once.
    line = {"directive": max(number for number, each in enumerate(before, 1) if directive in each)} if directive else None
    assert _at(found, file, text, macro)["not_compiled"] == line


@pytest.mark.parametrize("file", ["both.cpp", "twice.h"])
def test_live_a_branch_that_only_some_readings_take(found: dict[str, dict[str, Any]], file: str) -> None:
    some = _at(found, file, {"both.cpp": 'SAY("more")', "twice.h": 'SAY("part")'}[file], "SAY")
    assert "switched_off_in_some_units" in some["reasons"] and len(some["expansions"]) == 1


@pytest.mark.parametrize(("file", "reasons", "taken"), [
    ("chain.cpp", [], {"#if MODE == 1": "no", "#elif MODE == 2": "yes", "#if 0": "no", "#else": "yes", "#elif MODE == 3": "no",
                       "#else // of MODE": "no"}),
    ("both.cpp", [], {"#ifdef MORE": "both", "#ifdef MOST": "no", "#else": "both"}),
    ("windows.cpp", [], {"#ifdef UNSET": "no"}),
    ("twice.h", ["header"], {"#ifdef PART": "both", "#ifdef UNSET": "no"}),
    # The front end doesn't read a file again if an include guard is around all of it. With text after the guard, it does.
    ("guard.h", ["header"], {"#ifndef GUARD_H": "yes"}),
    ("open.h", ["header"], {"#ifndef OPEN_H": "both"}),
    ("absent.cpp", ["not_in_database"], {}),
])
def test_live_branches_of_a_file(found: dict[str, dict[str, Any]], file: str, reasons: list[str], taken: dict[str, str]) -> None:
    one = found[f"branches {file}"]
    lines = (FILES | BRANCH_FILES)[file].splitlines()
    # What is inside of a branch that no compilation takes, as `#ifdef MODE`, has no record.
    recorded = [(lines[branch["directive"] - 1], branch["taken"]) for branch in one["branches"] if branch["taken"] != "unknown"]
    assert (one["reasons"], recorded) == (reasons, list(taken.items()))
    assert one["contradicted"] == []
    left_out = [branch["directive"] for branch in one["branches"] if branch["taken"] == "no"]
    assert (one["not_compiled"] and [each["directive"] for each in one["not_compiled"]]) == (None if reasons else left_out)
    for branch in one["branches"]:
        assert branch["first"] == branch["directive"] + 1 and lines[branch["last"]].startswith(("#el", "#endif"))


def test_live_an_unfinished_compilation_leaves_the_branches_unknown(found: dict[str, dict[str, Any]]) -> None:
    lost = found["branches lost.cpp"]
    assert lost["not_compiled"] is None and {"compile_errors", "some_compilation_stopped"} <= set(lost["reasons"])


def test_live_uses_of_macros_without_text_are_recorded(found: dict[str, dict[str, Any]]) -> None:
    direct, outer = (_at(found, "place.cpp", 'NOTHING("a")', name) for name in ("NOTHING", "BEHIND"))
    assert [use["definition"]["body"] for use in direct["expansions"]] == [""] and direct["settled"] and outer["settled"]
    (use,) = outer["expansions"]
    assert [(inner["macro"], inner["definition"]["body"]) for inner in use["nested"]] == [("NOTHING", "")]


def test_live_a_directive_expands_without_code(found: dict[str, dict[str, Any]]) -> None:
    (tested,) = _at(found, "one.cpp", "#if VALUE > 3", "VALUE")["expansions"]
    assert tested["definition"]["body"] == "7" and tested["generated"]["expressions"] == 0


@pytest.mark.parametrize(("place", "bodies", "reasons"), [
    # The argument is dropped in another unit, or the second time that the unit reads the header.
    ("drop.h:1:SAY", ["out(x)"], ["not_expanded_in_some_units"]),
    ("again.h:1:SAY", ["out(x)"], ["not_expanded_in_some_units"]),
    ("again.cpp:13:SAY", [], ["not_expanded_in_argument"]),
    ("again.cpp:13:SAY#2", ["out(x)"], []),
    # In another unit, the name is a function in the argument of a macro, or a type.
    ("check.h:2:SAY", ["out(x)"], ["function_or_variable", "not_expanded_in_some_units"]),
    ("check.h:3:WIDE", ["long"], ["function_or_variable", "part_of_code"]),
    # The same `#ifndef` as an include guard, but the file is compiled twice with other options.
    ("fast.cpp:5:SAY", ["out(x)"], ["switched_off_in_some_units"]),
    ("guard.h:3:SAY", ["out(x)"], []),
    ("lines.cpp:5:SAY", ["out(x)"], []),
    ("lines.cpp:7:SAY", ["out(x)"], []),
])
def test_live_units_without_the_expansion(found: dict[str, dict[str, Any]], place: str, bodies: list[str], reasons: list[str]) -> None:
    one = found[place]
    assert ([use["definition"]["body"] for use in one["expansions"]], one["reasons"]) == (bodies, reasons)
    assert one["settled"] == (bodies == ["out(x)"] and not reasons and ".cpp:" in place)


@pytest.mark.parametrize(("macro", "calls"), [
    ("GLOBAL", {"calls": ["give"], "never_run_calls": ["number"]}),
    ("FIELD", {"calls": ["give"]}),
    ("DEFAULT", {"calls": ["give"]}),
    ("HANDLER", {"calls": ["out"]}),
    ("INIT", {"never_run_calls": ["give"]}),
    ("LOGGER", {"never_run_calls": ["Logger::Logger"]}),
    ("LAMBDA", {"never_run_calls": ["operator()", "out"]}),
    ("LOOP", {"never_run_calls": ["out"]}),
    ("LEFT", {"never_run_calls": ["number", "out"]}),
    ("RIGHT", {"calls": ["number"], "never_run_calls": ["out"]}),
    ("TEXT", {"calls": ["out"]}),
    ("INNER", {"never_run_calls": ["number", "out"]}),
    ("CALLED", {"calls": ["operator()", "out"]}),
    ("SIZE", {"never_run_calls": ["give"]}),
    ("SKIPPED", {"never_run_calls": ["Temporary::Temporary", "Temporary::add", "Temporary::~Temporary"]}),
    ("CAST", {"calls": ["out"]}),
    ("NARROW", {"calls": ["out"]}),
    # Not a condition, but only a part of the call is from the macro.
    ("START", {"calls": ["Stream::Stream", "Stream::operator<<"]}),
    ("END", {"calls": ["Stream::operator<<"]}),
    ("ADDED", {"calls": ["Temporary::Temporary", "Temporary::add", "Temporary::~Temporary", "number"]}),
])
def test_live_calls_behind_a_constant_condition(found: dict[str, dict[str, Any]], macro: str, calls: dict[str, list[str]]) -> None:
    (use,) = _at(found, "dead.cpp", f"ask: {macro}", macro)["expansions"]
    kinds = ("calls", "never_run_calls")
    assert {kind: use["generated"][kind] for kind in kinds} == dict.fromkeys(kinds, []) | calls
    assert not use["generated"]["calls_through_pointer"]


@pytest.mark.parametrize(("file", "macro", "reasons"), [
    ("dead.cpp", "JUMP", ["label_in_dead_code"]),
    ("dead.cpp", "CASE", ["label_in_dead_code"]),
    ("dead.cpp", "EITHER", ["calls_differ"]),
    ("dead.cpp", "GENERIC", ["calls_differ"]),
    ("dead.cpp", "DECLARE", ["part_of_call"]),
    ("dead.cpp", "EACH", ["part_of_call"]),
    ("either.h", "EITHER", ["partly_recorded"]),
    ("some.h", "SOME", ["partly_recorded"]),
])
def test_live_generated_is_unknown_if_it_can_differ(found: dict[str, dict[str, Any]], file: str, macro: str, reasons: list[str]) -> None:
    one = _at(found, file, f"ask: {macro}", macro)
    assert (one["reasons"], [use["generated"] for use in one["expansions"]]) == (reasons, [None])


@pytest.mark.parametrize("place", [
    "both.h:3:BOTH",  # by `#include` in one unit, and by an option in another one
    "only.h:3:ONLY",  # by an option only
    "cached.h:3:CACHED",  # by the unit that makes the precompiled header, and by its reader
])
def test_live_a_header_is_never_settled(found: dict[str, dict[str, Any]], place: str) -> None:
    assert (found[place]["units"], found[place]["not_settled_because"]) == (None, ["header", "units_unknown"])


@pytest.mark.parametrize(("place", "because"), [
    # In the reviewed source, forced.h is another one and cached.h is missing. An option includes the first in one.cpp.
    ('one.cpp:FORCED("9"):FORCED', ["definition_source_differs"]),
    ('one.cpp:AGAIN("1"):AGAIN', ["included_source_differs"]),
    ('cached.cpp:CACHED("1"):CACHED', ["definition_source_not_compared", "source_differs_elsewhere"]),
    ('cached.cpp:OWN("2"):OWN', ["included_source_missing", "source_differs_elsewhere"]),
    ('lines.cpp:SAY("2"):SAY', ["source_differs_elsewhere"]),
])
def test_live_the_unit_read_another_file_than_the_reviewed_one(
    found: dict[str, dict[str, Any]], place: str, because: list[str],
) -> None:
    file, text, macro = place.split(":")
    key = f"{file}:{_line(file, text)}:{macro}"
    assert (found[key]["not_settled_because"], found[f"changed {key}"]["not_settled_because"]) == ([], because)


def test_live_virtual_call(found: dict[str, dict[str, Any]]) -> None:
    (use,) = _at(found, "one.cpp", "PUT(s, number())", "PUT")["expansions"]
    assert use["generated"]["calls_virtual"] == ["Sink::put"]


@pytest.mark.parametrize(("place", "state", "errors", "reason"), [
    ("broken.cpp:4:AGAIN", "incomplete", (1, 0, 5), "compile_errors"),
    ("choice.cpp:2:TALK", "incomplete", (0, 1, 5), "errors_in_unit"),
    ("option.cpp:3:SAY", "incomplete", (0, 1, 5), "errors_in_unit"),
    ("stops.cpp:3:LATE", "incomplete", (1, 0, 5), "compile_errors"),
    ("early.h:3:EARLY", "incomplete", None, "only_in_archive"),
    # A unit that stopped before it read the header isn't known as a reader, so only the reason for the build says it.
    ("late.h:3:LATE", "expanded", (0, 0, 6), "some_compilation_stopped"),
    ("healthy.cpp:2:LATE", "expanded", (0, 0, 6), "some_compilation_stopped"),
])
def test_live_errors(
    found: dict[str, dict[str, Any]], place: str, state: str, errors: tuple[int, int, int] | None, reason: str,
) -> None:
    one = found[place]
    assert (one["state"], one["settled"]) == (state, False)
    assert (one["errors"] and tuple(one["errors"][kind] for kind in ("in_file", "in_units", "elsewhere"))) == errors
    assert reason in one["reasons"] and "some_compilation_stopped" in one["reasons"]
