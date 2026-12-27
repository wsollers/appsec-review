"""The walk over packed caller lists says exactly what the slow walk over SQLite says, on random programs."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import closing
import json
from pathlib import Path
import random
import sqlite3

import pytest

from appsec_review.library_reachability import callgraph, packed, source_graph
from appsec_review.library_reachability.analysis import Analyzer, Context, Task
from appsec_review.library_reachability.ends import Entry
from appsec_review.library_reachability.reverse import walk
from tests import library_walk_reference as slow

BINARIES = ("arena_client", "arena_server", "libfont")
TAGS = ("surface:entry:remote-input", "surface:entry:file-input")


def _name(random_: random.Random, number: int) -> str:
    return random_.choice((f"lib_fn{number % 9}", f"game_fn{number}", f"game_fn{number}", f"Arena::step{number % 40}", "main", ""))


def _edges(random_: random.Random, nodes: list[int], kinds: tuple[str, ...], count: int) -> Iterator[tuple[int, int, str]]:
    """Many callers for a few functions, so that groups of more than 500 callees occur in the larger programs."""
    for _ in range(count):
        callee = random_.choice(nodes[:max(3, len(nodes) // 50)] if random_.random() < 0.5 else nodes)
        yield callee, random_.choice(nodes), random_.choice(kinds)


def _program(random_: random.Random, folder: Path, size: int) -> Context:
    graphs = {}
    for name in BINARIES:
        path = folder / f"{name}.sqlite"
        graphs[name] = str(path)
        functions = sorted(random_.sample(range(16, size * 40), size))
        tables = random_.sample(range(1, size * 40), size // 5)
        with closing(sqlite3.connect(path)) as store:
            store.execute("PRAGMA synchronous=OFF")
            store.executescript(callgraph._SCHEMA)
            meta = {"soname": f"{name}.dll", "needed": [f"{other}.dll" for other in BINARIES if other != name], "symbols": "pdb"}
            store.executemany("INSERT INTO meta VALUES(?,?)", ((key, json.dumps(value)) for key, value in meta.items()))
            rows = [(address, _name(random_, number)) for number, address in enumerate(functions)]
            store.executemany("INSERT INTO function VALUES(?,?,?,?,0)", ((at, at + 1, text, random_.randrange(4)) for at, text in rows))
            store.executemany("INSERT INTO name VALUES(?,?,?)", ((packed.short(text), text, at) for at, text in rows if text))
            store.executemany("INSERT INTO data VALUES(?,?)", ((at, f"table{at}") for at in tables))
            store.execute("INSERT INTO module_source VALUES(1,'work/libs/font/a.c')")
            store.executemany("INSERT OR IGNORE INTO inline_name VALUES(?,?,?)",
                              ((f"lib_fn{random_.randrange(12)}", "x", random_.choice(functions)) for _ in range(3)))
            nodes = [*functions, *(-at for at in tables)]
            random_.shuffle(nodes)
            store.executemany("INSERT OR IGNORE INTO edge VALUES(?,?,?)",
                              _edges(random_, nodes, ("direct", "direct", "inline", "table", "inferred", "folded"), size * random_.choice((1, 2, 5))))
            store.executemany("INSERT OR IGNORE INTO export VALUES(?,?)",
                              ((f"api{random_.randrange(size)}", random_.choice(functions)) for _ in range(size // 3)))
            store.executemany("INSERT INTO import VALUES(?,?,0,?,?)", (
                (random_.choice(("", *(f"{other}.dll" for other in BINARIES))), f"api{random_.randrange(size)}",
                 random_.choice((*functions, None)), random_.choice(("import", "import", "table"))) for _ in range(size)))
            store.commit()
    source = folder / "source.sqlite"
    with closing(sqlite3.connect(source)) as store:
        store.execute("PRAGMA synchronous=OFF")
        store.executescript(source_graph._SCHEMA)
        store.execute("INSERT INTO meta VALUES('metrics','{}')")
        store.executemany("INSERT INTO file VALUES(?,?,'')", ((1, "libs/font/a.c"), (2, "game/b.c")))
        for number in range(1, size + 1):
            text = _name(random_, number) or "other"
            store.execute("INSERT INTO definition VALUES(?,?,?,?,?,?,?,0,0,0,'[]')",
                          (number, random_.choice((1, 2, 2)), random_.choice(("function", "function", "function", "table")),
                           text.rsplit("::")[-1], text, number * 10, number * 10 + 5))
        store.executemany("INSERT OR IGNORE INTO edge VALUES(?,?,?)", _edges(
            random_, random_.sample(range(1, size + 1), size), ("name", "name", "code_graph", "table", "inferred", "ambiguous"), size * 2))
        store.commit()
    entries = [Entry("game/b.c", random_.randint(1, size) * 10 + 1, random_.choice(TAGS)) for _ in range(6)]
    return Context(graphs, {name: [f"{name}.dll"] for name in BINARIES}, {}, str(source), {"lib_fn1": "font", "lib_fn2": "font"},
                   {"libs/font": "font"}, entries, max_paths=random_.choice((1, 5, 5000)))


def _differences(context: Context, random_: random.Random, walks: int) -> tuple[int, int]:
    """Compare single walks and whole answers. Returns the most callers of one walk and the most uncertain steps."""
    largest = steps = 0
    fast, reference = Analyzer(context), slow.SlowAnalyzer(context)
    try:
        for _ in range(walks):
            for lists, program in ((fast.binary_lists, reference.binary), (fast.source_lists, reference.source)):
                numbers = random_.choices(range(lists.size), k=random_.randint(1, 4))
                seeds = [(lists.node(number), random_.choice(("direct", "inline", "inferred", "import"))) for number in numbers]
                folded = random_.random() < 0.5
                new, old = walk(lists, seeds, folded=folded), slow.walk(program, seeds, folded)
                found = {lists.node(number): (lists.node(new.via[number]) if new.via[number] >= 0 else None, packed.KINDS[new.kind[number]])
                         for number in new.order}
                assert found == old.step
                assert {lists.node(number): new.weak[number] for number in new.order} == old.weak
                assert [lists.node(number) for number in new.ends] == old.ends
                assert new.edges == old.edges
                largest, steps = max(largest, len(found)), max(steps, *old.weak.values())
            names = tuple(sorted(random_.sample([f"lib_fn{number}" for number in range(12)], 2)))
            task = Task(random_.choice(BINARIES), "font", random_.choice(("libs/font", "")), names, "static_lib", random_.choice(("", "libfont.dll")))
            new_answer, old_answer = fast.run(task), reference.run(task)
            del new_answer["milliseconds"], old_answer["milliseconds"]
            assert json.dumps(new_answer) == json.dumps(old_answer)
    finally:
        fast.close()
        reference.close()
    return largest, steps


def test_random_programs_give_the_same_answers(tmp_path: Path) -> None:
    steps = 0
    for seed in range(8):
        random_ = random.Random(seed)
        folder = tmp_path / str(seed)
        folder.mkdir()
        steps = max(steps, _differences(_program(random_, folder, random_.randint(5, 60)), random_, 5)[1])
    assert steps >= 2  # the choice between certain and uncertain steps was exercised


def test_large_groups_of_callers_give_the_same_answers(tmp_path: Path) -> None:
    random_ = random.Random(99)
    largest, _steps = _differences(_program(random_, tmp_path, 2500), random_, 3)
    assert largest > 3 * 500


@pytest.mark.parametrize("kept", [0, 10, -3])
def test_a_damaged_file_of_caller_lists_is_written_again(tmp_path: Path, kept: int) -> None:
    graph = Path(_program(random.Random(1), tmp_path, 10).graphs["libfont"])
    packed.pack(graph)
    path = packed.packed_path(graph)
    whole = path.read_bytes()
    path.write_bytes(whole[:kept])
    packed.Callers(graph).close()
    assert path.read_bytes() == whole
