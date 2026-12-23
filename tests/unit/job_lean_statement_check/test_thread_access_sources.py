"""What the compiled code says about other threads decides what the question about them shows."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check.questions import about_assumption
from appsec_review.jobs.job_lean_statement_check.sources import Code, SourceFiles
from appsec_review.jobs.job_lean_statement_check.thread_notes import HEADING, NO_WRITE, NOT_KNOWN, WRITE
from appsec_review.lean.determination.component import Program
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.object_access import FoundObject, ObjectKind
from appsec_review.lean.determination.thread_access import (
    CodeLines, Contested, FunctionThreads, ProgramThreads, Route, StartKind, ThreadAccess, ThreadStart,
)
from appsec_review.lean.extract.manifest import one_thread
from tests.unit.job_lean_statement_check.scene import finding, functions_in, target, write_source
from tests.unit.job_lean_statement_check.scene import SOURCE as PACKETS
from tests.unit.job_lean_statement_check.test_job import command, inputs, run
from tests.unit.job_lean_statement_check.test_missing_functions import LONG, headed
from tests.unit.lean_determination.examples import PATH, Target, claim_set, freeze

SOURCE = """\
int parse(Table *table) {
    return table->size;
}
void evict(Table *table) {
    table->size = 0;
}
void refresh(Table *table) {
    evict(table);
}
void launch(Table *table) {
    table->worker = std::thread(refresh, table);
}
void bystander(Table *table) {
    table->size = 9;
}
int main() {
    launch(&shared);
    return parse(&shared);
}
void far_away() {
""" + LONG + """\
}
"""
CALLS = {"parse": (), "evict": (), "refresh": ("evict",), "launch": (), "bystander": (), "main": ("launch", "parse"),
         "far_away": ()}
STARTS = (ThreadStart(StartKind.MAIN, (), (), ()), ThreadStart(StartKind.THREAD, ("refresh",), ("launch",), ()))
SHARED = FoundObject(ObjectKind.VARIABLE, "shared", None)
WRITTEN = Contested(SHARED, (CodeLines("parse", (2,)),), (CodeLines("evict", (5,)),), (Route(1, ("evict",)),))
QUIET = FunctionThreads("parse", (Route(0, ("main",)),), 2, 1, (SHARED,), (), ())
SEARCHED = "was searched"


def program(row: FunctionThreads = QUIET, path: str = PATH, **changes: object) -> ProgramThreads:
    return replace(ProgramThreads(path, STARTS, (row,), (), ()), **changes)


def failed(path: str = PATH) -> ProgramThreads:
    return ProgramThreads(path, (), (), (), ("the program is too large",))


def code_with(root: Path, *programs: ProgramThreads, limit: int = 60_000, inventory: DocumentRef | None = None) -> Code:
    """The contract names each of these programs."""
    bare = Target(functions=functions_in(SOURCE, CALLS), scope=("parse",), called=(), programs=tuple(
        Program(f"program-{number}", row.main_path, True, None) for number, row in enumerate(programs)))
    scene = replace(bare, generated=(("parse", one_thread("parse", "parse", bare.graph)),))
    return Code(scene.contract, scene.manifest, scene.graph, SourceFiles(write_source(root, SOURCE)), limit, None,
                ThreadAccess("threads", inventory or scene.graph.inventory.ref, programs))


def asked(root: Path, *programs: ProgramThreads, limit: int = 60_000) -> tuple[str, tuple[str, ...]]:
    """The source and the notes of the question about ``parse``."""
    (task,) = about_assumption(code_with(root, *programs, limit=limit), "model:one-thread:parse")
    return "\n".join(row.text for row in task.request.excerpts), task.request.omitted


def test_no_write_by_others_is_said_with_every_start(tmp_path: Path) -> None:
    source, omitted = asked(tmp_path, program())
    note = headed(omitted, HEADING)
    assert f"code of {PATH} was followed" in note and "Locks, conditions and the order" in note
    assert f"a thread that runs refresh ({PATH}:7), started in launch ({PATH}:10)." in " ".join(omitted)
    assert f"on the first thread, always by way of main ({PATH}:16)." in " ".join(omitted)
    assert headed(omitted, NO_WRITE) == (
        f"{NO_WRITE} to memory that the function uses was found in {PATH}. Of the objects it uses, 2 can be reached only by "
        "the thread that made them, and 1 exist once for each thread. Constants are not counted. Others can reach these, but "
        "write no part that it uses: the variable shared.")
    assert "std::thread(refresh, table)" in source and "int parse(" in source
    assert "void bystander(" not in source and SEARCHED not in " ".join(omitted)


def test_a_write_is_said_with_its_line_and_the_way_there(tmp_path: Path) -> None:
    source, omitted = asked(tmp_path, program(replace(QUIET, contested=(WRITTEN,))))
    assert headed(omitted, WRITE) == (
        f"{WRITE} in {PATH}, to the variable shared. The function uses it in parse ({PATH}:1) line 2. It can be written in "
        f"evict ({PATH}:4) line 5. These writes can happen on a thread that runs refresh ({PATH}:7), always by way of "
        f"evict ({PATH}:4).")
    assert "table->size = 0;" in source and "void bystander(" not in source
    assert NO_WRITE not in " ".join(omitted)


def test_a_writer_that_does_not_fit_is_named(tmp_path: Path) -> None:
    item = replace(WRITTEN, written_in=(CodeLines("far_away", ()),))
    source, omitted = asked(tmp_path, program(replace(QUIET, contested=(item,))), limit=600)
    assert "void far_away(" not in source
    assert f"far_away, which can write memory that the function uses, ({PATH}:20-22) did not fit." in omitted


@pytest.mark.parametrize("row,program_unknown,texts", [
    (replace(QUIET, unknown=("it runs assembly",)), (), ["it runs assembly"]),
    (QUIET, ("a file is missing",), ["a file is missing"]),
    (replace(QUIET, runs_on=(), quiet=()), ("a file is missing",), ["a file is missing"]),
], ids=["function", "program", "never-runs"])
def test_what_is_not_known_is_always_said(
        tmp_path: Path, row: FunctionThreads, program_unknown: tuple[str, ...], texts: list[str]) -> None:
    _, omitted = asked(tmp_path, program(row, unknown=program_unknown))
    assert [item for item in omitted if item.startswith(NOT_KNOWN)] == [f"{NOT_KNOWN} in {PATH}: {text}." for text in texts]
    assert (f"The function never runs in {PATH}: nothing calls it there." in omitted) == (not row.runs_on)


def test_what_several_programs_share_is_said_once(tmp_path: Path) -> None:
    alone = program(path="tool.cpp", starts=STARTS[:1])
    _, omitted = asked(tmp_path, program(), program(path="other.cpp"), alone)
    said = [row for row in omitted if row.startswith("Besides the first thread")]
    assert [row.partition(": ")[0] for row in said] == [
        f"Besides the first thread, these run in {PATH}, other.cpp", "Besides the first thread, these run in tool.cpp"]
    assert said[1].endswith(": nothing.")
    assert f"{NO_WRITE} to memory that the function uses was found in each of these programs." in headed(omitted, NO_WRITE)


@pytest.mark.parametrize("programs", [(failed(),), (program(), failed("tool.cpp")), (program(replace(QUIET, key="evict")),)],
                         ids=["not-followed", "one-of-two", "not-asked"])
def test_without_an_answer_for_every_program_the_source_is_searched(tmp_path: Path, programs: tuple[ProgramThreads, ...]) -> None:
    _, omitted = asked(tmp_path, *programs)
    assert SEARCHED in " ".join(omitted) and not any(row.startswith(HEADING) for row in omitted)


def test_a_record_about_other_code_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="a different inventory"):
        code_with(tmp_path, program(), inventory=DocumentRef("other", "0" * 64))


def test_the_job_and_the_command_use_the_record_made_from_their_inventory(tmp_path: Path) -> None:
    bare, claim = target(), finding()
    scene = replace(bare, generated=(("parse", one_thread("parse", "parse", bare.graph)),))
    record = ThreadAccess("threads", scene.graph.inventory.ref, (program(),))
    other = replace(record, inventory=DocumentRef("inventory:debug", "0" * 64))
    files = {**inputs((freeze(scene, claim),), (claim,)),
             A.LEAN_CLAIM_SET: {"lean-claim-set.json": claim_set(scene, claim).to_dict()},
             A.LEAN_COMPONENT_CONTRACT: {"packet/component-contract.json": scene.contract.to_dict()},
             A.LEAN_MODEL_MANIFEST: {"packet/model-manifest.json": scene.manifest.to_dict()},
             A.LEAN_SNAPSHOT_INVENTORY: {"release/snapshot-inventory.json": scene.graph.inventory.to_dict()},
             A.LEAN_THREAD_ACCESS: {"debug/thread-access.json": other.to_dict(), "release/thread-access.json": record.to_dict()}}
    done = run(tmp_path, files, source=PACKETS)
    requests = done.documents(A.LEAN_STATEMENT_CHECK_REQUEST)
    assert sum(any(row.startswith(NO_WRITE) for row in document["omitted"]) for document in requests.values()) == 1
    path = next(row.path for row in done.context.inputs(A.LEAN_THREAD_ACCESS) if row.path.parent.name == "release")
    command(done, tmp_path, "--requests-only", "--thread-access", str(path))
    assert requests == {row.name: json.loads(row.read_bytes()) for row in sorted(
        (tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json"))}
