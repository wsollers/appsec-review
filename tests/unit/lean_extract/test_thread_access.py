"""What other threads can write, for the functions of a contract in each program that it names."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.object_access import FoundObject, ObjectKind
from appsec_review.lean.determination.thread_access import CodeLines, Route, StartKind, ThreadAccess, ThreadStart
from appsec_review.lean.extract import objects
from appsec_review.lean.extract.thread_access import program_access
from tests.unit.job_lean_model_generation import fakes

SCHEMA = Path(__file__).resolve().parents[3] / "docs/schemas/lean/lean-thread-access.schema.json"
#: In a.c a second thread writes what ``look`` reads. In b.c nothing runs besides the first thread.
FILES = {
    "shared.c": ("count top global i32 0\nother top global i32 0\n"
                 "look ir %1 = load i32, ptr @count ; %r = load i32, ptr @other ; ret i32 %r\n"
                 "bump ir store i32 %x, ptr @count ; ret i32 0\n"),
    "a.c": ("main call begin serve\nserve call look\nwork call step\nstep call bump\n"
            "begin ir %r = call i32 @pthread_create(ptr null, ptr null, ptr @work, ptr null) ; ret i32 %r\n"),
    "b.c": "main call look bump\n",
}


def records(folder: Path, files: Mapping[str, str], *programs: str, complete: bool = True) -> ThreadAccess | None:
    contract = fakes.contract_for(folder / "one", files, ("look",), "one")
    rows = [{"program_id": path.removesuffix(".c"), "main_path": path, "callers_checked": complete, "function_ids": None}
            for path in programs]
    program, graph = fakes.compiled(folder / "all", files)
    facts, found = program_access(program, graph, [ComponentContract.from_mapping({**contract, "programs": rows})], "debug")
    assert facts is None, "the contract states no fact about an object"
    if found is None:
        return None
    document = json.loads(json.dumps(found.to_dict()))
    assert not list(Draft202012Validator(json.loads(SCHEMA.read_text("utf-8"))).iter_errors(document))
    assert ThreadAccess.from_mapping(document) == found and found.inventory == graph.inventory.ref
    return found


def found_in(folder: Path, files: Mapping[str, str], *programs: str, **settings: Any) -> ThreadAccess:
    found = records(folder, files, *programs, **settings)
    assert found is not None
    return found


def test_each_program_has_its_own_threads_and_writes(tmp_path: Path) -> None:
    found = found_in(tmp_path, FILES, "a.c", "b.c")
    first, second = found.program("a.c"), found.program("b.c")
    assert first is not None and second is not None
    assert first.starts == (ThreadStart(StartKind.MAIN, (), (), ()), ThreadStart(StartKind.THREAD, ("work",), ("begin",), ()))
    row, alone = first.function("look"), second.function("look")
    assert row is not None and alone is not None

    assert row.runs_on == (Route(0, ("main@a.c", "serve")),), "in the order in which they call each other"
    [write] = row.contested
    assert write.object == FoundObject(ObjectKind.VARIABLE, "count", None)
    assert write.used_in == (CodeLines("look", (3,)),) and write.written_in == (CodeLines("bump", (4,)),)
    assert write.routes == (Route(1, ("step",)),), "what the thread runs first is said with the start"
    assert [item.name for item in row.quiet] == ["other"]

    assert [start.kind for start in second.starts] == [StartKind.MAIN] and not alone.contested
    assert not (first.unknown or second.unknown or row.unknown or alone.unknown)


def test_two_objects_from_one_line_are_listed_in_a_fixed_order(tmp_path: Path) -> None:
    files = {
        "a.c": ("first top global ptr null\nsecond top global ptr null\n"
                "main call make begin look\nwork call bump\n"
                "make ir %1 = call ptr @malloc(i64 8) ; %2 = call ptr @malloc(i64 8) ; store ptr %1, ptr @first ;"
                " store ptr %2, ptr @second ; ret i32 0\n"
                "look ir %1 = load ptr, ptr @first ; %2 = load i32, ptr %1 ; %r = call i32 @peek(i32 %2) ; ret i32 %r\n"
                "peek ir %1 = load ptr, ptr @second ; %r = load i32, ptr %1 ; ret i32 %r\n"
                "bump ir %1 = load ptr, ptr @second ; store i32 %x, ptr %1 ; %2 = load ptr, ptr @first ;"
                " %3 = getelementptr i8, ptr %2, i64 0 ; store i32 %x, ptr %3 ; ret i32 0\n"
                "begin ir %r = call i32 @pthread_create(ptr null, ptr null, ptr @work, ptr null) ; ret i32 %r\n")}
    for k in range(3):
        program = found_in(tmp_path / str(k), files, "a.c").program("a.c")
        row = program.function("look") if program else None
        assert row is not None and row.contested[0].object == row.contested[1].object
        assert [item.used_in[0].key for item in row.contested] == ["look", "peek"]


def test_a_contract_without_programs_has_no_record(tmp_path: Path) -> None:
    assert records(tmp_path, FILES) is None


@pytest.mark.parametrize("more,program,reason", [
    ({"a.c": FILES["a.c"] + "text assembly .text\n"}, "a.c", "a.c has assembly code outside of any function"),
    ({}, "gone.c", "the build has no main in gone.c"),
], ids=["assembly", "no-main"])
def test_a_program_that_cannot_be_followed_says_why_and_the_others_keep_their_answer(
        tmp_path: Path, more: Mapping[str, str], program: str, reason: str) -> None:
    found = found_in(tmp_path, {**FILES, **more}, program, "b.c")
    failed, other = found.program(program), found.program("b.c")
    assert failed is not None and other is not None
    assert failed.obstacles[0].startswith(reason) and not (failed.starts or failed.functions)
    assert other.function("look") is not None and not other.obstacles


def test_a_program_that_is_too_large_is_left_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(objects, "WORK", 1)
    found = found_in(tmp_path, FILES, "a.c")
    assert "too large" in found.programs[0].obstacles[0]


def test_what_is_missing_is_said_for_the_whole_program_or_the_function(tmp_path: Path) -> None:
    files = {**FILES, "a.c": FILES["a.c"].replace("ptr @work, ptr null)", "ptr %2, ptr null)").replace(
        "begin ir ", "begin ir %1 = zext i32 %x to i64 ; %2 = inttoptr i64 %1 to ptr ; ")}
    [program] = found_in(tmp_path, files, "a.c", complete=False).programs
    assert program.unknown == (
        "the build does not have every file of program a",
        "not everything was found that a thread or signal handler can run which is started in begin (a.c:5)")


def broken(change: Callable[[dict[str, Any]], object]) -> Callable[[dict[str, Any]], object]:
    return lambda document: change(document["programs"][0])


@pytest.mark.parametrize("change,problem", [
    (broken(lambda row: row["starts"].pop(0)), "first thread once"),
    (broken(lambda row: row["starts"].pop()), "a start that it does not list"),
    (broken(lambda row: row["obstacles"].append("too large")), "either the starts of the program or"),
    (broken(lambda row: row["starts"][1].update(started_in=[])), "what is started and where"),
    (broken(lambda row: row["functions"][0]["contested"][0].update(routes=[])), "on which start"),
    (broken(lambda row: row["functions"].append(row["functions"][0])), "functions"),
    (lambda document: document["programs"].append(document["programs"][0]), "programs"),
], ids=["no-first-thread", "unknown-start", "both", "nobody-starts-it", "no-route", "function-twice", "program-twice"])
def test_a_record_that_contradicts_itself_is_refused(
        tmp_path: Path, change: Callable[[dict[str, Any]], object], problem: str) -> None:
    document = json.loads(json.dumps(found_in(tmp_path, FILES, "a.c").to_dict()))
    change(document)
    with pytest.raises(ValueError, match=problem):
        ThreadAccess.from_mapping(document)
