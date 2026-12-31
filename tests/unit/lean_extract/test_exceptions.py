"""Functions that throw, catch and rethrow C++ exceptions."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import Library

from .programs import project, refusals

RUNTIME = """
@_ZTISt13runtime_error = external constant ptr
@_ZTIi = external constant ptr
declare i32 @__gxx_personality_v0(...)
declare ptr @__cxa_allocate_exception(i64)
declare void @__cxa_throw(ptr, ptr, ptr)
declare ptr @__cxa_begin_catch(ptr)
declare void @__cxa_end_catch()
declare void @__cxa_rethrow()
declare void @_ZNSt13runtime_errorC1EPKc(ptr, ptr)
declare void @_ZNSt13runtime_errorD1Ev(ptr)
define dso_local void @risky(i32 noundef %n) {
  %b = icmp eq i32 %n, 0
  br i1 %b, label %bad, label %good
bad:
  %e = call ptr @__cxa_allocate_exception(i64 4)
  store i32 %n, ptr %e
  call void @__cxa_throw(ptr %e, ptr @_ZTIi, ptr null)
  unreachable
good:
  ret void
}
"""


def guarded(clause: str, handler: str) -> str:
    return f"""
define dso_local i32 @guarded(i32 noundef %n) personality ptr @__gxx_personality_v0 {{
  invoke void @risky(i32 noundef %n) to label %fine unwind label %pad
fine:
  ret i32 0
pad:
  %x = landingpad {{ ptr, i32 }} {clause}
  %p = extractvalue {{ ptr, i32 }} %x, 0
  %which = extractvalue {{ ptr, i32 }} %x, 1
  {handler}
}}
"""


SWALLOW = """%c = call ptr @__cxa_begin_catch(ptr %p)
  call void @__cxa_end_catch()
  ret i32 %which"""


def test_a_handler_for_everything_begins_and_ends_and_the_function_returns() -> None:
    text = Library(project(RUNTIME + guarded("catch ptr null", SWALLOW))).module(("0.cpp", "guarded")).text
    begin, end = text.index("Exn.beginCatch "), text.index("Exn.endCatch ")
    assert text.index("M.invoke ") < begin < end
    assert "1#32" in text[end:]


@pytest.mark.parametrize(
    ("clause", "why"),
    [
        ("catch ptr @_ZTIPKc", ("exception handler for a pointer", "_ZTIPKc")),
        ("filter [0 x ptr] zeroinitializer", ("exception specification", "")),
    ],
    ids=["pointer", "filter"],
)
def test_a_handler_without_a_rule_is_refused(clause: str, why: tuple[str, str]) -> None:
    assert refusals(project(RUNTIME + guarded(clause, SWALLOW)), "guarded") == [why]


CLASSES = """
@_ZTVN10__cxxabiv117__class_type_infoE = external global ptr
@_ZTVN10__cxxabiv120__si_class_type_infoE = external global ptr
@_ZTVN10__cxxabiv121__vmi_class_type_infoE = external global ptr
@_ZTISt9exception = external constant ptr
@_ZTIPKc = external constant ptr
@_ZTI4Base = constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr null }
@_ZTI4Next = constant { ptr, ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 2), ptr null, ptr @_ZTI4Base }
@_ZTI4Last = constant { ptr, ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 2), ptr null, ptr @_ZTI4Next }
@_ZTI4Mine = constant { ptr, ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 2), ptr null, ptr @_ZTISt13runtime_error }
@_ZTI4Both = constant { ptr, ptr, i32, i32, ptr, i64 } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv121__vmi_class_type_infoE, i64 2), ptr null, i32 0, i32 1, ptr @_ZTI4Base, i64 2 }
"""


def thrower(typeinfo: str, destructor: str = "null", name: str = "fail") -> str:
    return f"""
define dso_local void @{name}() {{
  %e = call ptr @__cxa_allocate_exception(i64 8)
  store i64 7, ptr %e
  call void @__cxa_throw(ptr %e, ptr @{typeinfo}, ptr {destructor})
  unreachable
}}
"""


def catching(clause: str, callee: str = "fail", body: str = SWALLOW) -> str:
    return guarded(clause, body).replace("@risky(i32 noundef %n)", f"@{callee}()")


@pytest.mark.parametrize(
    ("typeinfo", "known"),
    [
        ("_ZTI4Last", '[("_ZTI4Last", ["_ZTI4Next", "_ZTI4Base"])]'),
        ("_ZTI4Mine", '[("_ZTI4Mine", ["std::runtime_error", "std::exception"])]'),
        ("_ZTIi", '[("_ZTIi", [])]'),
        ("_ZTIPKc", '[("_ZTIPKc", [])]'),
        ("_ZTI4Both", "[]"),
        ("_ZTISt13runtime_error", "[]"),
    ],
    ids=["derived-twice", "from-library", "number", "pointer", "several-bases", "library"],
)
def test_a_handler_for_a_type_knows_the_classes_that_can_arrive(typeinfo: str, known: str) -> None:
    text = Library(project(RUNTIME + CLASSES + thrower(typeinfo) + catching("catch ptr @_ZTI4Base"))).module(
        ("0.cpp", "guarded")
    ).text
    assert f"def classes' : Exn.Classes := {known}\n" in text
    assert 'Exn.select exn [(some "_ZTI4Base", 1)] false classes\' ' in text


def test_two_classes_with_one_name_and_different_bases_are_not_guessed_between() -> None:
    other = CLASSES.replace("ptr null, ptr @_ZTI4Next }", "ptr null, ptr @_ZTI4Base }")
    p = project(
        RUNTIME.replace("@risky", "@risky1") + CLASSES + thrower("_ZTI4Last", name="fail1"),
        RUNTIME + other + thrower("_ZTI4Last") + "\ndeclare void @fail1()\n"
        + "define dso_local void @either() {\n  call void @fail1()\n  call void @fail()\n  ret void\n}\n"
        + catching("catch ptr @_ZTI4Base", "either"),
    )
    assert "def classes' : Exn.Classes := []\n" in Library(p).module(("1.cpp", "guarded")).text


def test_handlers_are_numbered_and_the_number_of_a_type_is_what_the_code_compares_with() -> None:
    body = """%id = call i32 @llvm.eh.typeid.for.p0(ptr @_ZTI4Base)
  %c = call ptr @__cxa_begin_catch(ptr %p)
  call void @__cxa_end_catch()
  ret i32 %id"""
    text = Library(project(
        RUNTIME + CLASSES + "declare i32 @llvm.eh.typeid.for.p0(ptr)\n" + thrower("_ZTI4Last")
        + catching("cleanup catch ptr @_ZTISt9exception catch ptr @_ZTI4Base catch ptr null", body=body)
    )).module(("0.cpp", "guarded")).text
    assert '[(some "std::exception", 1), (some "_ZTI4Base", 2), (none, 3)] true' in text
    assert "pure 2#32" in text


DESTRUCTOR = """
define dso_local void @gone(ptr noundef %this) {
  store i64 0, ptr %this
  ret void
}
"""


def test_the_last_handler_runs_the_destructor_of_a_class_of_the_program() -> None:
    lib = Library(project(RUNTIME + CLASSES + DESTRUCTOR + thrower("_ZTI4Last", "@gone") + catching("catch ptr null")))
    text = lib.module(("0.cpp", "guarded")).text
    assert ("0.cpp", "gone") in lib.closure(("0.cpp", "guarded"))
    assert ("0.cpp", "gone") not in lib.closure(("0.cpp", "fail"))
    assert f'| "gone" => some fun p => {lib.module(("0.cpp", "gone")).name}.run p' in text
    assert "Exn.endCatch (site 1) release'" in text


def test_a_destructor_without_a_model_is_left_to_the_rule_that_stops() -> None:
    odd = DESTRUCTOR.replace("store i64 0, ptr %this", 'call void asm "", ""()')
    text = Library(project(RUNTIME + CLASSES + odd + thrower("_ZTI4Last", "@gone") + catching("catch ptr null"))).module(
        ("0.cpp", "guarded")
    ).text
    assert "release'" not in text


def test_a_rethrow_that_depends_on_the_caller_is_refused() -> None:
    again = "\ndefine dso_local void @again() {\n  call void @__cxa_rethrow()\n  unreachable\n}\n"
    assert refusals(project(RUNTIME + again), "again") == [("rethrow outside a handler", "")]


def test_a_throw_records_the_destructor_of_the_exception() -> None:
    fail = """
define dso_local void @fail(ptr noundef %what) {
  %e = call ptr @__cxa_allocate_exception(i64 16)
  call void @_ZNSt13runtime_errorC1EPKc(ptr %e, ptr %what)
  call void @__cxa_throw(ptr %e, ptr @_ZTISt13runtime_error, ptr @_ZNSt13runtime_errorD1Ev)
  unreachable
}
"""
    lib = Library(project(RUNTIME + fail))
    text = lib.module(("0.cpp", "fail")).text
    assert 'Exn.raise e "std::runtime_error" (Ptr.loc (.code "_ZNSt13runtime_errorD1Ev") 0) ' in text
    assert "Exn.runtimeError e what " in text
    assert not lib.externals(("0.cpp", "fail"))
    assert 'Exn.raise e "_ZTIi" Ptr.null ' in lib.module(("0.cpp", "risky")).text


@pytest.mark.parametrize(
    ("made_from", "rule"),
    [("PKc", "Exn.outOfRange"), ("RKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", "Exn.outOfRangeStr")],
    ids=["text", "string"],
)
def test_a_range_error_is_made_and_destroyed_by_rules(made_from: str, rule: str) -> None:
    fail = f"""
@_ZTISt12out_of_range = external constant ptr
declare void @_ZNSt12out_of_rangeC1E{made_from}(ptr, ptr)
declare void @_ZNSt12out_of_rangeD1Ev(ptr)
define dso_local void @fail(ptr noundef %what) {{
  %e = call ptr @__cxa_allocate_exception(i64 16)
  call void @_ZNSt12out_of_rangeC1E{made_from}(ptr %e, ptr %what)
  call void @__cxa_throw(ptr %e, ptr @_ZTISt12out_of_range, ptr @_ZNSt12out_of_rangeD1Ev)
  unreachable
}}
"""
    lib = Library(project(RUNTIME + fail))
    text = lib.module(("0.cpp", "fail")).text
    assert f"{rule} e what " in text
    assert 'Exn.raise e "std::out_of_range" (Ptr.loc (.code "_ZNSt12out_of_rangeD1Ev") 0) ' in text
    assert not lib.externals(("0.cpp", "fail"))
