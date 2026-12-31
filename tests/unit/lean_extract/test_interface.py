"""The digest of the types behind a function's parameters, result and variables."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Program

from .programs import TARGET

UNIT = """
define dso_local void @{function}(ptr noundef %p) !dbg !10 {{
entry:
{body}  ret void, !dbg !20
}}
{code}
!llvm.dbg.cu = !{{!0}}
!llvm.module.flags = !{{!2}}
!0 = distinct !DICompileUnit(language: {language}, file: !1, producer: "clang", emissionKind: FullDebug{globals})
!1 = !DIFile(filename: "/target/{path}", directory: "/target")
!2 = !{{i32 2, !"Debug Info Version", i32 3}}
!3 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!4 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!10 = distinct !DISubprogram(name: "{function}", scope: !1, file: !1, line: {line}, type: !11, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !{{}})
!11 = !DISubroutineType(types: !12)
!12 = !{{null, !13}}
!13 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !30, size: 64)
!20 = !DILocation(line: {line}, column: 1, scope: !10)
{types}"""
CPP, C = "DW_LANG_C_plus_plus_14", "DW_LANG_C11"
#: What a file says about a class that it only uses through pointers.
DECLARED = '!30 = !DICompositeType(tag: DW_TAG_structure_type, name: "Box", file: !1, line: 3, flags: DIFlagFwdDecl, identifier: "_ZTS3Box")\n'


def record(number: int, name: str, size: int, members: Mapping[str, tuple[int, int, int]], *, named: bool = True,
           line: int = 3) -> str:
    """A struct. Each member has its type, its size and its offset."""
    place = number * 100
    identifier = f', identifier: "_ZTS{len(name)}{name}"' if named else ""
    rows = "".join(f'!{place + 1 + n} = !DIDerivedType(tag: DW_TAG_member, name: "{member}", scope: !{number}, file: !1, '
                   f"line: {line + 1 + n}, baseType: !{of}, size: {bits}, offset: {at})\n"
                   for n, (member, (of, bits, at)) in enumerate(members.items()))
    listed = ", ".join(f"!{place + 1 + n}" for n in range(len(members)))
    return (f'!{number} = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "{name}", file: !1, line: {line}, '
            f"size: {size}, elements: !{place}{identifier})\n!{place} = !{{{listed}}}\n{rows}")


SMALL = {"count": (3, 32, 0), "size": (3, 32, 32)}
BOX = record(30, "Box", 64, SMALL)


def unit(types: str = BOX, *, function: str = "use", body: str = "", code: str = "", language: str = CPP, line: int = 9,
         globals_: str = "", path: str = "a.cpp") -> str:
    return TARGET + UNIT.format(types=types, function=function, body=body, code=code, language=language, line=line,
                                globals=globals_, path=path)


def digests(folder: Path, *units: str) -> dict[str, str | None]:
    folder.mkdir(exist_ok=True)
    rows = {}
    for number, text in enumerate(units):
        path = folder / f"{number}.ll"
        path.write_text(text)
        rows[f"{number}.cpp"] = CapturedUnit(f"{number}.cpp", ("clang++", "-c", f"{number}.cpp"), "/target", None, path)
    program = Program(Capture(folder, {"clang++": "clang 18"}, rows))
    return {key: program.interface(body) for key, body in program.by_key.items()}


def of(folder: Path, text: str, *more: str) -> str:
    found = digests(folder, text, *more)["use"]
    assert found is not None
    return found


def test_every_change_of_the_layout_counts(tmp_path: Path) -> None:
    changed = {
        "grown at the end": record(30, "Box", 96, {**SMALL, "more": (3, 32, 64)}),
        "a member renamed": record(30, "Box", 64, {"count": (3, 32, 0), "length": (3, 32, 32)}),
        "a member of another type": record(30, "Box", 64, {"count": (3, 32, 0), "size": (31, 32, 32)})
        + '!31 = !DIBasicType(name: "float", size: 32, encoding: DW_ATE_float)\n',
        "a member moved": record(30, "Box", 64, {"size": (3, 32, 0), "count": (3, 32, 32)}),
    }
    found = {name: of(tmp_path / name, unit(types)) for name, types in changed.items()}
    found["before"] = of(tmp_path / "before", unit())

    assert len(set(found.values())) == len(found)


def test_places_do_not_count(tmp_path: Path) -> None:
    moved = unit(record(30, "Box", 64, SMALL, line=80), line=200, path="other.cpp")

    assert of(tmp_path / "a", unit()) == of(tmp_path / "b", moved)


def test_a_pointer_member_is_not_followed_and_a_member_held_by_value_is(tmp_path: Path) -> None:
    pointer = "!31 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !32, size: 64)\n"
    link = record(30, "Box", 64, {"next": (31, 64, 0)}) + pointer
    held = record(30, "Box", 64, {"inside": (32, 64, 0)})
    small, large = record(32, "Part", 64, {"x": (4, 64, 0)}), record(32, "Part", 64, SMALL)

    assert of(tmp_path / "a", unit(link + small)) == of(tmp_path / "b", unit(link + large))
    assert of(tmp_path / "c", unit(held + small)) != of(tmp_path / "d", unit(held + large))


def test_a_type_that_the_file_only_declares_is_looked_up_in_the_others(tmp_path: Path) -> None:
    grown = record(30, "Box", 96, {**SMALL, "more": (3, 32, 64)})
    alone = of(tmp_path / "a", unit(DECLARED))
    small = of(tmp_path / "b", unit(DECLARED), unit(function="make"))
    large = of(tmp_path / "c", unit(DECLARED), unit(grown, function="make"))

    assert len({alone, small, large}) == 3
    assert small == of(tmp_path / "d", unit()), "it does not matter which file has the description"


def test_structs_of_c_are_found_by_their_name(tmp_path: Path) -> None:
    declared = DECLARED.replace(', identifier: "_ZTS3Box"', "")
    whole = unit(record(30, "Box", 64, SMALL, named=False), function="make", language=C)
    grown = unit(record(30, "Box", 96, {**SMALL, "more": (3, 32, 64)}, named=False), function="make", language=C)

    assert of(tmp_path / "a", unit(declared, language=C), whole) != of(tmp_path / "b", unit(declared, language=C), grown)
    assert of(tmp_path / "c", unit(), whole) == of(tmp_path / "d", unit()), "C++ sees the same struct"


def test_the_values_of_an_enumeration_count(tmp_path: Path) -> None:
    def kinds(second: int) -> str:
        return ('!31 = !DICompositeType(tag: DW_TAG_enumeration_type, name: "Kind", file: !1, line: 1, baseType: !3, size: 32, '
                'elements: !32, identifier: "_ZTS4Kind")\n!32 = !{!33, !34}\n!33 = !DIEnumerator(name: "A", value: 0)\n'
                f'!34 = !DIEnumerator(name: "B", value: {second})\n')
    box = record(30, "Box", 32, {"kind": (31, 32, 0)})

    assert of(tmp_path / "a", unit(box + kinds(1))) != of(tmp_path / "b", unit(box + kinds(2)))


def test_the_type_of_a_variable_that_the_function_uses_counts(tmp_path: Path) -> None:
    def using(members: Mapping[str, tuple[int, int, int]], body: str = "  store i32 1, ptr @state, align 4, !dbg !20\n") -> str:
        words = len(members)
        return unit(BOX + record(40, "State", 32 * words, members) + "!50 = !{!51}\n"
                    "!51 = !DIGlobalVariableExpression(var: !52, expr: !DIExpression())\n"
                    '!52 = distinct !DIGlobalVariable(name: "state", scope: !0, file: !1, line: 2, type: !40, isLocal: false, '
                    "isDefinition: true)\n", body=body, globals_=", globals: !50",
                    code=f"@state = dso_local global [{words} x i32] zeroinitializer, align 4, !dbg !51\n")
    grown = {**SMALL, "more": (3, 32, 64)}

    assert of(tmp_path / "a", using(SMALL)) != of(tmp_path / "b", using(grown))
    assert of(tmp_path / "c", using(SMALL, "")) == of(tmp_path / "d", using(grown, "")), "it does not use it"


def test_a_function_without_debug_information_has_no_digest(tmp_path: Path) -> None:
    bare = unit().replace("(ptr noundef %p) !dbg !10", "(ptr noundef %p)")

    assert digests(tmp_path, bare) == {"use": None}
