"""Results of functions whose code is outside the model."""

from __future__ import annotations

from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Translated

from .programs import project, refusals

PAIR = """
define dso_local zeroext i1 @f(ptr noundef %j) {
entry:
  %call = call { ptr, i8 } @find(ptr noundef %j, i32 noundef 7)
  %at = extractvalue { ptr, i8 } %call, 0
  %kind = extractvalue { ptr, i8 } %call, 1
  %end = icmp eq i8 %kind, 0
  %null = icmp eq ptr %at, null
  %both = and i1 %end, %null
  ret i1 %both
}
declare { ptr, i8 } @find(ptr noundef, i32 noundef)
"""
REAL = """
define dso_local ptr @f() {
entry:
  %call = call { ptr, double } @read()
  %at = extractvalue { ptr, double } %call, 0
  ret ptr %at
}
declare { ptr, double } @read()
"""
THREE = """
define dso_local i32 @f() {
entry:
  %call = call { i32, i32, i32 } @three()
  %x = extractvalue { i32, i32, i32 } %call, 2
  ret i32 %x
}
declare { i32, i32, i32 } @three()
"""


def test_a_structure_in_two_registers_is_a_pair() -> None:
    p = project(PAIR)
    result = p.translate("0.cpp", "f")
    assert isinstance(result, Translated)
    assert result.externals == {"find": ("{ptr, i8} (ptr, i32)",)}
    text = Library(p).module(("0.cpp", "f")).text
    assert 'ext.pair Val.ptr? (Val.int? 8) "find" [.ptr j, .int 32 7#32]' in text


def test_a_floating_point_part_keeps_its_width() -> None:
    text = Library(project(REAL)).module(("0.cpp", "f")).text
    assert 'ext.pair Val.ptr? (Val.fp? 64) "read" []' in text


def test_other_structures_are_refused() -> None:
    assert refusals(project(THREE), "f") == [("external function returning an aggregate", "three")]
