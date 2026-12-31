"""Which names a contract can use for the address of a function."""
from __future__ import annotations

import pytest

from appsec_review.lean.extract.callbacks import problem
from tests.unit.lean_extract.programs import project

FIRST = """
@table = dso_local global ptr null
@again = dso_local alias void (), ptr @nothing
define dso_local void @nothing() {
  ret void
}
define internal void @hidden() {
  ret void
}
define internal void @both() {
  ret void
}
define linkonce_odr void @inline() {
  ret void
}
declare void @outer()
declare extern_weak void @maybe()
declare void @llvm.trap()
define dso_local void @uses() {
  call void @outer()
  call void @maybe()
  call void @llvm.trap()
  ret void
}
"""
SECOND = """
define internal void @both() {
  ret void
}
define linkonce_odr void @inline() {
  ret void
}
"""


@pytest.mark.parametrize(("name", "said"), [
    ("nothing", ""),
    ("inline", ""),
    ("outer", ""),
    ("hidden@0.cpp", ""),
    ("both@1.cpp", ""),
    ("hidden", "only one source file can call this function, so it has to be written as hidden@0.cpp"),
    ("both", "written as both@0.cpp or both@1.cpp"),
    ("hidden@1.cpp", "no function of this name"),
    ("nothing@0.cpp", "another name for nothing"),
    ("again", "another name for nothing"),
    ("table", "a variable"),
    ("nothin", "no function of this name"),
    ("maybe", "linked without this function"),
    ("llvm.trap", "no function of this name"),
])
def test_a_name_has_to_be_the_one_that_the_models_use(name: str, said: str) -> None:
    text = problem(project(FIRST, SECOND).statics, name)
    assert said in text if said else text == ""
