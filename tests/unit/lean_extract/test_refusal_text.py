from __future__ import annotations

from appsec_review.lean.determination.inventory import OutsideSource
from appsec_review.lean.extract.inventory import Origins
from appsec_review.lean.extract.manifest import refusal_detail
from appsec_review.lean.extract.translate import Reason, Refused

UNIT = "/target/a.cpp"


def refused(symbol: str, construct: str, detail: str = "", line: int = 1, callee: str | None = None) -> Refused:
    return Refused(UNIT, symbol, [Reason(construct, detail, UNIT, line, 1, callee and (UNIT, callee))])


def text(names: dict[str, str], *functions: Refused) -> str:
    done = {(f.unit, f.symbol): f for f in functions}
    origins = Origins("/target", {"/": OutsideSource("image", "0" * 64)})
    return refusal_detail(functions[0], done, lambda key: names.get(key[1], key[1]), str, origins)[1]


def test_long_names_leave_room_for_what_the_called_function_does() -> None:
    long = "std::" + "vector<std::pair<int, " * 40 + "int" + ">>" * 40 + "::"
    found = text({"first": long + "begin_with", "second": long + "end_with"},
                 refused("top", "call of a function that is not modeled", line=3, callee="first"),
                 refused("first", "call of a function that is not modeled", line=5, callee="second"),
                 refused("second", "inline assembly", line=9))

    assert found.startswith("It calls std::vector<std::pair<int, ")
    assert "::begin_with, which needs std::vector<" in found and "::end_with. std::vector<" in found
    assert "assembly" in found and found.endswith("(a.cpp:9). Called at a.cpp:3.")


def test_a_name_of_ordinary_length_is_not_cut() -> None:
    name = "net::" + "x" * 115
    found = text({"first": name}, refused("top", "call", callee="first"), refused("first", "inline assembly"))
    assert found.startswith(f"It calls {name}, which ")
