"""Small hand-made Lean environments, for tests of what the host reads and compares.

They have the shape of real exports but are not sound mathematics. No kernel sees them.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from appsec_review.lean.contracts import ALLOWED_STANDARD_AXIOMS
from appsec_review.lean.determination.checker import KERNEL_CONSTANTS
from appsec_review.lean.determination.environment_export import Environment, Terms, name_of, show

STATEMENT = "Frozen.V1.statement"
THEOREM = "Proof.holds"
MODEL = "Model.t.parse.run"


class Tiny:
    """Adds declarations in order. Terms are the numbers that ``Terms`` gives them."""

    def __init__(self) -> None:
        self.environment = Environment(Terms())
        self.prop = self.term("sort", 0)

    def term(self, *node: Any) -> int:
        return self.environment.terms.number(node)

    def const(self, name: str) -> int:
        return self.term("const", name_of(name), ())

    def add(self, kind: str, name: str, type_: int, value: int | None = None, /, **changes: Any) -> None:
        body: dict[str, Any] = {"name": name_of(name), "levelParams": (), "type": type_}
        if kind in ("axiom", "opaque"):
            body["isUnsafe"] = False
        if kind in ("def", "opaque", "thm"):
            body |= {"value": value, "all": (name_of(name),)}
        if kind == "def":
            body |= {"hints": "abbrev", "safety": "safe"}
        self.environment.declare((kind, body | changes))

    def export(self, *roots: str) -> bytes:
        return self.environment.write(map(name_of, roots))


def world(instead: Mapping[str, str] | None = None, first: tuple[str, ...] = (),
          uses: tuple[str, ...] = ()) -> Tiny:
    """The frozen statement, a model function it calls, the standard axioms and the kernel's constants.

    ``instead`` defines a constant as another one, as a dishonest proof might. ``first`` are more
    constants, which these can then name, and ``uses`` are the ones the statement also mentions.
    """
    instead = {MODEL: "True", STATEMENT: MODEL, **(instead or {})}
    tiny = Tiny()
    tiny.add("def", "True", tiny.prop, tiny.term("forallE", tiny.prop, tiny.term("bvar", 0)))
    tiny.add("def", "False", tiny.prop, tiny.term("forallE", tiny.prop, tiny.prop))
    for name in sorted(ALLOWED_STANDARD_AXIOMS):
        tiny.add("axiom", name, tiny.const(instead.get(name, "True")))
    for name in map(show, KERNEL_CONSTANTS):
        tiny.add("def", name, tiny.prop, tiny.const(instead.get(name, "True")))
    for name in (*first, MODEL):
        tiny.add("def", name, tiny.prop, tiny.const(instead.get(name, "True")))
    value = tiny.const(instead[STATEMENT])
    for name in uses:
        value = tiny.term("app", value, tiny.const(name))
    tiny.add("def", STATEMENT, tiny.prop, value)
    return tiny


def reference() -> bytes:
    """What the checker exports before it has seen a proof."""
    return world().export(STATEMENT, *sorted(ALLOWED_STANDARD_AXIOMS), *map(show, KERNEL_CONSTANTS))


def proved(tiny: Tiny | None = None, *uses: str) -> Tiny:
    """The world with a theorem of the frozen statement whose proof mentions these constants."""
    tiny = tiny or world()
    value = tiny.const("True")
    for name in uses:
        value = tiny.term("app", value, tiny.const(name))
    tiny.add("thm", THEOREM, tiny.const(STATEMENT), value)
    return tiny
