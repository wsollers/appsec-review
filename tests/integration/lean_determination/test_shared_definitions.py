"""A statement that imports the shared definitions says the same as one that has them written out."""
from __future__ import annotations

from dataclasses import replace
import re
from pathlib import Path

from appsec_review.lean.determination.expressions import BLOCK
from appsec_review.lean.determination.helper_module import every_module, used_definitions
from appsec_review.lean.determination.proposition import LeanStatement
from tests.integration.lean_determination import test_frame_compile as frame
from tests.integration.lean_determination import test_outside_compile as outside
from tests.integration.lean_determination.test_statements_compile import MODELS, STATEMENTS, compiled
from tests.unit.lean_determination.scenes import T

# Together they use every template and every shared definition.
TEMPLATES = {"SAFE": T.NO_UNDEFINED_BEHAVIOR, "COPIED": T.POSTCONDITION, "GUARDED": T.GUARDED_EFFECT, "BOUNDED": T.BOUNDED_OUTPUT}
MORE = ("FACTS", "THROWS", "NEW", "SUMIF", "ENDS", "ENDSTOO", "BOTH", "UNSEEN", "RING")
OUTSIDE = ("TAKEN", "SHUT", "NOTED", "SCANNED")

# Lean compares two recursive definitions only when it may unfold them.
UNFOLD = "set_option maxRecDepth 10000\nset_option smartUnfolding false\n"


def written_out(statement: LeanStatement) -> LeanStatement:
    """The statement with a copy of each shared definition in its own namespace, and no import of them."""
    names = [name for name, _ in every_module()]
    module = f"{statement.module}_written_out"
    source = statement.source.replace(statement.module, module)
    for name in names:
        source = source.replace(f"import {name}\n", "")
    space = f"\nnamespace {module}\n"
    assert "import Helpers." not in source and source.count(space) == 1
    copies = "\n\n".join((f"deriving instance DecidableEq for {BLOCK}", *used_definitions(statement)))
    return replace(statement, module=module, constant=f"{module}.{statement.constant.removeprefix(f'{statement.module}.')}",
                   source=source.replace(space, f"{space}\n{copies}\n"),
                   modules=tuple(row for row in statement.modules if row.name not in names))


def test_shared_and_written_out_definitions_give_the_same_statement(tmp_path: Path) -> None:
    chosen = {**{name: STATEMENTS[name] for name in (*TEMPLATES, *MORE)}, **{name: outside.STATEMENTS[name] for name in OUTSIDE},
              **frame.STATEMENTS}
    assert set(TEMPLATES.values()) == set(T)
    assert {text for row in chosen.values() for text in used_definitions(row)} == {
        block for _, text in every_module() for block in text.split("\n\n") if re.search("^def ", block, re.MULTILINE)}
    equal = []
    for name, row in chosen.items():
        space = ""
        for line in row.source.splitlines():
            if found := re.match(r"(namespace|end) (Version\d+)$", line):
                space = f".{found[2]}" if found[1] == "namespace" else ""
            elif found := re.match(r"def (Allowed|Holds|statement|satisfiable|exercised)\b", line):
                equal.append(f"example : @{name}OUT{space}.{found[1]} = @{name}{space}.{found[1]} := by with_unfolding_all rfl")
    assert len(equal) >= 4 * len(chosen)
    assert compiled(tmp_path, {**MODELS, **outside.MODELS, **frame.MODELS}, {
        **chosen, **{f"{name}OUT": written_out(row) for name, row in chosen.items()}}, UNFOLD + "\n".join(equal) + "\n") == {}
