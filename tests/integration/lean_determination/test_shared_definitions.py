"""A statement that imports the shared definitions says the same as one that has them written out."""
from __future__ import annotations

from dataclasses import replace
import re
from pathlib import Path

from appsec_review.lean.determination.expressions import BLOCK
from appsec_review.lean.determination.helper_module import MAPS, OBJECTS, every_module, used_definitions, with_definitions
from appsec_review.lean.determination.proposition import LeanStatement
from tests.integration.lean_determination import test_elsewhere_compile as elsewhere
from tests.integration.lean_determination import test_frame_compile as frame
from tests.integration.lean_determination import test_maps_compile as maps
from tests.integration.lean_determination import test_outside_compile as outside
from tests.integration.lean_determination import test_scan_compile as scan
from tests.integration.lean_determination.test_statements_compile import MODELS, STATEMENTS, compiled, reader
from tests.unit.lean_determination.boxes import box
from tests.unit.lean_determination.scenes import NO_UB, T

# Together they use every template and every shared definition.
TEMPLATES = {"SAFE": T.NO_UNDEFINED_BEHAVIOR, "COPIED": T.POSTCONDITION, "GUARDED": T.GUARDED_EFFECT, "BOUNDED": T.BOUNDED_OUTPUT}
MORE = ("FACTS", "THROWS", "NEW", "SUMIF", "ENDS", "ENDSTOO", "BOTH", "UNSEEN", "RING")
OUTSIDE = ("TAKEN", "SHUT", "NOTED", "SCANNED", "SHED")
CHOSEN = {**{name: STATEMENTS[name] for name in (*TEMPLATES, *MORE)}, **{name: outside.STATEMENTS[name] for name in OUTSIDE},
          "TRACED": elsewhere.STATEMENTS["TRACED"], "PULLED": scan.STATEMENTS["PULLED"], **frame.STATEMENTS}
CHOSEN_MODELS = {**MODELS, **outside.MODELS, **elsewhere.MODELS, **scan.MODELS, **frame.MODELS}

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
    assert set(TEMPLATES.values()) == set(T)
    assert {text for row in CHOSEN.values() for text in used_definitions(row)} == {
        block for _, text in every_module() for block in text.split("\n\n") if re.search("^def ", block, re.MULTILINE)}
    equal = []
    for name, row in CHOSEN.items():
        space = ""
        for line in row.source.splitlines():
            if found := re.match(r"(namespace|end) (Version\d+)$", line):
                space = f".{found[2]}" if found[1] == "namespace" else ""
            elif found := re.match(r"def (Allowed|Holds|statement|satisfiable|exercised)\b", line):
                equal.append(f"example : @{name}OUT{space}.{found[1]} = @{name}{space}.{found[1]} := by with_unfolding_all rfl")
    assert len(equal) >= 4 * len(CHOSEN)
    assert compiled(tmp_path, CHOSEN_MODELS, {
        **CHOSEN, **{f"{name}OUT": written_out(row) for name, row in CHOSEN.items()}}, UNFOLD + "\n".join(equal) + "\n") == {}


def as_a_module(text: str) -> str:
    """What a reader gets, in the order in which Lean has to read it."""
    own, *more = re.split(r"^/-! (?=The definitions it uses from |The module `)", text, flags=re.MULTILINE)
    more.sort(key=lambda row: not row.startswith("The definitions"))
    rows = [*(row.partition("-/\n")[2] for row in more), own]
    imports = [line for row in rows for line in row.splitlines() if re.match(r"import (CxxModel|Model\.\S+)$", line)]
    # It says nowhere how a condition is decided.
    return "\n".join((*dict.fromkeys(imports), "noncomputable section", "attribute [local instance] Classical.propDecidable",
                      *(re.sub(r"^import .*\n", "", row, flags=re.MULTILINE) for row in rows)))


def test_a_reader_gets_every_definition_that_the_statement_uses(tmp_path: Path) -> None:
    words = {"STRINGS": reader("string(r, 4)", "apart(string(r + 200), r, 8)", "has_text(r)", "text(r) = c_text(ptr(r))").statement(NO_UB),
             "BOX": reader("box(r)", "string(r + 16)").using(box()).statement(NO_UB)}
    chosen = {**CHOSEN, **{f"MAP{name}": row for name, row in maps.STATEMENTS.items()}, **words}
    read = {name: with_definitions(row) for name, row in chosen.items()}
    assert not [name for name, text in read.items() if re.search(r"^instance", text, re.MULTILINE)]
    assert {name for name in (OBJECTS, MAPS) for text in read.values() if f"what nothing here uses of `{name}`" in text} == {OBJECTS, MAPS}
    assert compiled(tmp_path, CHOSEN_MODELS, {}, "", **{
        f"Read{number}": as_a_module(text) for number, text in enumerate(read.values())}) == {}
