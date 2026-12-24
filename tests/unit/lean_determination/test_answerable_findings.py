"""``scripts/lean-answerable-findings.py`` on made-up contracts and manifests."""
from __future__ import annotations

from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import Precondition
from tests.unit.lean_determination.examples import ROOT, Target
from tests.unit.lean_determination.scenes import Scene
from tests.unit.lean_determination.test_member_bounds import CALLED, INLINE, LIMIT, READER, TEXT, WHOLE
from tests.unit.lean_determination.test_stated_limits import calling, getting

TIE = ("writable(r, 64)", "ptr(r) = r + 24")


@pytest.fixture
def script(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location("answerable_findings", ROOT / "scripts/lean-answerable-findings.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def scene(*needs: str, component: str = "packet", **changes: Any) -> Scene:
    return Scene.of(*(needs or WHOLE), target=Target(component=component), **{
        "unchecked_limits": (), "unchecked_elements": (), "unchecked_use": (), "possible_errors": tuple(sorted(V.ModelErrorKind)), **changes})


def without_formal_text() -> Scene:
    made = scene(component="informal")
    contract = replace(made.contract, functions=tuple(
        replace(row, preconditions=(Precondition("entries", "every entry is live", None, ("caller-length",)),))
        for row in made.contract.functions))
    return replace(made, contract=contract, manifest=replace(made.manifest, contract=contract.ref))


def save(folder: Path, made: Scene, contract: bool = True, manifest: bool = True) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if contract:
        (folder / "component-contract.json").write_text(json.dumps(made.contract.to_dict()), encoding="utf-8")
    if manifest:
        (folder / "model-manifest.json").write_text(json.dumps(made.manifest.to_dict()), encoding="utf-8")


def test_what_keeps_a_finding_open(script: ModuleType) -> None:
    def parse(made: Scene) -> Any:
        return next(row for row in script.rows(made.contract, made.manifest) if row.function == "parse")

    assert parse(scene()).counted() == (True,) * 7
    both = parse(scene(unchecked_limits=(LIMIT, CALLED)))
    assert both.block == both.array == both.unclear == tuple(sorted((script.OWN, script.CALLED)))
    assert both.places == ("src/packet.cpp:40",) and both.counted() == (*(True,) * 3, *(False,) * 3, True)
    assert parse(scene(unchecked_limits=None, unchecked_elements=None)).block == (script.UNCHECKED,)
    for changes, cause in (
            ({"unchecked_elements": (LIMIT,)}, script.ELEMENT), ({"unchecked_elements": None}, script.UNCHECKED_ELEMENTS),
            ({"unchecked_use": (LIMIT,)}, script.IN_USE["Only a part "]),
            ({"unchecked_use": None}, script.IN_USE["Nobody checked "])):
        found = parse(scene(**changes))
        assert found.unclear == (cause,) and found.counted() == (*(True,) * 5, False, True)
    piece = parse(getting())
    assert piece.block == piece.array == piece.unclear == (script.PIECE,) and piece.pointer == ()
    data = parse(calling("std::vector<int>::data"))
    assert (data.block, data.array, data.unclear, data.pointer) == ((), (script.CONTAINER,), (script.CONTAINER,), ())
    for name, cause in ("std::map<int, int>::erase", script.NODES), ("std::vector<int>::front", script.ELEMENTS):
        found = parse(calling(name))
        assert found.pointer == (cause,) and cause in found.block and found.counted()[3:] == (False,) * 4
    assert parse(scene(*TIE, parameters=READER)).block == (script.TIED,)
    inline = parse(scene(INLINE, parameters=TEXT))
    assert inline.block == () and script.INLINE in inline.unclear
    assert "entries" in parse(without_formal_text()).not_stated


def test_the_table_counts_each_contract_and_all_of_them(script: ModuleType, tmp_path: Path,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    save(tmp_path / "run/a", scene(component="clean"))
    save(tmp_path / "run/b", scene(component="lost", unchecked_limits=(CALLED,)))
    save(tmp_path / "run/c", without_formal_text())
    assert script.main([str(tmp_path / "run"), "--json", str(tmp_path / "rows.json")]) == 0
    lines = {line.split()[0]: line.split()[1:] for line in capsys.readouterr().out.partition("\n\n")[0].splitlines()}
    size = len(scene().contract.functions)
    assert lines["clean"] == [str(size)] * 7
    assert lines["lost"] == [str(size)] * 3 + [str(size - 1)] * 3 + [str(size)]
    assert lines["informal"] == [str(size)] * 2 + ["0"] * 5
    assert lines["total"] == [str(number) for number in (3 * size, 3 * size, 2 * size, *(2 * size - 1,) * 3, 2 * size)]
    assert len(json.loads((tmp_path / "rows.json").read_text(encoding="utf-8"))) == 3 * size
    assert script.main([str(tmp_path / "run"), "--contract", "clea"]) == 0
    assert "lost" not in capsys.readouterr().out.partition("\n\n")[0]


def test_records_that_do_not_belong_together_are_refused(script: ModuleType, tmp_path: Path,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    save(tmp_path / "alone", scene(), manifest=False)
    assert script.main([str(tmp_path / "alone")]) == 2
    assert "packet" in capsys.readouterr().err
    save(tmp_path / "mixed", scene(), manifest=False)
    save(tmp_path / "mixed", scene(*TIE, parameters=READER), contract=False)
    assert script.main([str(tmp_path / "mixed")]) == 2
    assert "another version" in capsys.readouterr().err
