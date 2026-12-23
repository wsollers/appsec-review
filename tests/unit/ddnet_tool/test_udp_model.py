"""tools/ddnet/udp_model.py states what an outside function does under every ID that the manifest gives it."""
from __future__ import annotations

from dataclasses import replace
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.extract.llir import Module

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def udp_model(monkeypatch):
    monkeypatch.setattr(sys, "path", list(sys.path))
    spec = importlib.util.spec_from_file_location("udp_model_under_test", ROOT / "tools/ddnet/udp_model.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def assumption(name: str, statement: str, formal: str | None = None) -> ExternalAssumption:
    return ExternalAssumption.from_mapping({
        "assumption_id": name, "kind": "library_behavior", "statement": statement, "guarantor": "library",
        "guarantor_detail": "log.cpp", "formal_role": "hypothesis" if formal else "ambient", "lean_expr": formal,
        "origin": "model", "source_refs": ["src/log.cpp:1-9"],
        "describes": [{"kind": "library", "subject": "log", "sha256": "a" * 64}]})


def test_calls_with_other_arguments_get_the_same_statement_under_their_own_id(udp_model):
    log = assumption("external:log", "It only prints.", "returns; requires terminated(arg1)")
    stated = [log, assumption("OBJECT-A", "The object is live.")]
    generated = [assumption(name, "not modeled") for name in (
        "external:log", "external:log/0123456789", "external:stop/0123456789", "arguments:log/0123456789", "OBJECT-A/1")]

    rows = udp_model.other_types(stated, generated)

    assert [ExternalAssumption.from_mapping(row) for row in rows] == [
        replace(log, assumption_id="external:log/0123456789")]


NESTED = """
%"class.COuter::CPart" = type { i64, ptr, [12 x i8] }

!0 = !DIFile(filename: "a.cpp", directory: "/")
!1 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "COuter", file: !0, line: 1, size: 384, elements: !2, identifier: "_ZTS6COuter")
!2 = !{}
!3 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "CPart", scope: !1, file: !0, line: 2, size: 256, elements: !4, identifier: "_ZTSN6COuter5CPartE")
!4 = !{!5}
!5 = !DIDerivedType(tag: DW_TAG_member, name: "m_pNext", scope: !3, file: !0, line: 3, baseType: !9, size: 64, offset: 64)
!6 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "COther", file: !0, line: 5, size: 64, elements: !2, identifier: "_ZTS6COther")
!7 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "CPart", scope: !6, file: !0, line: 6, size: 64, elements: !8, identifier: "_ZTSN6COther5CPartE")
!8 = !{!10}
!9 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!10 = !DIDerivedType(tag: DW_TAG_member, name: "m_pNext", scope: !7, file: !0, line: 7, baseType: !9, size: 64)
"""


@pytest.fixture
def nested():
    module = Module(NESTED)
    return SimpleNamespace(units={"unit": SimpleNamespace(module=module)})


def test_a_class_name_used_twice_needs_the_class_around_it(udp_model, nested):
    members = udp_model.Members(SimpleNamespace(program=SimpleNamespace(project=nested)))

    assert udp_model.expand("{COuter::CPart.m_pNext} {COther::CPart.m_pNext} {COuter::CPart}", {}, members) == "8 0 32"
    with pytest.raises(SystemExit, match="2 classes are named CPart"):
        udp_model.expand("{CPart.m_pNext}", {}, members)
    with pytest.raises(SystemExit, match="no debug information for CThird::CPart"):
        udp_model.expand("{CThird::CPart.m_pNext}", {}, members)


@pytest.mark.parametrize(("name", "own", "key", "formal"), [
    ("COuter::Take", 48, "VALUE-COuter-Part", "writable(Part, 32) ∧ aligned(Part, 8) ∧ separate(Part, 32, this_, 48)"),
    ("Take", None, "VALUE-Part-32", "writable(Part, 32) ∧ aligned(Part, 8)"),
], ids=["method", "function"])
def test_a_structure_passed_by_value_is_a_live_copy_apart_from_the_object(
        udp_model, monkeypatch, nested, name, own, key, formal):
    this = SimpleNamespace(name="this", attrs={"dereferenceable": own, "align": 8})
    part = SimpleNamespace(name="Part", attrs={"byval": ("named", "class.COuter::CPart"), "align": 8})
    parameters = [("this_", "Ptr", this)] * (own is not None) + [("Part", "Ptr", part)]
    function = SimpleNamespace(component="part", row=SimpleNamespace(qualified_name=name, key="f"), parameters=parameters,
                               code=SimpleNamespace(params=[row[2] for row in parameters]))
    writer = udp_model.ContractWriter(
        SimpleNamespace(functions=[function], members=SimpleNamespace(value=str),
                        program=SimpleNamespace(by_key={"f": ("unit", "f")}, project=nested)),
        {"id": "part", "macros": {}})

    monkeypatch.setattr(udp_model, "points_to_const", lambda *_: False)
    row = list(writer.objects(function))[-1]

    assert (row["precondition_id"], row["assumption_ids"], row["lean_expr"]) == ("value-Part", [key], formal)


def test_the_part_of_others_in_a_fact_that_a_class_keeps_has_no_expression_of_its_own(udp_model, nested):
    function = SimpleNamespace(component="part", row=SimpleNamespace(qualified_name="CPart::Send", key="f"),
                               parameters=[("this_", "Ptr", SimpleNamespace(name="this", attrs={}))],
                               code=SimpleNamespace(params=[SimpleNamespace(name="this", attrs={})]))
    kept = {"id": "SOCKET", "kind": "data_invariant"}
    duty = {"id": "SOCKET-OPEN", "kind": "caller_obligation", "ambient": True}
    order = {"id": "OPENED-FIRST", "kind": "caller_obligation"}
    unused = {"id": "UNUSED", "kind": "caller_obligation", "ambient": True}
    writer = udp_model.ContractWriter(
        SimpleNamespace(functions=[function], members=SimpleNamespace(value=str),
                        program=SimpleNamespace(by_key={"f": ("unit", "f")}, project=nested)),
        {"id": "part", "macros": {}, "assumption": [kept, duty, order, unused], "require": [
            {"id": "socket", "of": "CPart::Send", "text": "The socket is open.", "lean": "writable(ptr(this_), 1)",
             "assumption": ["SOCKET", "SOCKET-OPEN"]},
            {"id": "opened", "of": "CPart::Send", "text": "Open came first.", "lean": "ptr(this_) ≠ null",
             "assumption": "OPENED-FIRST", "confirms_only": True}]})

    socket, opened = writer.preconditions(function)

    assert (socket["assumption_ids"], socket.get("confirms_only")) == (["SOCKET", "SOCKET-OPEN"], None)
    assert opened["confirms_only"] is True
    assert writer.formal_text("SOCKET", kept) == socket["lean_expr"]
    assert writer.formal_text("SOCKET-OPEN", duty) is None
    with pytest.raises(SystemExit, match="UNUSED supports no precondition"):
        writer.formal_text("UNUSED", unused)
