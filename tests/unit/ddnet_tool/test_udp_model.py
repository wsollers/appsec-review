"""tools/ddnet/udp_model.py states outside functions under every ID, and lists who writes the state of a class.

saved_build.py gives it the same view of a build as the generator, but reads each file only when it has to.
"""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
import sys
from types import SimpleNamespace

import pytest

from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.extract.llir import Module
from appsec_review.lean.extract.translate import Project

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def udp_model(monkeypatch):
    monkeypatch.setattr(sys, "path", list(sys.path))
    spec = importlib.util.spec_from_file_location("udp_model_under_test", ROOT / "tools/ddnet/udp_model.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def saved_build(udp_model):
    return sys.modules["saved_build"]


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


def test_a_function_that_a_library_file_describes_gets_no_row_of_its_own(udp_model):
    config = {"libraries": ["glibc-2.39"], "outside": [{"symbol": "fflush", "library": True, "lean": "returns"}]}
    udp_model.read_libraries(config)
    calls = {"fwrite": {"i64 (ptr, i64, i64, ptr)"}, "fflush": {"i32 (ptr)"}}
    d = SimpleNamespace(config=config, functions=[], outside_types=lambda *_: calls, externals=lambda f: set(calls),
                        members=SimpleNamespace(value=str))
    writer = udp_model.ContractWriter(d, {"id": "log"})
    writer.functions = ["a function"]

    assert [row["id"] for row in writer.outside()] == ["external:fflush"]
    assert [row["library_id"] for row in writer.libraries()] == ["glibc-2.39"]
    del calls["fwrite"]
    assert writer.libraries() == []


def test_a_row_for_a_function_that_a_library_file_describes_stops_the_tool(udp_model):
    with pytest.raises(SystemExit, match="fwrite"):
        udp_model.read_libraries({"libraries": ["glibc-2.39"], "outside": [{"symbol": "fwrite"}, {"symbol": "fflush"}]})


def method(name: str, size: int) -> SimpleNamespace:
    pointer = SimpleNamespace(name="this", attrs={"dereferenceable": size, "align": 8})
    return SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name=name, key=name + str(size)),
                           parameters=[("this_", "Ptr", pointer)], code=SimpleNamespace(params=[pointer]))


def test_instances_of_a_template_with_different_sizes_get_one_object_assumption_each(udp_model, monkeypatch):
    functions = [method("CRing<int, 8>::First()", 104), method("CRing<int, 16>::First()", 112),
                 method("CList::First()", 80)]
    monkeypatch.setattr(udp_model, "points_to_const", lambda *_: False)
    program = SimpleNamespace(by_key={f.row.key: ("unit", f.row.key) for f in functions},
                              project=SimpleNamespace(units={"unit": SimpleNamespace(module=None)}))
    writer = udp_model.ContractWriter(SimpleNamespace(functions=functions, program=program, members=SimpleNamespace(value=str)),
                                      {"id": "ring", "macros": {}})

    named = [row["assumption_ids"] for f in functions for row in writer.objects(f)]

    assert named == [["OBJECT-CRing-104"], ["OBJECT-CRing-112"], ["OBJECT-CList"]]
    assert "104 live bytes" in writer.known["OBJECT-CRing-104"]["statement"]
    assert "112 live bytes" in writer.known["OBJECT-CRing-112"]["statement"]


def test_a_fact_names_the_functions_that_make_keep_and_end_it(udp_model, monkeypatch):
    names = {"CRing::CRing": [], "CRing::Init": [], "CRing::First": [], "CRing::Swap": ["pOther"], "CRing::operator=": ["x0"],
             "CList<int>::Take": ["pRing"], "CList<int>::First": []}
    pointer = SimpleNamespace(name="", attrs={})
    functions = [SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name=name, key=name), role="internal",
                                 parameters=[(item, "Ptr", pointer) for item in ("this_", *more)],
                                 code=SimpleNamespace(params=[])) for name, more in names.items()]
    program = SimpleNamespace(by_key={name: ("unit", name) for name in names},
                              project=SimpleNamespace(units={"unit": SimpleNamespace(module=None)}))
    fact = {"id": "ROOM", "kind": "data_invariant", "state": ["CRing.m_Size"], "established": ["CRing::Init"],
            "ended": ["CRing::operator="], "kept": ["CList::Take"]}
    both = "1 ≤ u32(this_) ∧ 1 ≤ u32(pOther)"
    monkeypatch.setattr(udp_model, "contract_function", lambda row, role: SimpleNamespace(function_id=row.key))
    writer = udp_model.ContractWriter(
        SimpleNamespace(functions=functions, program=program, members=SimpleNamespace(value=str)),
        {"id": "ring", "macros": {}, "assumption": [fact], "require": [
            {"id": "room", "of": "CRing::First", "text": "", "lean": "1 ≤ u32(this_)", "assumption": "ROOM"},
            {"id": "room", "of": "CRing::Swap", "text": "", "lean": both, "assumption": "ROOM", "wording": True}]})

    assert [row["lean_expr"] for f in functions for row in writer.preconditions(f)] == ["1 ≤ u32(this_)", both]
    assert writer.formal_text("ROOM", fact) == "1 ≤ u32(this_)"
    assert writer.keepers(fact) == {
        "classes": ["CRing"], "established_by": ["CRing::Init"], "kept_by": ["CRing::First", "CRing::Swap", "CList<int>::Take"],
        "ended_by": ["CRing::CRing", "CRing::operator="], "wordings": [{"function_id": "CRing::Swap", "lean_expr": both}]}
    assert writer.keepers({**fact, "classes": ["CList", "COther"]})["classes"] == ["CList<int>", "COther"]
    with pytest.raises(SystemExit, match="does not have: .*CRing::Grow"):
        writer.keepers({**fact, "ended": ["CRing::Grow"]})


def test_a_static_member_is_listed_only_with_words_of_its_own(udp_model, monkeypatch):
    pointer = SimpleNamespace(name="", attrs={})
    functions = [SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name=name, key=name), role="internal",
                                 parameters=[(item, "Ptr", pointer) for item in names])
                 for name, names in (("CRing::First", ["this_"]), ("CRing::Hash", ["pText"]), ("CRing::Empty", ["pRing"]))]
    monkeypatch.setattr(udp_model, "contract_function", lambda row, role: SimpleNamespace(function_id=row.key))
    writer = udp_model.ContractWriter(SimpleNamespace(functions=functions, members=SimpleNamespace(value=str)),
                                      {"id": "ring", "macros": {}})
    fact = {"id": "ROOM", "state": ["CRing.m_Size"]}

    assert writer.keepers(fact)["kept_by"] == ["CRing::First"]
    assert writer.keepers({**fact, "kept": ["CRing::Hash"]})["kept_by"] == ["CRing::First", "CRing::Hash"]
    worded = writer.keepers({**fact, "wordings": [["CRing::Empty", "1 ≤ u32(pRing)"]]})
    assert worded["kept_by"] == ["CRing::First", "CRing::Empty"]
    assert worded["wordings"] == [{"function_id": "CRing::Empty", "lean_expr": "1 ≤ u32(pRing)"}]


def test_a_fact_can_name_one_overload_by_a_parameter(udp_model, monkeypatch):
    pointer = SimpleNamespace(name="", attrs={})
    functions = [SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name="CRing::Set", key=key), role="internal",
                                 parameters=[(item, "Ptr", pointer) for item in ("this_", *more)])
                 for key, more in (("one", ["pFirst"]), ("both", ["pFirst", "pLast"]))]
    monkeypatch.setattr(udp_model, "contract_function", lambda row, role: SimpleNamespace(function_id=row.key))
    writer = udp_model.ContractWriter(SimpleNamespace(functions=functions, members=SimpleNamespace(value=str)),
                                      {"id": "ring", "macros": {}})
    fact = {"id": "ENDS", "state": ["CRing.m_pLast"], "established": ["CRing::Set(pLast)"]}

    named = writer.keepers({**fact, "ended": ["CRing::Set"]})

    assert (named["established_by"], named["kept_by"], named["ended_by"]) == (["both"], [], ["one"])
    assert writer.keepers(fact)["kept_by"] == ["one"]
    with pytest.raises(SystemExit, match="does not have: .*pOther"):
        writer.keepers({**fact, "ended": ["CRing::Set(pOther)"]})


def test_a_component_says_what_it_reads_after_a_call_with_effects_that_no_argument_names(udp_model):
    log = {"symbol": "log", "statement": "A line can be sent.", "why": "", "refs": ["log.cpp:1"], "by_contract": True, "lean": "returns"}
    clock = {"symbol": "clock", "statement": "It counts.", "why": "", "refs": [], "lean": "returns"}
    use = {"symbol": "log", "statement": "Nothing is read afterwards.", "refs": ["log.cpp:1", "send.cpp:7"]}

    def texts(reached, *uses):
        d = SimpleNamespace(functions=[], config={"outside": [log, clock]}, members=SimpleNamespace(value=str),
                            outside_types=lambda *_: {name: set() for name in reached})
        component = {"id": "ring", "macros": {}, "outside_use": list(uses)}
        return {row["symbol"]: (row["statement"], row["refs"]) for row in udp_model.ContractWriter(d, component).outside()}

    assert texts(["log", "clock"], use) == {
        "log": ("A line can be sent. Nothing is read afterwards.", ["log.cpp:1", "send.cpp:7"]), "clock": ("It counts.", [])}
    for reached, uses in ((["log"], ()), (["clock"], (use,)), (["clock"], ({**use, "symbol": "clock"},))):
        with pytest.raises(SystemExit, match=r"ring.toml needs \[\[outside_use\]\] for each row it reaches that says by_contract"):
            texts(reached, *uses)
    kept = {"symbol": "clock", "statement": "It leaves the text alone.", "refs": ["clock.cpp:3"], "lean": "keeps variable(text)"}
    assert texts(["clock"], kept) == {"clock": ("It counts. It leaves the text alone.", ["clock.cpp:3"])}


def test_a_component_adds_what_a_call_can_change_through_its_own_arguments(udp_model):
    log = {"symbol": "log", "statement": "A line can be sent.", "why": "", "refs": [], "by_contract": True,
           "lean": "returns; requires terminated(arg1) ∨ arg1 = null; ensures unchanged(variable(files), 8)"}
    use = {"symbol": "log", "statement": "It is sent to the ring at `arg2`.", "refs": [], "lean": """
        requires readable(arg2, {CRing}); changes {state:arg2}, 4 if u32({state:arg2}) = 1; ensures u32({state:arg2}) < 3"""}
    members = SimpleNamespace(value=lambda match: {"{CRing}": "12", "{CRing.m_State}": "8"}[match.group(0)])
    d = SimpleNamespace(functions=[], config={"outside": [log]}, members=members, outside_types=lambda *_: {"log": {"void (ptr, ptr)"}})
    component = {"id": "ring", "macros": {"state": "$1 + {CRing.m_State}"}, "outside_use": [use]}

    [row] = udp_model.ContractWriter(d, component).outside()

    assert row["lean"] == (
        "returns; requires (terminated(arg1) ∨ arg1 = null) ∧ (readable(arg2, 12)); "
        "ensures (unchanged(variable(files), 8)) ∧ (u32(arg2 + 8) < 3); changes arg2 + 8, 4 if u32(arg2 + 8) = 1")


def test_a_component_names_the_memory_that_a_call_changes_although_no_argument_leads_there(udp_model):
    log = {"symbol": "log", "statement": "A line can be sent.", "why": "", "refs": [], "by_contract": True, "lean": "returns",
           "unnamed": "The text cannot say what that changes."}
    named = {"symbol": "log", "statement": "LINES says what.", "refs": [], "lean": "changes elsewhere", "limits": ["LINES"]}
    lines = {"id": "LINES", "kind": "library_behavior", "statement": "", "why": "", "elsewhere": [
        {"of": ["CRing::Run"], "runs": ["CRing::Add"], "keeps": ["COUNT"], "lean": "changes {count:this_}, 4"}]}
    functions = [SimpleNamespace(row=SimpleNamespace(qualified_name=f"CRing::{name}"), id=f"{name}-id", modeled=False)
                 for name in ("Add", "Run")]
    d = SimpleNamespace(functions=[], config={"outside": [log]}, members=SimpleNamespace(value=lambda _: "8"),
                        outside_types=lambda *_: {"log": {"void (ptr)"}}, externals=lambda f: set())

    def writer(use):
        made = udp_model.ContractWriter(d, {"id": "ring", "macros": {"count": "$1 + {CRing.m_Count}"}, "outside_use": [use],
                                            "assumption": [lines]})
        made.functions = functions
        return made

    [row] = writer(named).outside()
    assert (row["statement"], row["lean"], row["limits"]) == (
        "A line can be sent. LINES says what.", "returns; changes elsewhere", ["LINES"])
    [plain] = writer({"symbol": "log", "statement": "Nothing is read.", "refs": []}).outside()
    assert (plain["statement"], plain["limits"]) == (
        "A line can be sent. The text cannot say what that changes. Nothing is read.", [])
    assert writer(named).elsewhere(lines) == [
        {"function_ids": ["Run-id"], "lean_expr": "changes this_ + 8, 4", "keeps": ["COUNT"], "runs": ["Add-id"]}]
    with pytest.raises(SystemExit, match=r"LINES names functions that ring does not have: \['CRing::Gone'\]"):
        writer(named).elsewhere({**lines, "elsewhere": [{"of": ["CRing::Run", "CRing::Gone"], "lean": "changes nothing"}]})


def test_a_component_cannot_reach_a_function_whose_code_only_this_tool_leaves_out(udp_model):
    row = {"symbol": "connect", "statement": "It opens a socket.", "why": "", "refs": []}

    def reaching(row, *names):
        d = SimpleNamespace(functions=[], config={"outside": [row]}, members=SimpleNamespace(value=str),
                            outside_types=lambda *_: {name: {"ptr (ptr)"} for name in names})
        return [item["lean"] for item in udp_model.ContractWriter(d, {"id": "ring", "macros": {}}).outside()]

    assert reaching(row) == []
    assert reaching({**row, "lean": "returns"}, "connect") == ["returns"]
    assert reaching({**row, "ends": True}, "connect") == [None]
    with pytest.raises(SystemExit, match="ring reaches connect. .* has no `lean`"):
        reaching(row, "connect")


def test_an_assumption_can_be_pinned_to_a_library_function_that_the_build_does_not_compile(udp_model):
    d = SimpleNamespace(functions=[], graph=SimpleNamespace(rows={"log": None}),
                        origins=SimpleNamespace(outside={"/": SimpleNamespace(sha256="a" * 64)}))
    writer = udp_model.ContractWriter(d, {"id": "ring", "macros": {}})

    assert writer.describes({"id": "BROKEN-PIPE", "pins": ["library:sendto"]}) == [
        {"kind": "library", "subject": "sendto", "sha256": "a" * 64}]


def test_a_function_that_a_pointer_can_hold_counts_as_called(udp_model, monkeypatch):
    run = SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name="CRing::Run", key="run"),
                          parameters=[("this_", "Ptr", SimpleNamespace(name="", attrs={}))], code=SimpleNamespace(params=[]))
    hook, log = ("unit", "hook"), {"symbol": "log", "statement": "It only prints.", "why": "", "refs": [], "lean": "returns"}
    d = SimpleNamespace(
        functions=[run], boundary=["log"], config={"outside": [log]}, members=SimpleNamespace(value=str),
        externals=lambda f: set(), open_calls=lambda key: {"log"} if key == hook else set(),
        outside_calls=lambda key: {"log": {"void (ptr)"}} if key == "hook()" else {},
        graph=SimpleNamespace(rows={key: SimpleNamespace(callees=()) for key in ("run", "hook()")}),
        library=SimpleNamespace(targets={"hook": SimpleNamespace(definitions=[hook])}),
        program=SimpleNamespace(keys={hook: "hook()"}, by_key={"run": ("unit", "run"), "hook()": hook},
                                project=SimpleNamespace(statics=None, units={"unit": SimpleNamespace(module=None)})))
    d.outside_types = lambda *keys: udp_model.Description.outside_types(d, *keys)
    monkeypatch.setattr(udp_model.callbacks, "problem", lambda _, name: "" if name == "hook" else "no such function")

    def writer(text):
        need = {"id": "hook", "of": "CRing::Run", "text": "", "lean": text, "assumption": "HOOK"}
        return udp_model.ContractWriter(d, {"id": "ring", "macros": {}, "require": [need], "assumption": [
            {"id": "HOOK", "kind": "caller_obligation"}]})

    text = 'ptr(this_) = null ∨ is_function(ptr(this_), "hook")'
    assert [row["lean_expr"] for row in writer(text).preconditions(run)] == [text]
    assert [row["id"] for row in writer(text).outside()] == ["external:log"]
    assert list(writer("ptr(this_) = null").outside()) == []
    with pytest.raises(SystemExit, match="ring, .*other.*no such function"):
        list(writer(text.replace("hook", "other")).outside())
    d.config["outside"] = []
    with pytest.raises(SystemExit, match="no assumption describes.*log"):
        list(writer(text).outside())


def test_a_fact_is_said_in_the_words_of_a_function_that_makes_it_true(udp_model, monkeypatch):
    pointer = SimpleNamespace(name="", attrs={})
    functions = [SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name=name, key=name), role="internal",
                                 parameters=[(item, "Ptr", pointer) for item in names], returns=returns)
                 for name, names, returns in (("CRing::First", ["this_"], "Ptr"), ("CRing::~CRing", ["this_"], "Unit"),
                                              ("CMaker::Fill", ["this_", "pMemory"], "BitVec 32"),
                                              ("CMaker::Make", ["this_"], "Ptr"))]
    monkeypatch.setattr(udp_model, "contract_function", lambda row, role: SimpleNamespace(function_id=row.key))
    writer = udp_model.ContractWriter(SimpleNamespace(functions=functions, members=SimpleNamespace(value=str)),
                                      {"id": "ring", "macros": {}})
    fact = {"id": "ROOM", "state": ["CRing.m_Size"], "established": ["CMaker::Fill", "CMaker::Make"]}
    fill, make = ["CMaker::Fill", "1 ≤ u32(pMemory)"], ["CMaker::Make", "result = null ∨ 1 ≤ u32(result)"]

    kept = writer.keepers({**fact, "wordings": [fill, make]})

    assert kept["classes"] == ["CRing"] and kept["established_by"] == ["CMaker::Fill", "CMaker::Make"]
    assert kept["wordings"] == [{"function_id": name, "lean_expr": text} for name, text in (fill, make)]
    with pytest.raises(SystemExit, match="neither make nor keep it: .*CRing::~CRing"):
        writer.keepers({**fact, "wordings": [["CRing::~CRing", "1 ≤ u32(this_)"]]})
    with pytest.raises(SystemExit, match="ROOM in the words of CRing::First: "):
        writer.keepers({**fact, "wordings": [["CRing::First", "1 ≤ u32(result)"]]})


def test_a_function_that_does_not_receive_the_object_of_a_fact_names_it_and_who_keeps_it_apart(udp_model, monkeypatch):
    pointer = SimpleNamespace(name="", attrs={})
    functions = [SimpleNamespace(component="ring", row=SimpleNamespace(qualified_name=name, key=name), role="internal",
                                 parameters=[(item, "Ptr", pointer)], returns="Unit")
                 for name, item in (("CRing::Send", "this_"), ("CRing::Open", "pFile"))]
    monkeypatch.setattr(udp_model, "contract_function", lambda row, role: SimpleNamespace(function_id=row.key))
    fact = {"id": "LOG-APART", "kind": "data_invariant", "state": ["CRing::ms_pLog"], "classes": [], "starts_by": "NEW-RING",
            "lean": "different_objects(this_, ptr(variable(log)))", "kept": ["CRing::Send", "CRing::Open"],
            "wordings": [["CRing::Open", "different_objects(ring, ptr(variable(log)))", "ring", "NEW-LOG"]]}
    duty = {"id": "NEW-LOG", "kind": "caller_obligation", "guarantor": "caller", "lean": "different_objects(ring, pFile)"}
    writer = udp_model.ContractWriter(SimpleNamespace(functions=functions, members=SimpleNamespace(value=str), graph=None),
                                      {"id": "ring", "macros": {}, "assumption": [fact, duty]})

    assert writer.keepers(fact)["wordings"] == [
        {"function_id": "CRing::Open", "lean_expr": fact["wordings"][0][1], "object": "ring", "apart_by": "NEW-LOG"}]
    assert (writer.formal_text("LOG-APART", fact), writer.formal_text("NEW-LOG", duty)) == (fact["lean"], duty["lean"])
    with pytest.raises(SystemExit, match="NEW-LOG supports no precondition, so the pin direct_callers has to name a function"):
        writer.describes({**duty, "pins": ["direct_callers"]})


def test_a_fact_about_a_variable_lists_every_function_that_could_change_it(udp_model):
    functions = [SimpleNamespace(id=name, row=SimpleNamespace(key=name)) for name in ("open", "send", "start")]
    calls = {"open": ("report",), "send": ("report",), "start": ("open",)}  # the model does not have `report`, which logs
    d = SimpleNamespace(functions=[], members=SimpleNamespace(value=str),
                        writers=SimpleNamespace(of_symbol=lambda _: [SimpleNamespace(key="open")]))
    writer = udp_model.ContractWriter(d, {"id": "ring", "macros": {}})
    writer.functions = d.functions = functions

    def check(text, *listed, variables=("log",), worded=None, named=()):
        keepers = SimpleNamespace(established_by=(), kept_by=listed, ended_by=(), wording=lambda key: worded)
        writer.check_variables(
            SimpleNamespace(functions=[SimpleNamespace(function_id="send", preconditions=[
                SimpleNamespace(precondition_id="file", lean_expr=text)])],
                assumptions=[SimpleNamespace(assumption_id="LOG", lean_expr=text, keepers=keepers)]),
            SimpleNamespace(functions=[SimpleNamespace(function_id=f.id, modeled=True, callees=calls[f.id], variables=[
                SimpleNamespace(name=name) for name in variables]) for f in functions],
                named_variables=[SimpleNamespace(name=name) for name in named]))

    place = "ptr(variable(log)) = null ∨ different_objects(ptr(this_ + 8), ptr(variable(log)))"
    memory = "ptr(variable(log)) = null ∨ writable(ptr(variable(log)), 216)"
    check(place, "open", "start")
    check(memory, "open", "send", "start")
    with pytest.raises(SystemExit, match=r"LOG does not say what these functions do to it: \['start'\]"):
        check(place, "open", "send")
    with pytest.raises(SystemExit, match=r"LOG does not say what these functions do to it: \['send'\]"):
        check(memory, "open", "start")
    with pytest.raises(SystemExit, match=r"file: neither the model of send nor the manifest has \['log'\]"):
        check(place, "open", "start", variables=(), worded="this_ = null")
    check(place, "open", "start", variables=(), named=("log",))
    with pytest.raises(SystemExit, match=r"LOG: neither the model of open nor the manifest has \['size'\]"):
        check(place, "open", "start", worded="u32(variable(size)) = 1")


def test_contracts_that_share_a_fact_state_it_alike_and_name_each_other(udp_model, monkeypatch):
    pointer = SimpleNamespace(name="", attrs={})
    functions = [SimpleNamespace(component=component, row=SimpleNamespace(qualified_name=name, key=name), role="internal",
                                 parameters=[(item, "Ptr", pointer) for item in names], returns="Unit")
                 for component, name, names in (("ring", "CRing<int>::Init", ["this_"]), ("ring", "CRing<int>::Clear", ["this_"]),
                                                ("list", "CList::Take", ["this_", "pRing"]), ("open", "COpen::Fill", ["this_"]))]
    monkeypatch.setattr(udp_model, "contract_function", lambda row, role: SimpleNamespace(function_id=row.key))
    fact = {"id": "ROOM", "statement": "The ring has room.", "why": "", "state": ["CRing.m_Size"], "lean": "1 ≤ u32(this_)",
            "needs": ["PLACE"]}
    take = {"id": "ROOM", "kept": ["CList::Take"], "wordings": [["CList::.*", "1 ≤ u32(pRing)"]], "starts_by": "NEW-RING"}
    duty = {"id": "NEW-RING", "kind": "caller_obligation", "guarantor": "caller", "statement": "It starts with room.", "why": ""}

    def document(**more):
        return {"fact": [fact], "component": [
            {"id": "ring", "title": "", "macros": {}, "assumption": [{"id": "ROOM", "established": ["CRing::Init"], **more}]},
            {"id": "list", "title": "", "macros": {}, "assumption": [take, duty]},
            {"id": "open", "macros": {}, "assumption": [{"id": "ROOM", "kept": ["COpen::Fill"]}]}]}

    shared = document()
    udp_model.share_facts(shared)
    d = SimpleNamespace(functions=functions, members=SimpleNamespace(value=str), writers=SimpleNamespace(of=lambda _: []))
    describes = udp_model.ContractWriter.describes
    monkeypatch.setattr(udp_model.ContractWriter, "outside", lambda self: ())
    monkeypatch.setattr(udp_model.ContractWriter, "describes", lambda self, item: [])
    (ring,), (part, start) = (udp_model.ContractWriter(d, item).assumptions() for item in shared["component"][:2])

    same = ("assumption_id", "kind", "statement", "guarantor", "lean_expr")
    assert [ring[key] for key in same] == [part[key] for key in same] and ring["lean_expr"] == "1 ≤ u32(this_)"
    assert ring["keepers"] == {
        "classes": ["CRing<int>"], "established_by": ["CRing<int>::Init"], "kept_by": ["CRing<int>::Clear"], "ended_by": [],
        "wordings": [], "contracts": ["ddnet-udp.list"], "needs": ["PLACE"]}
    assert part["keepers"] == {
        "classes": ["CRing<int>"], "established_by": [], "kept_by": ["CList::Take"], "ended_by": [],
        "wordings": [{"function_id": "CList::Take", "lean_expr": "1 ≤ u32(pRing)"}], "contracts": ["ddnet-udp.ring"],
        "starts_by": "NEW-RING", "needs": ["PLACE"]}
    assert (start["formal_role"], start["lean_expr"]) == ("ambient", None)
    writer = udp_model.ContractWriter(SimpleNamespace(**vars(d), graph=None), shared["component"][1])
    with pytest.raises(SystemExit, match="NEW-RING supports no precondition, so the pin direct_callers has to name a function"):
        describes(writer, {**duty, "pins": ["direct_callers"]})
    with pytest.raises(SystemExit, match=r"ring.toml changes the shared fact ROOM: \['lean'\]"):
        udp_model.share_facts(document(lean="2 ≤ u32(this_)"))


def test_a_shared_statement_about_the_system_needs_no_function_that_keeps_it(udp_model, monkeypatch):
    fact = {"id": "NO-PIPE", "kind": "library_behavior", "guarantor": "operating_system", "statement": "No pipe breaks.", "why": ""}
    document = {"fact": [fact], "component": [
        {"id": name, "title": "", "macros": {}, "assumption": [{"id": "NO-PIPE"}]} for name in ("ring", "list")]}
    udp_model.share_facts(document)
    monkeypatch.setattr(udp_model.ContractWriter, "outside", lambda self: ())
    monkeypatch.setattr(udp_model.ContractWriter, "describes", lambda self, item: [])
    d = SimpleNamespace(functions=[], members=SimpleNamespace(value=str))
    (ring,), (other,) = (udp_model.ContractWriter(d, item).assumptions() for item in document["component"])
    assert ring == other
    assert (ring["kind"], ring["guarantor"], ring["formal_role"], ring["keepers"]) == (
        "library_behavior", "operating_system", "ambient", None)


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
def nested(saved_build):
    module = Module(NESTED)
    classes = {name: [(module, ref) for other, ref in saved_build.new_classes(module, set()) if other == name]
               for name in ("COuter", "CPart", "COther")}
    return SimpleNamespace(project=SimpleNamespace(units={"unit": SimpleNamespace(module=module)}), classes=classes)


def test_a_class_name_used_twice_needs_the_class_around_it(udp_model, nested):
    members = udp_model.Members(SimpleNamespace(program=nested))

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
                        program=SimpleNamespace(by_key={"f": ("unit", "f")}, project=nested.project)),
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
                        program=SimpleNamespace(by_key={"f": ("unit", "f")}, project=nested.project)),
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


#: ``CStore::CHolder`` has a pointer to a ``CSnap``.
STORE = """
%"class.CStore::CHolder" = type { ptr, i32 }
%class.CSnap = type { i32, i32 }
%class.CPart = type { i32, i32 }
%class.COwner = type { i32, i32, %class.CPart, i32 }

define void @setSize(ptr %h) !dbg !30 {
  %h.addr = alloca ptr, align 8
  store ptr %h, ptr %h.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %h.addr, metadata !31, metadata !DIExpression()), !dbg !32
  %0 = load ptr, ptr %h.addr, align 8
  %m = getelementptr inbounds %"class.CStore::CHolder", ptr %0, i32 0, i32 1
  store i32 1, ptr %m, align 8
  ret void
}

define void @fill(ptr %h, ptr %from) !dbg !33 {
  %h.addr = alloca ptr, align 8
  store ptr %h, ptr %h.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %h.addr, metadata !34, metadata !DIExpression()), !dbg !35
  %0 = load ptr, ptr %h.addr, align 8
  %m = getelementptr inbounds %"class.CStore::CHolder", ptr %0, i32 0, i32 0
  %1 = load ptr, ptr %m, align 8
  call void @llvm.memcpy.p0.p0.i64(ptr align 4 %1, ptr align 4 %from, i64 8, i1 false)
  ret void
}

define void @assign(ptr %o, ptr %from) !dbg !36 {
  %m = getelementptr inbounds %class.COwner, ptr %o, i32 0, i32 0
  call void @llvm.memcpy.p0.p0.i64(ptr align 4 %m, ptr align 4 %from, i64 16, i1 false)
  ret void
}

!1 = !DIFile(filename: "store.cpp", directory: "/src")
!2 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!10 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "CStore", file: !1, line: 1, size: 8, elements: !11)
!11 = !{}
!12 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "CHolder", scope: !10, file: !1, line: 2, size: 128, elements: !13, identifier: "_ZTSN6CStore7CHolderE")
!13 = !{!14, !15}
!14 = !DIDerivedType(tag: DW_TAG_member, name: "m_pSnap", scope: !12, file: !1, line: 3, baseType: !16, size: 64)
!15 = !DIDerivedType(tag: DW_TAG_member, name: "m_Size", scope: !12, file: !1, line: 4, baseType: !2, size: 32, offset: 64)
!16 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !17, size: 64)
!17 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "CSnap", file: !1, line: 5, size: 64, elements: !18)
!18 = !{!19}
!19 = !DIDerivedType(tag: DW_TAG_member, name: "m_Items", scope: !17, file: !1, line: 6, baseType: !2, size: 32, offset: 32)
!20 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !12, size: 64)
!21 = !DISubroutineType(types: !22)
!22 = !{null, !20}
!30 = distinct !DISubprogram(name: "setSize", file: !1, line: 20, type: !21)
!31 = !DILocalVariable(name: "h", arg: 1, scope: !30, file: !1, line: 20, type: !20)
!32 = !DILocation(line: 20, scope: !30)
!33 = distinct !DISubprogram(name: "fill", file: !1, line: 25)
!34 = !DILocalVariable(name: "h", arg: 1, scope: !33, file: !1, line: 25, type: !20)
!35 = !DILocation(line: 25, scope: !33)
!36 = distinct !DISubprogram(name: "assign", file: !1, line: 30)
!40 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "CPart", file: !1, line: 12, size: 64, elements: !41)
!41 = !{!42}
!42 = !DIDerivedType(tag: DW_TAG_member, name: "m_Value", scope: !40, file: !1, line: 13, baseType: !2, size: 32, offset: 32)
!43 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "COwner", file: !1, line: 14, size: 160, elements: !44)
!44 = !{!45, !46, !47}
!45 = !DIDerivedType(tag: DW_TAG_member, name: "m_Count", scope: !43, file: !1, line: 15, baseType: !2, size: 32, offset: 32)
!46 = !DIDerivedType(tag: DW_TAG_member, name: "m_Part", scope: !43, file: !1, line: 16, baseType: !40, size: 64, offset: 64)
!47 = !DIDerivedType(tag: DW_TAG_member, name: "m_Last", scope: !43, file: !1, line: 17, baseType: !2, size: 32, offset: 128)
"""


USER = """
@count = internal global i32 0
@_ZN6CStore7ms_FileE = global ptr null
@_ZN6CStore8ms_File2E = global ptr null

declare void @fill(ptr, ptr)

define internal void @helper(ptr %h) {
  store i32 1, ptr @count, align 4
  call void @fill(ptr %h, ptr null)
  ret void
}

define void @use(ptr %h) {
  call void @helper(ptr %h)
  ret void
}

define void @open(ptr %f) {
  store ptr %f, ptr @_ZN6CStore7ms_FileE, align 8
  ret void
}

define void @send() {
  %f = load ptr, ptr @_ZN6CStore7ms_FileE, align 8
  call void @fill(ptr %f, ptr null)
  ret void
}

define void @lend() {
  call void @fill(ptr @_ZN6CStore7ms_FileE, ptr null)
  ret void
}
"""


@pytest.fixture
def build(tmp_path):
    """The capture of two files, one of which calls the other."""
    units = {}
    for name, text in (("store.cpp", STORE), ("user.cpp", USER)):
        path, text = tmp_path / f"{name}.ll", "; \u00fc takes two bytes\n" + text
        path.write_text(text)
        units[name] = CapturedUnit(name, ("clang", "-c", name), "/src", sha256(text.encode()).hexdigest(), path)
    (tmp_path / "capture.json").write_text("first")
    return Capture(tmp_path, {"clang": "18"}, units)


def test_a_saved_build_says_the_same_as_the_generator_without_reading_the_files_again(saved_build, build, tmp_path, monkeypatch):
    plain = Program(build, Project(boundary=["fill"]))

    def view(program):
        return ({key: (body.internal, body.start, body.build, body.definition, sorted(body.targets))
                 for key, body in program.bodies.items()}, program.keys, program.by_key,
                {key: program.interface(key) for key in program.bodies},
                {(path, name): program.places[path].of(name) for path, name in program.bodies})

    first = saved_build.load_build(tmp_path, build, ["fill"])
    assert view(first) == view(plain) and any(view(plain)[-2].values())
    monkeypatch.setattr(saved_build, "captured", lambda path, digest: pytest.fail(f"read {path}"))
    monkeypatch.setattr(saved_build, "measure", lambda capture: pytest.fail("measured again"))
    again = saved_build.load_build(tmp_path, build, ["fill"])
    assert view(again) == view(plain)
    assert again.touched == first.touched


def test_one_function_is_read_without_the_rest_of_its_file(saved_build, build, tmp_path, monkeypatch):
    def lines(program):
        return {(path, name): list(rows) for path, unit in program.digests.items() for name, rows in unit.m.defines.items()}

    saved = saved_build.load_build(tmp_path, build, ["fill"])
    monkeypatch.setattr(saved_build, "whole", lambda path, digest: pytest.fail(f"read all of {path}"))
    assert lines(saved) == lines(Program(build, Project(boundary=["fill"])))

    unit = build.units["user.cpp"]
    unit.ir_path.write_text(unit.text().replace("@use", "@off"))
    saved_build.check.cache_clear()
    saved_build.part.cache_clear()
    with pytest.raises(SystemExit, match="user.cpp.ll is not the file that was captured"):
        lines(saved_build.load_build(tmp_path, build, ["fill"]))


def test_what_was_saved_is_used_only_for_the_capture_it_belongs_to(saved_build, build, tmp_path):
    saved_build.load_build(tmp_path, build, [])
    unit, text = build.units["user.cpp"], USER.replace("@use", "@renamed")
    unit.ir_path.write_text(text)
    saved_build.whole.cache_clear()

    with pytest.raises(SystemExit, match="user.cpp.ll is not the file that was captured"):
        list(saved_build.load_build(tmp_path, build, []).project.units["user.cpp"].module.meta)

    build.units["user.cpp"] = replace(unit, ir_sha256=sha256(text.encode()).hexdigest())
    (tmp_path / "capture.json").write_text("second")
    assert "renamed" in saved_build.load_build(tmp_path, build, []).by_key


@pytest.fixture
def writers(udp_model, build, tmp_path, saved_build):
    program = saved_build.load_build(tmp_path, build, [])
    rows = {name: SimpleNamespace(key=name, qualified_name=name, source_path="store.cpp", start_line=line)
            for name, line in (("setSize", 20), ("fill", 25), ("assign", 30), ("open", 40), ("send", 45), ("lend", 50))}
    d = SimpleNamespace(program=program, graph=SimpleNamespace(rows=rows))
    d.members = udp_model.Members(d)
    return udp_model.Writers(d)


@pytest.mark.parametrize(("member", "expected"), [
    ("CHolder.m_Size", "setSize"),  # the IR calls the class "CStore::CHolder"
    ("CSnap.m_Items", "fill"),  # through the pointer in the holder
    ("COwner.m_Count", "assign"),  # one copy of 16 bytes that starts at the member before
    ("CPart.m_Value", "assign"),  # the same copy, inside a member that is an object
])
def test_a_writer_is_found_however_it_reaches_the_member(writers, member, expected):
    assert [row.key for row in writers.of([member])] == [expected]


def test_a_writer_of_a_static_member_stores_to_it_or_passes_its_address_on(writers):
    assert [row.key for row in writers.of(["CStore::ms_File"])] == ["open", "lend"]
    with pytest.raises(SystemExit, match="no function writes CStore::ms_File2"):
        writers.of(["CStore::ms_File", "CStore::ms_File2"])


@pytest.mark.parametrize(("written", "other"), [
    ("CHolder.m_Size", "CHolder.m_pSnap"),
    ("COwner.m_Count", "COwner.m_Last"),  # the copy ends just before it
])
def test_a_member_that_nothing_writes_is_an_error_even_next_to_a_written_one(writers, written, other):
    with pytest.raises(SystemExit, match=f"no function writes {other}"):
        writers.of([written, other])


NINJA = """
build CMakeFiles/shared.dir/src/shared/net.cpp.o: CXX_COMPILER__shared_unscanned_ /src/src/shared/net.cpp
build Server: CXX_EXECUTABLE_LINKER__server_Release CMakeFiles/server.dir/src/server/main.cpp.o CMakeFiles/shared.dir/src/shared/net.cpp.o libs/x.a | /usr/lib/libz.so
build tool: CXX_EXECUTABLE_LINKER__tool_Release CMakeFiles/tool.dir/src/tools/tool.cpp.o CMakeFiles/shared.dir/src/shared/net.cpp.o
"""


def code(calls: dict[tuple[str, str], list[tuple[str, str]]], held: dict[str, list[tuple[str, str]]]) -> SimpleNamespace:
    """A compiled program: what each function calls, and the functions whose address a file's globals hold."""
    return SimpleNamespace(
        bodies={key: SimpleNamespace(targets=targets) for key, targets in calls.items()},
        keys={key: "main@" + key[0] if key[1] == "main" else key[1] for key in calls},
        digests={unit: SimpleNamespace(global_addresses=[symbol for _, symbol in held.get(unit, [])]) for unit, _ in calls},
        resolve=lambda unit, symbol: [key for key in held[unit] if key[1] == symbol])


def test_each_program_runs_only_what_its_own_files_reach(udp_model):
    main, net, tool = "src/server/main.cpp", "src/shared/net.cpp", "src/tools/tool.cpp"
    program = code({(main, "main"): [(net, "Send")], (tool, "main"): [(net, "Receive")], (main, "OnEvent"): [],
                    (net, "Send"): [], (net, "Receive"): [(main, "OnEvent"), (tool, "Print")], (net, "Unused"): [],
                    (tool, "Print"): []}, {main: [(main, "OnEvent")]})

    server, other = udp_model.executables(program, udp_model.linked_units(NINJA))

    assert (server.name, server.main_path, server.reached) == ("Server", main, {f"main@{main}", "Send", "OnEvent"})
    assert (other.name, other.main_path, other.reached) == ("tool", tool, {f"main@{tool}", "Receive", "Print"})
    assert server.contains == {f"main@{main}", "OnEvent", "Send", "Receive", "Unused"}


def test_a_linked_file_that_was_not_compiled_stops_the_tool(udp_model):
    program = code({("src/server/main.cpp", "main"): []}, {})

    with pytest.raises(SystemExit, match="not compiled here.*src/shared/net.cpp"):
        udp_model.executables(program, {"Server": frozenset({"src/server/main.cpp", "src/shared/net.cpp"})})


@pytest.mark.parametrize(("checked", "expected"), [
    ({}, [("DDNet-Server", True, None), ("uuid", False, ["Send"])]),
    ({"every_program": True}, [("DDNet-Server", True, None), ("uuid", True, ["Send"])]),
], ids=["server-only", "every-program"])
def test_a_contract_covers_other_programs_only_when_its_component_says_so(udp_model, checked, expected):
    functions = [SimpleNamespace(component="part", id=name, parameters=(), row=SimpleNamespace(key=name)) for name in ("Send", "Receive")]
    programs = [udp_model.Executable("DDNet-Server", "main.cpp", frozenset({"Send", "Receive"}), frozenset()),
                udp_model.Executable("stun", "stun.cpp", frozenset({"Other"}), frozenset()),
                udp_model.Executable("uuid", "uuid.cpp", frozenset({"Send"}), frozenset())]
    writer = udp_model.ContractWriter(SimpleNamespace(functions=functions, executables=programs),
                                      {"id": "part", "macros": {}, **checked})

    assert [(row["program_id"], row["callers_checked"], row["function_ids"]) for row in writer.programs()] == expected


@pytest.mark.parametrize("place, right", [
    ("src/a.cpp:1-3", True), ("src/a.cpp:3", True), ("https://example.org/page.html", True),
    ("src/a.cpp:2-4", False), ("src/a.cpp:3-2", False), ("src/b.cpp:1", False)])
def test_a_reference_to_lines_that_the_source_does_not_have_stops_the_tool(udp_model, tmp_path, place, right):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.cpp").write_text("one\ntwo\nthree\n")
    contract = SimpleNamespace(contract_id="c", assumptions=(SimpleNamespace(assumption_id="A", source_refs=(place,)),))
    if right:
        udp_model.check_places(contract, tmp_path)
    else:
        with pytest.raises(SystemExit, match=re.escape(f"A: {place}")):
            udp_model.check_places(contract, tmp_path)
