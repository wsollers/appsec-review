"""Where the source uses the member that a function releases."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import member_uses, missing_source, named_code, side_context, whole_source
from appsec_review.owasp_workbench.assessment import accept_obligations
from appsec_review.owasp_workbench.evidence import component_evidence
from tests.unit.job_owasp_control_assessment import test_queued
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import SQL, package_for, proposal_for
from tests.unit.job_owasp_control_assessment.test_whole_source import whole

HEADER = """class Table : public Base {
public:
    explicit Table(int size) : pRows(new Row[size]) {}
    ~Table();
    int Size() const { return pRows->size; }
private:
    Table(const Table&) = delete;
    Table& operator=(const Table&) = delete;
    Row* pRows;
};
"""
RELEASE = """Table::~Table() {
    int* local = Make();
    delete local;
    delete[] pRows;
}
void Table::Clear() {
    if (pRows) pRows->Clear();
    ASSERT(pRows, "no rows");
}
"""


def found(files=(), release=RELEASE, *, name="Table::~Table", header=HEADER, path="table.cpp", lines=(1, 5), broken=None):
    source = whole({"table.h": header, "table.cpp": release, **dict(files)}, broken)
    return member_uses.entries(source, whole_source.Place(name, whole_source.FUNCTION, path, path, lines), hide=lambda text: text)


def test_the_declaration_the_copying_and_every_line_that_sets_the_member_are_given():
    entry, = found()
    assert entry["name"] == "Table::pRows" and entry["access"] == "private" and entry["all_uses"] is True
    assert entry["plain_uses"] == 3 and (entry["path"], entry["lines"]) == ("table.h", [9, 9])
    assert entry["text"].split("\n") == [
        "table.h:1: class Table : public Base {", "table.h:9: Row* pRows;",
        "[constructors and assignments that the class writes out]",
        "table.h:3: explicit Table(int size) : pRows(new Row[size]) {}",
        "table.h:7: Table(const Table&) = delete;", "table.h:8: Table& operator=(const Table&) = delete;",
        "[lines that set the member or give it away]",
        "table.h:3: explicit Table(int size) : pRows(new Row[size]) {}"]


@pytest.mark.parametrize("line", [
    "Row* Table::Rows() { return pRows; }", "void Table::Set(Row* p) { pRows = p; }", "void Table::Tell() { Register(this->pRows); }",
    "void Table::Tell() { Register(&pRows->first); }", "Row** Table::At() { return &pRows; }", "void Table::Tell() { other.pRows = pRows; }"],
    ids=["returned", "set", "passed", "part-of-it", "address", "copied"])
def test_what_gives_the_pointer_away_is_shown(line):
    entry, = found({"more.cpp": line + "\n"})
    assert f"more.cpp:1: {line}" in entry["text"].split("\n") and entry["all_uses"]


def test_a_call_that_puts_a_pointer_into_a_member_is_shown():
    header = "struct List {\n    void Add(Item* p) { Items.push_back(p); }\n    int Count() { return Items.size(); }\n    Array<Item*> Items;\n};\n"
    entry, = found(header=header, release="List::~List() {\n    delete Items[0];\n}\n", name="List::~List", lines=(1, 3))
    assert "table.h:2: void Add(Item* p) { Items.push_back(p); }" in entry["text"] and entry["access"] == "public"
    assert "[the class writes out no constructor and no assignment]" in entry["text"]


@pytest.mark.parametrize("files, broken", [
    ({"derived.cpp": "void Special::Grow() { pRows = 0; }\n"}, None),
    ({"table.lua": "Table pRows\n"}, None),
    ({"broken.cpp": ""}, "broken.cpp"),
    ({"many.cpp": "void Table::Many() {\n" + "    pRows = Next();\n" * 41 + "}\n"}, None),
], ids=["class-not-named", "unparsed-language", "unreadable", "too-many-lines"])
def test_uses_that_are_not_shown_are_said_to_be_missing(files, broken):
    entry, = found(files, broken=broken)
    assert entry["all_uses"] is False


def test_constructors_and_members_that_are_left_out_are_named():
    many = "".join(f"    Table({'int, ' * number}int);\n" for number in range(13))
    entry, = found(header=HEADER.replace("    ~Table();\n", f"    ~Table();\n{many}"))
    assert entry["all_uses"] is False and "[4 more of them are not shown]" in entry["text"].split("\n")
    entry, = found()
    assert "not shown]" not in entry["text"]
    names = [f"pMore{number}" for number in range(4)]
    given = found(header=HEADER.replace("    Row* pRows;\n", "".join(f"    Row* {name};\n" for name in names)),
                  release="Table::~Table() {\n" + "".join(f"    delete {name};\n" for name in names) + "}\n", lines=(1, 6))
    assert len(given) == 3 and given[-1]["also_released_but_not_looked_for"] == ["pMore3"]


def test_only_members_that_the_function_releases_are_looked_for():
    assert found(release="Table::~Table() {\n    delete pRows->next;\n    free(local);\n}\n", lines=(1, 4)) == []
    entry, = found(header=HEADER.replace("~Table();", "void Drop() { free(pRows); }"), name="Drop", path="table.h", lines=(4, 4))
    assert entry["name"] == "Table::pRows"  # The class is around the function.


@pytest.mark.parametrize("complete, rationale, unsure", [
    (False, "The pointer has no other owner.", ["Table::pRows"]),
    (False, "pRows is only assigned in the constructor.", ["Table::pRows"]),
    (False, "Nobody else frees pRows.", ["Table::pRows"]),
    (False, "The object cannot be copied.", ["Table::pRows"]),
    (False, "pRows is set to null right after the release.", []),
    (True, "The pointer has no other owner.", []),
    (True, "The object cannot be copied.", []),
])
def test_a_rationale_can_not_say_no_other_owner_after_an_incomplete_search(complete, rationale, unsure):
    entry = {"kind": named_code.MEMBER_USES, "name": "Table::pRows", "all_uses": complete, "text": "x"}
    assert member_uses.rests_on([entry], ["Read from the text.", rationale]) == unsure
    assert member_uses.rests_on([{**entry, "text": side_context.NO_ROOM}], [rationale]) == []


def asked(files, path, name, lines, question, rationale):
    """What `missing_definitions` gives for an undecided answer about this function."""
    source = whole(files)
    record = {"evidence_id": "e", "source_subject": {"language": missing_source.C_CPP, "name": name},
              "reference": {"source_identity": path, "locator": {"path": path, "file_sha256": "s", "lines": list(lines)}}}
    package = {"row_id": "r", "component": {"component_id": "c"}, "evidence_references": [record],
               "proof_obligations": [{"obligation_id": "o", "evidence_ids": ["e"], "subject": {"name": f"{question} in {name}"}}]}
    answer = {"obligation_id": "o", "outcome": "cannot_verify", "evidence_requests": [], "limitations": [], "assumptions": [],
              "rationale": rationale}
    return missing_source.missing_definitions({"results": [{"row_id": "r", "obligations": [answer]}]}, [package], None,
                                              open_source=source.source, listed=[], whole=source)


@pytest.mark.parametrize("question, given", [("memory release", ["member_uses"]), ("copy sink", ["named_code"])])
def test_an_undecided_question_about_a_release_gets_the_uses_of_the_member(question, given):
    entries = asked({"table.h": HEADER, "table.cpp": RELEASE}, "table.cpp", "Table::~Table", (1, 5), question,
                    "The other owners of `pRows` are not shown.")
    assert [entry["kind"] for entry in entries] == given  # The declaration is not given twice.
    assert entries[0]["obligation_ids"] == ["o"] and entries[0]["asked"] == ["Table::~Table"]


@pytest.mark.parametrize("rationale, kinds", [("What the queued request does later is not shown.", ["queued_work"]),
                                              ("The size of the request is not shown.", [])])
def test_an_answer_that_speaks_of_later_work_gets_what_does_it(rationale, kinds):
    files = {"put.cpp": test_queued.PUTS, "request.h": test_queued.HEADER, "work.cpp": test_queued.WORK}
    assert [entry["kind"] for entry in asked(
        files, "put.cpp", "SellMessage::Execute", (1, 5), "remote request", rationale)] == kinds


@pytest.mark.parametrize("entry, rationale, outcome", [
    ({"kind": "member_uses", "name": "Table::pRows", "all_uses": False}, "The pointer has no other owner.", "cannot_verify"),
    ({"kind": "member_uses", "name": "Table::pRows", "all_uses": True}, "The pointer has no other owner.", "satisfied"),
    ({"kind": "queued_work", "name": "Worker::Run", "path": "work.cpp", "match": "possible"},
     "The queued handler checks the owner.", "cannot_verify"),
    ({"kind": "queued_work", "name": "Worker::Run", "path": "work.cpp", "match": "possible"},
     "Worker::Run refuses it.", "cannot_verify"),
    ({"kind": "queued_work", "name": "Worker::Run", "path": "work.cpp", "match": "possible"},
     "The owner is checked before the request is stored.", "satisfied"),
])
def test_a_pass_that_rests_on_an_uncertain_link_or_search_stays_undecided(accepted, settings, entry, rationale, outcome):
    boundary = accepted({"app.py": SQL})
    [item], _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    package = package_for(item)
    found = {"component_id": "api", "context": {**entry, "text": "x", "primary_evidence_ids": [item["evidence_id"]]}}
    [answer] = accept_obligations(package, proposal_for(package, item["reference"], rationale=rationale), boundary.resolver,
                                  looked_up=[found])
    assert answer["outcome"] == outcome
    assert any(gap.startswith(named_code.POSSIBLE_GAP) for gap in answer["gaps"]) == (outcome != "satisfied")


def test_a_member_with_two_declarations_is_not_given():
    other = HEADER.replace("table.h", "other.h")
    assert found({"other.h": other}) == []
    twice = HEADER.replace("    Row* pRows;\n", "#ifdef SMALL\n    Row* pRows;\n#else\n    BigRow* pRows;\n#endif\n")
    assert found(header=twice) == []
