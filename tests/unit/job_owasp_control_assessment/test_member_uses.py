"""Where the source uses the member that a function releases."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import member_uses, missing_source, whole_source
from tests.unit.job_owasp_control_assessment import test_queued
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
    entry, = found({"more.cpp": "void Table::Drop() {\n    if (pRows != nullptr) {\n        delete[] pRows;\n    }\n}\n"})
    assert entry["name"] == "Table::pRows" and entry["access"] == "private" and entry["all_uses"] is False
    assert entry["plain_uses"] == 1 and (entry["path"], entry["lines"]) == ("table.h", [9, 9])
    assert entry["text"].split("\n") == [
        "table.h:1: class Table : public Base {", "table.h:9: Row* pRows;",
        "[constructors and assignments that the class writes out]",
        "table.h:3: explicit Table(int size) : pRows(new Row[size]) {}",
        "table.h:7: Table(const Table&) = delete;", "table.h:8: Table& operator=(const Table&) = delete;",
        "[other releases of the member]", "more.cpp:3: delete[] pRows;",
        "[other uses, which can set the member or keep its value]",
        "table.cpp:7: if (pRows) pRows->Clear();", "table.cpp:8: ASSERT(pRows, \"no rows\");",
        "table.h:3: explicit Table(int size) : pRows(new Row[size]) {}",
        "table.h:5: reads a field or an element, which can again point into it", NOT_LOOKED_FOR]


BARE = HEADER.replace(" : pRows(new Row[size]) {}", ";").replace("return pRows->size;", "return 1;")
ONLY_RELEASED = "Table::~Table() {\n    delete[] pRows;\n}\n"


NOT_LOOKED_FOR = ("[not looked for: copies of a whole object, which have the pointer too, by its bytes, by a structured binding or by "
                  "a constructor or assignment of the compiler]")
NO_OTHER = "[no other use that can set the member or keep its value was found outside the asked function]"
NOT_DELETED = "[the class itself does not delete both its copy constructor and its copy assignment]"
PASTED = "[a macro can put this name together with `##`, and such a use is not found]"


def used_in(code):
    entry, = found({"more.cpp": f"void Table::Tell(Table& t, int i) {{\n    {code}\n}}\n"}, ONLY_RELEASED, header=BARE, lines=(1, 3))
    return entry


@pytest.mark.parametrize("code", [
    "return pRows;", "pRows = p;", "Register(this->pRows);", "Register(&pRows->first);", "return &pRows;", "other.pRows = pRows;",
    "m_rows(t.pRows) {", "if (Keep(pRows)) {", "if (Register(pRows) != 0) return;", "if ((g_rows = pRows)) {",
    "bool ok = Cache(pRows) && ready;", "g_rows =\n        pRows;", "Register(i,\n        pRows);", "for (Row* p = pRows; p != end; ++p) {",
    "Row copy = *pRows;", "Row* p = pRows + 1;", "pRows->Keep();", "pRows[i].Keep(this);", "auto keep = [pRows] { Use(); };", "g_rows = i ? pRows : 0;",
    "ASSERT(pRows);", "if (i) return pRows;", "g_rows = &pRows[i];", "g_first = pRows->first;", "g_first = pRows[i];", "Use(pRows->first);",
    "pRows->first = pRows;", "pRows[Keep(pRows)] = 0;", "std::swap(pRows, t.pRows);", "MyFree(pRows);", "unique.reset(pRows);", "Free<Row>(pRows);"])
def test_every_use_that_is_not_surely_harmless_is_shown_with_its_place(code):
    entry = used_in(code)
    assert entry["all_uses"] is False and entry["plain_uses"] == 0
    line = next(number for number, text in enumerate(code.split("\n"), 2) if "pRows" in text)
    assert f"more.cpp:{line}: " in entry["text"] and ("&pRows" not in code or code in entry["text"])


@pytest.mark.parametrize("code", [
    "if (pRows == nullptr) return;", "if (nullptr != t.pRows) return;", "if (pRows) return;", "if (!pRows) return;", "bool ok = pRows && ready;",
    "while (i && pRows) Next();", "pRows->size = 0;", "pRows[i].size += 4;", "if (pRows->size == 0) return;", "if (i) pRows[i] = 0;"])
def test_uses_that_keep_nothing_are_only_counted(code):
    entry = used_in(code)
    assert entry["plain_uses"] == 1 and "more.cpp" not in entry["text"] and NO_OTHER in entry["text"].split("\n")


@pytest.mark.parametrize("code", ["delete pRows;", "delete[] this->pRows;", "std::free(pRows);"])
def test_another_release_is_shown_but_gives_nothing_away(code):
    entry = used_in(code)
    assert f"more.cpp:2: {code}" in entry["text"].split("\n") and NO_OTHER in entry["text"].split("\n")


def test_a_macro_that_uses_the_member_is_shown():
    entry, = found({"keep.h": "#define KEEP(t) \\\n    g_rows = (t)->pRows\nclass Table;\n"}, ONLY_RELEASED, header=BARE, lines=(1, 3))
    assert entry["all_uses"] is False and "keep.h:1: " in entry["text"]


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
    assert entry["all_uses"] is False and ("files_with_the_name_but_not_the_class" in entry or "more" in entry["text"]
                                           or "[not searched: " in entry["text"])


@pytest.mark.parametrize("header, more", [
    ("struct Table { ~Table(); Row* pRows; };\n", ""), (BARE, "Table* Copy(Table& t) { return new Table(t); }"),
    (BARE, "void Table::Keep() { memcpy(&g_copy, this, sizeof(*this)); }"), (BARE, "void Tell(Table& t) { auto& [r] = t; g = r; }"),
    (BARE, "")], ids=["compiler-copy", "new", "bytes", "binding", "nothing-found"])
def test_a_copy_of_the_whole_object_is_never_ruled_out(header, more):
    entry, = found({"more.cpp": f"{more}\n"}, ONLY_RELEASED, header=header, lines=(1, 3))
    text = entry["text"].split("\n")
    assert entry["all_uses"] is False and text[-1] == NOT_LOOKED_FOR
    assert (NOT_DELETED in text) is (header != BARE)


@pytest.mark.parametrize("copies, deleted", [
    ("Table(const Table&) = delete; Table& operator=(const Table&) = delete;", True),
    ("Table(Table const& t) = delete; void operator = (Table const& t) = delete;", True), ("Table(const Table&) = delete;", False),
    ("Table(Table&&) = delete; Table& operator=(Table&&) = delete;", False), ("Table(const Table&) = default; void operator=(const Table&) = delete;", False),
    ("struct Row { Table(const Table&) = delete; void operator=(const Table&) = delete; };", False)])
def test_only_deleted_copies_of_the_class_itself_count(copies, deleted):
    entry, = found(header=f"struct Table {{\n    {copies}\n    ~Table();\n    Row* pRows;\n}};\n", release=ONLY_RELEASED, lines=(1, 3))
    assert (NOT_DELETED not in entry["text"]) is deleted


@pytest.mark.parametrize("macro, pasted", [
    ("#define P(t) g = (t).p##Rows", True), ("#define P(t, x) g = (t).p##x", True), ("#define P(t, a, b) g = (t).a##b", True),
    ("#define P(t, x) g = (t).p##x##Rows", True), ("#define P(t, x) g = (t).m_##x", False), ("#define P(x) g = q##x##s", False)])
def test_a_macro_that_can_put_the_name_together_is_said(macro, pasted):
    entry, = found({"more.cpp": f"{macro}\nint p, Rows;\n"}, ONLY_RELEASED, header=BARE, lines=(1, 3))
    assert (PASTED in entry["text"].split("\n")) is pasted


def test_a_use_on_the_line_of_the_declaration_is_given():
    line = "Row* pRows; Row* Get() { return pRows; }"
    entry, = found(header=f"struct Table {{\n    ~Table();\n    {line}\n}};\n", release=ONLY_RELEASED, lines=(1, 3))
    assert f"table.h:3: {line}" in entry["text"].split("[other uses, which can set the member or keep its value]")[1].split("\n")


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
    assert found(release="Table::~Table() {\n    Row* local = Make();\n    delete pRows->next;\n    free(local);\n}\n", lines=(1, 5)) == []
    entry, = found(header=HEADER.replace("~Table();", "void Drop() { free(pRows); }"), name="Drop", path="table.h", lines=(4, 4))
    assert entry["name"] == "Table::pRows"  # The class is around the function.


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


def test_a_member_with_two_declarations_is_given_with_both():
    twice = HEADER.replace("    Row* pRows;\n", "#ifdef SMALL\n    Row* pRows;\n#else\n    BigRow* pRows;\n#endif\n")
    entry, = found(header=twice)
    assert entry["all_uses"] is False and entry["text"].split("\n")[1:] == ["table.h:10:     Row* pRows;", "table.h:12:     BigRow* pRows;"]


def test_a_name_that_is_on_the_line_before_its_class_is_no_error():
    entry, = asked({"b.h": "extern Row* p; struct B { ~B(); Row* p; };\n", "b.cpp": "B::~B() {\n    delete p;\n}\n"}, "b.cpp", "B::~B", (1, 3),
                   "memory release", "The other owners of `p` are not shown.")
    assert (entry["name"], entry["path"], entry["lines"], entry["access"]) == ("B::p", "b.h", [1, 1], "public")


def test_the_class_is_the_one_of_the_declaration_also_if_another_is_on_the_line():
    one = "struct A { A(const A&) = delete; void operator=(const A&) = delete; Row* p; };"
    for header in (f"{one} struct B {{ ~B(); Row* p; }};\n", f"{one} class B {{\n    ~B(); Row* p; }};\n"):
        entry, = found(header=header, release="B::~B() {\n    delete p;\n}\n", name="B::~B", lines=(1, 3))
        assert "[the class writes out no constructor and no assignment]" in entry["text"]
        assert entry["access"] == ("private" if "class B" in header else "public")


@pytest.mark.parametrize("header", [
    "struct B {\n    ~B();\n    union { Row* p; int n; };\n};\n", "struct B {\n    ~B();\n    struct { Row* p; };\n};\n",
    "template <class T> struct B {\n    ~B();\n    T* p;\n};\n", "struct B {\n    ~B();\n    Row* p;\n", "struct B : Gone {\n    ~B();\n};\n",
    "struct B {\n    ~B();\n    Row (*p)[4];\n};\n"], ids=["union", "struct", "template", "unclosed", "unknown-base", "form"])
@pytest.mark.parametrize("name", ["B::~B", "B<T>::~B"])
def test_a_member_that_can_not_be_read_is_a_named_gap(header, name):
    entry, = found(header=header, release="B::~B() {\n    delete p;\n}\n", name=name, lines=(1, 3))
    assert entry["name"] == "B::p" and entry["all_uses"] is False and "`p` was not found" in entry["text"]


@pytest.mark.parametrize("header, name, body", [
    ("struct B {\n    ~B();\n};\nextern Row* p;\n", "B::~B", "delete p;"), ("namespace B {\nextern Row* p;\n}\n", "B::Drop", "delete p;"),
    ("template <class T> struct B {\n    ~B();\n};\n", "B::~B", "Row* p = Make(); delete p;")], ids=["global", "namespace", "local"])
def test_what_is_no_member_gives_nothing(header, name, body):
    assert found(header=header, release=f"void {name}() {{\n    {body}\n}}\n", name=name, lines=(1, 3)) == []
