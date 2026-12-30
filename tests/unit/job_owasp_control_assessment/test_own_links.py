"""Cited code belongs to the asked function when the text of the whole source leaves no other choice."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import own_links, subject_selection
from tests.unit.job_owasp_control_assessment.test_whole_source import whole

HEAD = """#include "base.h"
class Store : public Base {
public:
    void Save(const char *text);
    int Room() const;
    virtual int Limit() const;
    void Start();
    int Twice(int size);
    int Twice(long size);
private:
    char m_text[8];
};
"""
BODY = """#include "store.h"
void Store::Save(const char *text) {
    if (Room() > Limit() && Twice(1) && other->Used() && text::Count(text)) {
        memcpy(m_text, text, 8);
    }
}
int Store::Room() const {
    return Rest();
}
int Store::Rest() const {
    return 8;
}
int Store::Limit() const {
    return 8;
}
int Store::Twice(int size) {
    return size;
}
int Store::Twice(long size) {
    return size;
}
void Store::Start() {
    auto Room = pick;
    use(Room());
    Save("");
}
int Other::Used() const {
    return 1;
}
namespace text {
int Count(const char *of) {
    return 1;
}
}
"""
FILES = {"src/base.h": "class Base {\npublic:\n    void Open();\n};\n", "src/store.cpp": BODY,
         "src/store.h": HEAD.replace("    int Room() const;\n", "    int Room() const;\n    int Rest() const;\n")}


def record(files, path, name):
    subjects = subject_selection.parse_subjects(files[path], language=subject_selection.subject_language(path))
    subject = next(item for item in subjects if item.name == name)
    lines = [subject.first, subject.last]
    return {"category": "source", "excerpt": "\n".join(files[path].splitlines()[lines[0] - 1:lines[1]]),
            "source_subject": {"name": subject.name, "kind": subject.kind, "language": "c-cpp", "complete": True},
            "reference": {"source_identity": path, "locator": {"path": path, "lines": lines}}}


def linked(files, asked, cited, *through, path="src/store.cpp", source=None):
    items = [record(files, "src/store.cpp", name) for name in through]
    return own_links.binding(source or whole(files), record(files, "src/store.cpp", asked), record(files, path, cited), items)


def test_a_method_belongs_to_its_own_class_and_to_what_it_calls_there():
    assert linked(FILES, "Store::Save", "Store", path="src/store.h")["kind"] == "declaration"
    direct = linked(FILES, "Store::Save", "Store::Room")
    assert direct["kind"] == "callee" and "through" not in direct
    assert linked(FILES, "Store::Save", "Count")["kind"] == "callee"


def test_a_way_over_other_code_needs_that_code_cited():
    assert linked(FILES, "Store::Save", "Store::Rest") is None
    assert linked(FILES, "Store::Save", "Store::Rest", "Store::Room")["through"] == ["Store::Room"]


@pytest.mark.parametrize("asked, cited", [
    ("Store::Save", "Store::Limit"),  # virtual
    ("Store::Save", "Store::Twice"),  # two of the name
    ("Store::Save", "Other::Used"),  # through an object
    ("Store::Start", "Store::Room"),  # a variable has the name
    ("Store::Room", "Store::Save"),  # the other way round
])
def test_a_call_that_can_mean_another_function_links_nothing(asked, cited):
    assert linked(FILES, asked, cited) is None


@pytest.mark.parametrize("path, old, new", [
    ("src/base.h", "void Open();", "virtual int Room() const;"),
    ("src/base.h", "class Base {", "class Elsewhere {"),
    ("src/store.h", "class Store", "class Store : public Twin {};\nclass Store"),
], ids=["a base declares it", "the base is unknown", "two classes of the name"])
def test_a_method_that_a_derived_class_can_take_over_is_not_linked(path, old, new):
    assert linked(FILES, "Store::Save", "Store::Room") is not None
    assert linked({**FILES, path: FILES[path].replace(old, new)}, "Store::Save", "Store::Room") is None


def test_an_incomplete_search_or_a_foreign_class_links_nothing():
    files = {**FILES, "src/lost.cpp": "int Room;\n", "src/twin.h": "class Twin {\n    int x;\n};\n"}
    assert linked(files, "Store::Save", "Store::Room", source=whole(files, broken="src/lost.cpp")) is None
    assert linked(files, "Store::Save", "Twin", path="src/twin.h") is None
    assert own_links.binding(None, record(files, "src/store.cpp", "Store::Save"),
                             record(files, "src/store.cpp", "Store::Room"), []) is None
