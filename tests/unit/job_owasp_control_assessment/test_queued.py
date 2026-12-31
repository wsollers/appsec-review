"""What can handle a request that a function only puts away for later."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import named_code, queued, side_context, whole_source
from tests.unit.job_owasp_control_assessment.test_whole_source import whole

HEADER = """struct Request {
    enum class Kind { SELL_ITEM, BUY_ITEM, DROP_ITEM };
    Kind what;
    int id;
};
"""
PUTS = """void SellMessage::Execute(int id) {
    Request request{ Request::Kind::SELL_ITEM, id };
    if (state == Request::Kind::DROP_ITEM) return;
    Add(std::move(request));
}
"""
PUTS_ADD = "void SellMessage::Execute(int id) {\n    Add(id);\n}\n"
WORK = """void Worker::Run(Request& request) {
    int done = 0;
    switch (request.what) {
    case Request::Kind::SELL_ITEM:
    case Request::Kind::BUY_ITEM: {
        if (IsOwner(request.id)) Trade(request);
        break;
    }
    default:
        Refuse();
    }
}
"""
NAMES = """const char* NameOf(Request::Kind kind) {
    switch (kind) {
    case Request::Kind::SELL_ITEM: return "sell";
    }
}
"""
ALSO = """void Log::Note(Request& request) {
    switch (request.what) {
    case Request::Kind::SELL_ITEM: Count(request); break;
    }
}
"""


def found(files, text=PUTS, *, function="SellMessage::Execute", said="", asked=None, broken=None):
    source = whole({"put.cpp": PUTS, "request.h": HEADER, **files}, broken)
    codes = [(function, text)] if function in {"SellMessage::Execute", asked and asked.name} else [("SellMessage::Execute", PUTS_ADD), (function, text)]
    asked = asked or whole_source.Place("SellMessage::Execute", whole_source.FUNCTION, "put.cpp", "put.cpp", (1, 5))
    return queued.entries(source, codes, asked=asked, said=said, hide=lambda text: text)


def test_the_code_that_works_on_the_constant_is_given_as_only_possible():
    entry, = found({"work.cpp": WORK, "names.cpp": NAMES})
    assert entry["name"] == "Worker::Run" and entry["path"] == "work.cpp" and entry["lines"] == [4, 8]
    assert entry["constant"] == "Request::Kind::SELL_ITEM" and entry["match"] == "possible"
    assert side_context.is_possible(entry)
    assert "void Worker::Run(Request& request)" in entry["text"] and "IsOwner(request.id)" in entry["text"]
    assert "Refuse" not in entry["text"]
    assert entry["other_places"] == [{"path": "names.cpp", "line": 3, "name": "NameOf"}]


def test_the_handler_that_does_most_comes_first_and_an_unreadable_file_hides_none():
    entries = found({"also.cpp": ALSO, "broken.cpp": "", "work.cpp": WORK}, broken="broken.cpp")
    assert [entry["name"] for entry in entries] == ["Worker::Run", "Log::Note"]


PUSHES = "void Add(int id) {\n    Push(Request::Kind::SELL_ITEM, id);\n}"


@pytest.mark.parametrize("function, text, given", [
    ("Add", PUSHES, True),
    ("Add", "void Add(int id) {\n    request.what = Request::Kind::SELL_ITEM;\n}", True),
    ("Add", "void Add(int id) {\n    what = Request::Kind::SELL_ITEM;\n}", False),
    ("Add", "Kind Add(int id) {\n    return Request::Kind::SELL_ITEM;\n}", False),
    ("Deeper", PUSHES, False),
], ids=["handed-on", "put-into-an-object", "own-state", "returned", "not-called-here"])
def test_a_handler_found_through_a_called_function(function, text, given):
    entries = found({"work.cpp": WORK}, text, function=function)
    assert [(entry["through"], entry["match"]) for entry in entries] == ([("Add", "possible")] if given else [])


@pytest.mark.parametrize("files, text", [
    ({"names.cpp": NAMES}, PUTS),
    ({"work.cpp": WORK}, "void f() {\n    if (state == Request::Kind::SELL_ITEM) return;\n}"),
    ({"work.cpp": WORK}, "void f() {\n    // Add(Request::Kind::SELL_ITEM);\n}"),
    ({"work.cpp": WORK.replace("Request::Kind::SELL_ITEM", "Nowhere::UNKNOWN")}, "void f() {\n    Add(Nowhere::UNKNOWN);\n}"),
], ids=["only-named", "compared", "comment", "no-constant"])
def test_nothing_is_given_without_a_link(files, text):
    assert found(files, text) == []


def test_the_asked_function_is_no_handler_of_its_own_request():
    here = whole_source.Place("Worker::Run", whole_source.FUNCTION, "work.cpp", "work.cpp", (1, 12))
    assert found({"work.cpp": WORK}, "Add(Request::Kind::SELL_ITEM);", function=here.name, asked=here) == []


def test_a_function_or_object_that_is_handed_on_is_possible():
    files = {"task.cpp": "void Shop::Later(int id) {\n    Trade(id);\n}\n",
             "job.h": "class Base { virtual void Go(); };\nclass Job : public Base {\n    Job();\n    void Go() override {\n        Work();\n    }\n};\n"}
    entries = found(files, "Post(this, &Shop::Later);\nPost(new Job(id));\n")
    assert [(entry["linked_by"], entry["name"], entry["match"]) for entry in entries] == [
        ("address", "Shop::Later", "possible"), ("override", "Job::Go", "possible")]


def test_what_is_left_out_is_named():
    methods = "".join(f"    void Go{number}() override {{\n        Work();\n    }}\n" for number in range(3))
    tasks = {f"task{number}.cpp": f"void Shop::Later{number}(int id) {{\n    Trade(id);\n}}\n" for number in range(7)}
    given = found({"job.h": f"class Base {{}};\nclass Job : public Base {{\n{methods}}};\n"}, "Post(new Job(id));\n")
    assert [entry["name"] for entry in given] == ["Job::Go0", "Job::Go1"]
    assert given[-1]["not_shown"] == ["Job::Go2 at job.h:9"]
    given = found(tasks, "".join(f"Post(this, &Shop::Later{number});\n" for number in range(7)))
    assert [entry["name"] for entry in given] == [f"Shop::Later{number}" for number in range(4)]
    assert given[-1]["not_shown"] == [f"Shop::Later{number} at task{number}.cpp:1" for number in (4, 5, 6)]
    assert all("not_shown" not in entry for entry in found({"work.cpp": WORK}))


def rests_on(said, name="SellMessage::Sell", excerpt=PUTS, cited=(), work=WORK):
    entry, = found({"work.cpp": work})
    record = {"source_subject": {"name": name}, "excerpt": excerpt, "reference": {"locator": {"path": "src/put.cpp", "lines": [1, 5]}}}
    return queued.rests_on([entry], [said], cited=cited, asked=[record])


@pytest.mark.parametrize("said, held", [
    ("The queued handler checks the owner before it trades.", False),
    ("work.cpp:6 refuses any other owner.", False),
    ("IsOwner(request.id) is called before Trade.", False),
    ("Worker::Run compares the ids.", False),
    ("The game loop checks ownership when it executes the request.", False),
    ("Ownership is verified afterwards.", False),
    ("The owner is checked.", False),  # by whom?
    ("Any other owner is refused on the next tick.", False),
    ("Ownership is checked before the request is stored.", True),
    ("The function checks the owner itself.", True),
    ("Sell refuses a wrong id.", True),
    ("The id is a constant.", True),
])
def test_what_a_possible_handler_checks_carries_no_pass(said, held):
    assert (not rests_on(said)) == held
    entry, = found({"work.cpp": WORK})
    assert named_code.shown([entry]) == [entry]


@pytest.mark.parametrize("said, held", [
    ("Execute checks the owner.", True),
    ("SellMessage::Execute checks the owner.", True),
    ("The owner is checked in `Execute`.", True),
    ("Execute(id) loads the item and checks its owner and the permission.", True),
    ("Execute stores the request, and the server checks the owner.", False),
    ("Execute stores the request and ownership is checked.", False),
    ("Execute stores the request that the server checks.", False),
    ("Execute checks the id (the server checks the owner).", False),
    ("Execute checks the id when the server verifies the owner.", False),
    ("Execute verifies that the server checks the owner.", False),
    ("The owner is checked in Execute of the server.", False),
    ("The server checks the owner before it stores the item.", False),
    ("The function stores the request, and ownership is checked.", False),
    ("Execute checks the owner on the worker thread.", False),
    ("The owner is checked when they execute the request.", False),
    ("The owner is checked by SendTask::Execute.", False),
    ("The owner is checked by task.Execute().", False),
])
def test_the_name_of_the_asked_function_is_no_word_for_other_code(said, held):
    assert (not rests_on(said, "SellMessage::Execute")) == held


@pytest.mark.parametrize("name, said, held", [
    ("Queue::Next", "Next the owner is checked.", False),
    ("Queue::Next", "The owner is checked in `Next`.", True),
    ("Queue::process", "The process checks the owner.", False),
    ("Queue::process", "process() checks the owner.", True),
])
def test_a_name_that_is_also_a_word_has_to_be_written_as_code(name, said, held):
    assert (not rests_on(said, name, "")) == held


@pytest.mark.parametrize("work", [
    WORK.replace("Worker::Run", "Worker::Execute"), WORK.replace("Trade(request)", "request.task->Execute()")])
@pytest.mark.parametrize("said, held", [
    ("Execute checks the owner.", False),
    ("The id in Execute is a constant.", False),
    ("Worker::Execute checks the owner.", False),
    ("Execute (work.cpp:6) checks the owner.", False),
    ("Execute (put.cpp:9) checks the owner.", False),
    ("Execute (put.cpp:3) checks the owner.", True),
    ("SellMessage::Execute checks the owner.", True),
])
def test_a_name_that_the_possible_code_has_too_needs_its_class_or_line(work, said, held):
    assert (not rests_on(said, "SellMessage::Execute", work=work)) == held


@pytest.mark.parametrize("name, held", [("shop::Message::Execute", True), ("Message::Execute", False)])
def test_a_class_that_the_possible_code_has_too_needs_its_namespace(name, held):
    work = WORK.replace("Worker::Run", "work::Message::Execute")
    assert (not rests_on(f"{name} checks the owner.", "shop::Message::Execute", work=work)) == held


@pytest.mark.parametrize("name, held", [("Shop::HandleSale", True), ("Shop::Sell", False)])
def test_the_handler_that_is_the_asked_function_can_be_spoken_of(name, held):
    assert (not rests_on("The handler checks the amount before it queues the work.", name, "")) == held
    assert rests_on("The queued handler checks the amount.", name, "")


@pytest.mark.parametrize("path, lines, held", [("work.cpp", [6, 6], False), ("work.cpp", [10, 11], True), ("put.cpp", [6, 6], True)])
def test_a_citation_of_the_possible_handler_carries_no_pass(path, lines, held):
    assert (not rests_on("The id is a constant.", cited=[{"path": path, "lines": lines}])) == held
