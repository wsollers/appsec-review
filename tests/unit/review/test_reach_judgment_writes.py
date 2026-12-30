"""Which mentions of a variable are plain reads. Everything else counts as code that may change it, also forms nobody thought of."""
from __future__ import annotations

from itertools import product
import time

import pytest

from appsec_review.review.reach_judgment_code import Code
from appsec_review.review.reach_judgment_writes import constant, handed_on, only_reads, types_of

NUMBER, TEXT, OBJECT, POINTER = "static int g;", "static char g[4];", "static CState g;", "static CState *g;"
KINDS = (NUMBER, TEXT, OBJECT, "")                              # "": how it is declared isn't known


def found(line, declared=OBJECT, head="int run(CPacket *packet)"):
    """What the lines of a function do with ``g`` that isn't a plain read of it."""
    lines = [declared, head, "{", *line.split("\n"), "}"]
    code = Code(lines)
    types = types_of("g", code, [1]).types
    return [one for number in range(4, len(lines)) for one in handed_on("g", code, number, types, (2, len(lines)))]


# -- everything that isn't clearly a read -----------------------------------------------------------------
@pytest.mark.parametrize("line", [
    # methods and calls through the object
    "g->Fill(packet);", "g.load(packet);", "g.count(packet);", "g.Fill<int>(packet);", "if(ok && g.Fill<int>(packet)) return;", "g(packet);",
    "if(!g(packet)) return;", "(g.*fn)(packet);", "(*callback)(g);", "table[2](g);", "g.size(packet)->Fill(g);",
    # functions with the name of a harmless one
    "swap(g, packet);", "size(g, packet);", "Foo<int>(g);", "INC(g);", "std::copy(first, last, std::begin(g));", "std::min(g, other) = 5;",
    "std::addressof(g);", "Read(std::ref(g));", "std::tie(g, other) = pair;", "fscanf(file, \"%d\", &g);", "read_into(ok ? g : other);",
    # an object that is built from it, or that keeps it
    "Reader r{g};", "Reader r(g);", "Args a{4, g};", "Args a = {\n\t4,\n\tg,\n};", "m_Out{g};", "new (&g) CState;", "Reader r(archive & g);",
    "auto run = [&r = g] { r.Fill(); };", "auto run = [&g] { };", "auto run = [g] { };",
    # another name for it
    "iov.iov_base = g;", "char *p; p = g;", "int &r = g;", "auto &r = g;", "auto *r = &g;", "for(auto &x : g) x = 1;", "const std::span<char> &s = g;",
    "const Writer &w = g;", "reinterpret_cast<char &>(g) = 3;", "throw g;",
    # operators that can be a function of the class
    "packet >> g;", "if(packet >> g && ok) return;", "packet >> g >> other;", "archive & g;", "stream << g;",
    # what the text doesn't show
    "Read(first,\n#ifdef SERVER\n\tg,\n#endif\n\tlast);", "Read(first," + "\n\tfirst," * 250 + "\n\tg);", 'asm("call fill" : "=r"(g));',
    "packet->Read<g>(first);"])
def test_what_is_not_clearly_a_read_may_change_the_variable(line):
    assert found(line)


WRAPPED = ("g", "(g)", "&g", "*&g", "ok ? g : other", "std::ref(g)", "std::move(g)", "static_cast<int &>(g)", "(int &)g")
GETS = ("Fill({});", "object->Fill(1, {});", "Fill<int>({});", "Reader r{{{}}};", "Reader r({});", "return Fill({});", "if(ok && Fill({})) return;",
        "auto &r = {};", "Reader{{{}}}.Run();", "FILL({});", "in >> ({});", "co_await Fill({});", "v.emplace_back({});", "p = new Reader({});",
        "Fill(\n\tfirst,\n\t{}\n);", "Fill(Reader({}));", "[&]{{ Fill({}); }}();", "ok && Fill({});", "again: Fill({});", "for(;; Fill({})) {{}}")


@pytest.mark.parametrize("declared", KINDS)
def test_whatever_gets_it_may_change_it_in_whatever_form(declared):
    assert [line for line in (gets.format(wrapped) for wrapped, gets in product(WRAPPED, GETS)) if not found(line, declared)] == []


@pytest.mark.parametrize("line", ["*g = CState();", "g->m_X = 3;", "g[0] = 3;", "g->Fill(packet);"])
def test_what_a_pointer_points_to_is_not_the_pointer(line):
    assert found(line, POINTER)


@pytest.mark.parametrize("line", ["if(g > 4) return;", "g = 4;"])
def test_a_reference_can_be_changed_through_what_it_refers_to(line):
    assert found(line, "static int &g = other;") and not found(line, NUMBER)


# -- the closed list of reads -----------------------------------------------------------------------------
@pytest.mark.parametrize(("declared", "line"), [
    *((NUMBER, line) for line in (
        "if(g > 4) return;", "if(!g) return;", "while(g && ok) next();", "int n = g;", "n = g + 1;", "n += g * 2;", "return g;", "rows[g] = 1;",
        "n = ok ? g : 0;", "g = 4;", "g++;", "--g;", "g += n;", "n = (int)g;", "n = static_cast<int>(g);", "switch(g) { default: break; }",
        "for(int n = 0; n < g; n++) next();", "n = sizeof(g);", "Read(g == 4);")),
    (TEXT, "if(g[0] == 0) return;"), (TEXT, "const char *p = g;"), (TEXT, "g[0] = 0;"),
    (OBJECT, "if(g.m_X > 3) return;"), (OBJECT, "g.m_X = 3;"), (OBJECT, "const CState &s = g;"),
    (POINTER, "if(g == nullptr) return;"), (POINTER, "g = new CState();"), (POINTER, "if(g) return;"),
    ("std::vector<int> g;", "g.push_back(3);"), ("std::vector<int> g;", "if(g.empty()) return;"), ("std::vector<int> g;", "n = g.size();"),
    ("std::vector<int> g;", "g.clear();"), ("std::atomic<int> g;", "n = g.load();"), ("std::atomic<int> g;", "g.store(4);")])
def test_a_plain_read_or_a_write_that_the_line_shows_is_none(declared, line):
    assert found(line, declared) == []


def test_a_method_only_reads_if_every_declaration_has_the_library_type():
    code = Code(["std::vector<int> g;", "CBox g;", "void run()", "{", "n = g.size();", "}"])
    assert not list(handed_on("g", code, 5, types_of("g", code, [1]).types))
    assert list(handed_on("g", code, 5, types_of("g", code, [1, 2]).types))


@pytest.mark.parametrize(("declared", "line"), [
    ("std::vector<int> *g;", "n = g.size();"), ("std::vector<int> g[4];", "n = g.size();"), ("std::vector<CBox> g;", "n = g[0].size();"),
    ("std::atomic<int> g;", "Fill(g.exchange(3));"), ("std::vector<int> g;", "g.push_back(3).Fill();"),
    ("std::string_view g;", "n = g.size();"), ("std::span<int> g;", "n = g.size();"), ("std::shared_ptr<int> g;", "g.reset();")])
def test_a_library_method_only_counts_on_the_variable_itself_and_a_changing_one_only_as_a_statement(declared, line):
    assert found(line, declared)


@pytest.mark.parametrize("other", ["static CBox g;", "static char *g;", "static char g[4];", "static char **g;", "static int g[2][2];"])
def test_what_it_stands_for_is_known_only_if_all_declarations_agree(other):
    code = Code([NUMBER, other, "void run()", "{", "last = g;", "}"])
    assert not list(handed_on("g", code, 5, types_of("g", code, [1]).types))
    assert list(handed_on("g", code, 5, types_of("g", code, [1, 2]).types))


@pytest.mark.parametrize("line", ["// Fill(&g);", 'Log("Fill(&g)");', "Fill(&other);"])
def test_what_does_not_mention_it_is_none(line):
    assert found(line) == []


def test_a_library_function_that_only_reads_is_told_apart():
    (one,) = found("strlen(g);", TEXT)
    assert (one.receiver, one.library) == ("strlen", True)
    (one,) = found("Fill(first, &g);")
    assert (one.receiver, one.argument, one.library) == ("Fill", 1, False)


# -- declarations -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("lines", "fixed"), [
    (["static const int g = 4;"], True), (["static constexpr int g = 4;"], True), (["const char *g;"], False), (["const char *const g = 0;"], False),
    (["extern const int g;", "const int g = 4;"], True), (["extern const int g;", "int g = 4;"], False), ([], False)])
def test_it_is_constant_only_if_every_declaration_says_so(lines, fixed):
    assert constant(types_of("g", Code(lines), range(1, len(lines) + 1)).types) == fixed


@pytest.mark.parametrize(("head", "argument", "reads"), [
    ("void Read(int size)", 0, True), ("void Read(int &size)", 0, False), ("void Read(int *size)", 0, False), ("void Read(const CSink *in)", 0, True),
    ("void Read(const Writer &in)", 0, False), ("void Read(const char **in)", 0, False), ("void Read(CSink in)", 0, False),
    ("void Read(int first,\n\tint &size)", 1, False), ("void Read(int first)", 1, False), ("void Read(...)", 0, False),
    ("int Read() const", -1, False), ("int Read()", -1, False), ("char *Read() const", -1, False), ("const char *Read() const", -1, False),
    ("READER", 0, False)])
def test_whether_a_function_can_change_what_it_gets(head, argument, reads):
    assert only_reads(head, "Read", argument) == reads


@pytest.mark.parametrize(("head", "reads"), [
    ("void Read(const CState &in)", True), ("void Read(CState const &in)", True), ("void Read(CState &in)", False),
    ("void Read(const Writer &in)", False)])                # a new ``Writer`` can be made from it and keep its address
def test_a_constant_reference_has_to_be_one_to_the_type_of_the_variable(head, reads):
    assert only_reads(head, "Read", 0, types_of("g", Code([OBJECT]), [1]).types) == reads


@pytest.mark.parametrize(("head", "handed"), [
    ("int run()", False), ("int &run()", True), ("auto run() -> int &", True), ("decltype(auto) run()", True), ("RESULT(int) run()", True)])
def test_a_function_that_returns_it_can_return_a_reference(head, handed):
    assert bool(found("next();\nreturn g;", NUMBER, head)) == handed


@pytest.mark.parametrize("text", ["a, " * 60_000, "a<" * 90_000, "(" * 180_000, "(()" * 60_000, "(a)" * 60_000, "x " * 90_000, "[1" * 90_000])
def test_a_very_long_line_is_read_quickly(text):
    line = f"Read({text}&size);"
    started = time.perf_counter()
    code = Code([line])
    list(handed_on("size", code, 1))
    types_of("size", code, [1])
    only_reads(line, "Read", 0)
    assert time.perf_counter() - started < 2
