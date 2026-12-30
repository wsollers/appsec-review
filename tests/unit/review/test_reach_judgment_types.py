"""Which types are plain: an object of one does nothing by itself, so only code that names it can change it."""
from __future__ import annotations

import pytest

from appsec_review.review.reach_judgment_code import Code, Tokens, declared, tokens
from appsec_review.review.reach_judgment_types import is_plain, is_standard_value

SELF = "class CSelf\n{\npublic:\n\tCSelf() { g_all.add(this); }\n};\n"


def plain(line: str, text: str = "", known: bool = True) -> bool:
    """Whether ``g_x`` in this line has a plain type, with ``text`` as the project's code."""
    code, own = Code(text.splitlines()), Tokens(tokens(line))
    found = declared(own, own.all.index("g_x"))
    return found is not None and is_plain(found[0], lambda name: [(code, number) for number, one in enumerate(code.lines, start=1) if name in tokens(one)] if known else None)


@pytest.mark.parametrize("line", [
    "int g_x;", "unsigned char g_x[4];", "std::size_t g_x;", "uint32_t g_x = 1;", "CSelf *g_x;", "const CSelf *const g_x = 0;", "enum EKind g_x;",
    "std::string g_x;", "std::vector<int> g_x;", "std::vector<std::pair<int, std::string>> g_x;", "std::map<std::string, int> g_x;",
    "std::array<int, SIZE> g_x;", "std::bitset<4> g_x;", "std::atomic<const CSelf *> g_x;", "std::optional<bool> g_x;"])
def test_a_number_a_pointer_and_a_value_of_the_standard_library_are_plain(line):
    assert plain(line, SELF)


@pytest.mark.parametrize("line", [
    "CSelf g_x;", "const CSelf g_x(1);", "CSelf g_x[4];", "CSelf &g_x = other();", "CUnknown g_x;", "auto g_x = make();", "cl::opt<bool> g_x;",
    "std::vector<CSelf> g_x;", "std::map<int, CSelf> g_x;", "std::array<CSelf, 4> g_x;", "std::pair<int, std::optional<CSelf>> g_x;",
    "std::string_view g_x;", "std::span<int> g_x;", "std::reference_wrapper<int> g_x;", "std::unique_ptr<int> g_x;", "std::shared_ptr<int> g_x;",
    "std::function<void()> g_x;", "std::vector<int>::iterator g_x;", "std::vector<std::string_view> g_x;", "std::thread g_x;", "std::mutex g_x;",
    "game::string g_x;", "string g_x;", "int &g_x = other();", "std::vector<int *> g_x;", "std::map<std::string, CSelf *> g_x;",
    "std::atomic<CSelf> g_x;", "std::vector<std::pair<int, char *>> g_x;", "std::array<CSelf *, 4> g_x;"])
def test_a_class_and_what_refers_to_something_else_are_not(line):
    assert not plain(line, SELF)


@pytest.mark.parametrize("text", [
    "struct CThing\n{\n\tint a, *b, c[4];\n\tunsigned d : 3, e : 5;\n\tconst char *f = nullptr;\n\tstd::map<int, int> g, h;\n\tint i{1};\n};\n",
    "struct CThing final { int a; };\n", "typedef struct\n{\n\tint a;\n} CThing;\n", "typedef struct CThing\n{\n\tint a;\n} CThing;\n",
    "typedef struct CTag { int a; } CThing, *CThingPtr;\n", "typedef unsigned int CThing;\n", "using CThing = std::vector<int>;\n",
    "typedef void (*CThing)(int);\n", "using CThing = void (*)(int);\n", "enum class CThing\n{\n\tA,\n};\n", "enum CThing { A };\n", "typedef enum { A } CThing;\n",
    "struct CPart { int a; };\nstruct CThing { CPart a; CPart b[4]; };\n", "struct CThing;\nstruct CThing { CThing *a; };\nclass CUser : public CThing { CThing a; };\n",
    "typedef struct CTag CThing;\nstruct CTag { int a; };\n", "struct CThing { int a; } g_first;\nCThing take(CThing in);\n", "struct CThing { };\n"])
def test_a_type_that_the_code_defines_is_plain_if_it_only_holds_plain_ones(text):
    assert plain("CThing g_x;", text + SELF)


@pytest.mark.parametrize("text", [
    "", "struct CThing;\n", "class CThing { int a; };\n", "union CThing { int a; CSelf b; };\n", "struct CThing : CSelf { int a; };\n",
    "struct CThing : public CSelf\n{\n};\n", "struct CThing { CThing(); int a; };\n", "struct CThing { int a; int Get() const; };\n",
    "struct CThing { mutable int a; };\n", "struct CThing { static int a; };\n", "struct CThing { int &a; };\n", "struct CThing { CSelf a; };\n",
    "struct CThing { int n; CSelf a{1}; };\n", "struct CThing { std::string_view a; };\n", "struct CThing { int a; union { int b; CSelf c; }; };\n",
    "struct CThing { struct { int a; } b; };\n", "struct CThing { MEMBERS };\n", "struct CThing { MEMBERS(int) };\n", "struct CThing { MEMBERS int a; };\n",
    "struct CThing\n{\n#ifdef A\n\tCSelf a;\n#endif\n\tint b;\n};\n", "struct CThing\n{\n#include \"members.inc\"\n};\n", "struct CThing\n{\n\tint a;\n",
    "struct CThing { int a; };\nnamespace other { class CThing : CSelf { }; }\n", "template<class T> struct CThing { int a; };\n",
    "typedef CSelf CThing;\n", "typedef CSelf CThing, *CThingPtr;\n", "using CThing = CSelf;\n", "using CThing = std::span<int>;\n", "using CThing =\n\tCSelf;\n",
    "typedef struct\n{\n\tCSelf a;\n} CThing;\n", "typedef struct CTag : CSelf { int a; } CThing;\n", "#define CThing CSelf\n", "struct CThing { int a; };\n#define CThing CSelf\n",
    "typedef CThing2 CThing;\ntypedef CThing CThing2;\n", "struct CThing { CThing a[1]; };\n", "struct CThing { int CSelf::*a; CSelf b; };\n",
    "using namespace CThing;\n", "typedef struct CTag CThing;\n", "struct EXPORT CThing { int a; };\n", "struct CThing { int a; CSelf b, c; };\n",
    "struct CThing { std::map<int, CSelf> a; };\n", "struct CThing { const CSelf a; };\n", "typedef decltype(make()) CThing;\n", "struct CThing { CSelf *a, b; };\n",
    "struct CThing { int a = g_all.add(this); };\n", "struct CThing { int a{add()}; };\n", "struct CThing { CThing *a = this; };\n",
    "struct CThing { int a = 1, *b = &g_y; };\n", "struct CThing { std::vector<int> a{add(1)}; };\n"])
def test_a_type_that_can_hold_or_do_more_is_not_plain(text):
    assert not plain("CThing g_x;", text + SELF)


@pytest.mark.parametrize("line", ["cl::CThing<bool> g_x;", "std::CThing g_x;", "std::CThing<int> g_x;"])
def test_a_template_or_a_type_of_the_library_is_not_the_projects_own_one(line):
    assert not plain(line, "struct CThing { int a; };\n")


def test_a_type_is_not_plain_when_not_all_lines_with_it_are_known():
    assert not plain("CThing g_x;", "struct CThing { int a; };\n", known=False)


@pytest.mark.parametrize("text", [
    "typedef CSelf *CThing;\n", "typedef struct CTag { int a; } CTag, *CThing;\n", "struct CThing { CSelf *a; };\n", "using CThing = void (*)(int);\n"])
def test_a_container_of_a_type_that_can_be_or_hold_a_pointer_is_not_plain(text):
    assert not plain("std::vector<CThing> g_x;", text + SELF)


def test_only_a_type_that_owns_its_value_is_a_standard_value():
    text = Tokens(tokens("std::string a; std::string_view b; game::string c;"))
    found = [declared(text, text.all.index(name)) for name in "abc"]
    assert [one is not None and is_standard_value(one[0]) for one in found] == [True, False, False]