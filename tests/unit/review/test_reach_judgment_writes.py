"""Where a list of the lines that name a variable doesn't show everything that may change it."""
from __future__ import annotations

import time

import pytest

from appsec_review.review.reach_judgment_writes import declares, handed_on, is_constant, is_pointer, line_shows, only_reads


def receivers(line, *, pointer=False, before=(), after=()):
    lines = [*before, line, *after]
    found = list(handed_on("size", lines, len(before) + 1, pointer=pointer))
    assert all(one.line == len(before) + 1 for one in found)
    return [(one.receiver, one.argument) for one in found]


@pytest.mark.parametrize(("line", "found"), [
    ("Read(&size);", ("Read", 0)), ("Read(in, &self->size);", ("Read", 1)), ("Read(in, size);", ("Read", 1)),
    ("Read((char *)&size, 4);", ("Read", 0)), ("Read(std::move(size));", ("Read", 0)), ("Reader reader(size);", ("Reader", 0)),
    ("(*callback)(size);", ("", 0)), ("size.assign(4);", ("assign", -1)), ("int *other = &size;", ("", -1)), ("int &other = size;", ("", -1)),
    ("auto &[first, second] = size;", ("", -1)), ("int &Size() { return size; }", ("", -1)), ("Read(size + 1);", ("Read", 0))])
def test_code_that_may_change_the_variable_is_named(line, found):
    assert receivers(line) == [found]


@pytest.mark.parametrize("line", [
    "size = 4;", "int other = size;", "if(size > 4)", "return size;", "memcpy(to, from, size);", "size.empty();", "Read(size == 4);", "int n = a & size;",
    "const int &other = size;", "// Read(&size);", 'Log("Read(&size)");', "resize(&other);", "sizeof(size);", "int Size() const { return size; }"])
def test_code_that_only_reads_it_is_not(line):
    assert receivers(line) == []


@pytest.mark.parametrize(("line", "found"), [
    ("void (*size)(void *);", []), ("\tunsigned int (* const size)(int first) = nullptr;", []), ("void (*size[4])(int);", []), ("int n = int(*size);", []),
    ("void (*other)(int size) = Read(&size);", [("Read", 0)]), ("Read(*size)(4);", [("Read", 0)]), ("Read((void (*)(int, char *))size);", [("Read", 0)]), ("Read((int (*)[4])&size);", [("Read", 0)])])
def test_the_declaration_of_a_pointer_to_a_function_is_not_a_call(line, found):
    assert [one for one in receivers(line) if one[0] != "other"] == found


def test_a_statement_is_followed_over_its_lines():
    assert receivers("\t&size,", before=("int n = 1;", "Read(first,"), after=("last);",)) == [("Read", 1)]
    assert receivers("size);", before=("Read(first);",)) == []


def test_the_value_of_a_pointer_can_be_copied_without_changing_the_pointer():
    assert receivers("CSink *other = size;") == [("", -1)] and receivers("CSink *other = size;", pointer=True) == []
    assert receivers("Read(&size);", pointer=True) == [("Read", 0)]


@pytest.mark.parametrize(("line", "declared", "pointer", "constant"), [
    ("static CSink *size;", True, True, False), ("int size[4];", True, False, False), ("CSink *size[4];", True, False, False),
    ("static constexpr int size = 4;", True, False, True), ("const char *size;", True, True, False), ("std::map<int, CSink> size;", True, False, False),
    ("return size;", False, False, False), ("size = 4;", False, False, False), ("Read(size);", False, False, False)])
def test_how_a_line_declares_a_variable(line, declared, pointer, constant):
    assert declares(line, "size") == declared
    if declared:
        assert (is_pointer(line, "size"), is_constant(line, "size")) == (pointer, constant)


@pytest.mark.parametrize(("head", "argument", "reads"), [
    ("void Read(int size)", 0, True), ("void Read(int &size)", 0, False), ("void Read(int *size)", 0, False), ("void Read(const CSink *in)", 0, True),
    ("void Read(CSink const &in)", 0, True), ("void Read(const char **in)", 0, False), ("void Read(CSink in)", 0, False), ("void Read(int first,\n\tint &size)", 1, False),
    ("void Read(int first)", 1, False), ("void Read(...)", 0, False), ("int Size() const", -1, True), ("int Size()", -1, False), ("READER", 0, False)])
def test_whether_a_function_can_change_what_it_gets(head, argument, reads):
    assert only_reads(head, argument) == reads


@pytest.mark.parametrize(("line", "shows"), [
    ("size.clear();", True), ("size.compare_exchange_strong(old, sink);", True), ("size.data();", False), ("size.begin();", False),
    ("size.emplace_back(4);", False), ("size.fill(4);", False), ("clear(size);", False), ("clear(&size);", False)])
def test_whether_the_line_with_a_standard_method_shows_what_it_does(line, shows):
    (one,) = handed_on("size", [line], 1)
    assert line_shows(one) == shows


@pytest.mark.parametrize("text", ["a, " * 60_000, "a<" * 90_000, "(" * 180_000, "(()" * 60_000, "(a)" * 60_000, "x " * 90_000, "[1" * 90_000])
def test_a_very_long_line_is_read_quickly(text):
    line = f"Read({text}&size);"
    started = time.perf_counter()
    found = list(handed_on("size", [line], 1))
    declares(line, "size")
    only_reads(line, 0)
    assert time.perf_counter() - started < 2 and len(found) <= 1
