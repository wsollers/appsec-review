"""Which lines of a file hold nothing but functions, when the compiled code only says where each one starts and ends."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_lean_statement_check.function_lines import FunctionLines, function_lines


def rest(text: str, *places: tuple[int, int]) -> list[int]:
    """The lines that do not belong to functions alone."""
    own = function_lines(text, places).own
    return [number for number in range(1, text.count("\n") + 1) if number not in own]


@pytest.mark.parametrize("head", [
    "int f()", "static inline const char *f(int n)", "int C::f() const noexcept", "C::C(int n) : size(n), all{1, 2}", "C::~C()",
    "template <class T, int N> auto a::C<T>::f(T one) -> int", "API(int) f(void)", "bool operator==(const C &one)",
    "[[nodiscard]] int f(int (*done)(int))", "extern \"C\" int f()"])
def test_a_function_on_its_own_lines(head: str) -> None:
    assert rest(f"int x;\n{head} {{ return 1; }}\nint y;\n", (2, 2)) == [1, 3]
    assert rest(f"int x;\n{head}\n{{\n  if (a) {{ b = {{1}}; }}\n}}\nint y;\n", (2, 5)) == [1, 6]


def test_the_first_and_last_line_of_anything_unclear_stay() -> None:
    assert rest("int x;\nT f(T one) requires (sizeof(one) > two)\n{\nreturn 1;\n}\nint y;\n", (2, 5)) == [1, 2, 5, 6]


@pytest.mark.parametrize(("line", "shown"), [
    ("int f() { return 1; }", False), ("int f() { return 1; } // 9", False), ("int f() { return 1; } int g() { return 2; }", False),
    ("int f() { return 1; } int size = 9;", True), ("int size = 9; int f() { return 1; }", True),
    ("struct C { int size = 9; C() {} };", True), ("{9, [](int n) { return n; }},", True),
    ("int f(int size = 9) { return size; }", True), ("int f(int (&all)[9]) { return 1; }", True),
    ("auto f = [] { return 9; };", True), ("int f { 9 };", True)])
def test_a_function_on_one_line(line: str, shown: bool) -> None:
    assert (2 in rest(f"int x;\n{line}\nint y;\n", (2, 2))) is shown


def test_the_first_and_last_line_of_a_lambda_in_a_table_stay() -> None:
    text = "Row rows[] = {\n{4, [](int n) {\nreturn n;\n}, 5},\n{6, nullptr}};\n"
    assert rest(text, (2, 4)) == [1, 2, 4, 5]


def test_a_constructor_ends_with_its_body() -> None:
    """The compiler gives it the line of the last member that it initializes, further down in the class."""
    text = "struct C {\nC()\n{\nrun();\n}\nint size = 9;\nint get() { return size; }\nint last = 8;\n};\n"
    assert rest(text, (2, 8), (7, 7)) == [1, 6, 8, 9]
    assert rest(text, (2, 8)) == [1, 6, 7, 8, 9]


def test_a_macro_in_a_function_stays() -> None:
    assert rest("int f()\n{\n#define SIZE 9 \\\n  + 1\nreturn SIZE;\n}\n", (1, 6)) == [3, 4]


@pytest.mark.parametrize("text", ["#define OPEN {\nint f() OPEN\nreturn 1;\n}\nint size = 9;\n}\n",
                                  "int f()\n#ifdef A\n{ if (a) {\n#else\n{\n#endif\nreturn 1;\n}\n}\nint size = 9;\n"])
def test_nothing_is_lost_if_the_brackets_do_not_match(text: str) -> None:
    lines = text.split("\n")
    first = next(number for number, line in enumerate(lines, 1) if line.startswith("int f()"))
    assert lines.index("int size = 9;") + 1 in rest(text, (first, first + 2))


def test_only_a_function_that_shares_no_line_is_whole() -> None:
    text = "int f() {\nreturn 1;\n}\nint g() { return 2; } int size;\n"
    assert function_lines(text, [(1, 3), (4, 4)]) == FunctionLines(frozenset({1, 2, 3}), frozenset({1, 2, 3}))
    assert function_lines(text, []) == FunctionLines()
