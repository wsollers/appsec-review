"""The rules for std::string against libstdc++, one small function for each.

The generator has no body to translate for these members, so the comparison is the only check of the rules.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from appsec_review.lean.compare.judge import ANOTHER_ERROR, UNOBSERVED
from appsec_review.lean.compare.run import Comparison
from tests.integration.lean_compare.containers import comparer_for

UNIT = "strings.cpp"
SOURCE = (Path(__file__).with_name(UNIT)).read_text("utf-8")
#: Each function with its parameters.
FUNCTIONS = dict(re.findall(r"^(?!//)\w[\w ]* (\w+)\((.*?)\) \{", SOURCE, re.MULTILINE))
CASES = 40
#: No build confirms the model's error where C++ forbids a call and the library goes on: it throws for a
#: null text and does not look at the length here.
UNCHECKED = {"last", "at_index"}
#: The same holds for a text with a character that was never set, which the library copies as bytes. If such
#: a string also claims more characters than fit inside it, the address build stops at the library's own
#: check of that, and the model at the first of those characters. The inputs hold such a text now and then,
#: for every function.
UNSET_TEXTS = 4


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Comparison]:
    comparer = comparer_for(tmp_path_factory.mktemp("strings"), {UNIT: SOURCE})
    module = comparer.library.project.units[UNIT].module
    names = {}
    for symbol in module.defines:
        fn = module.function(symbol)
        info = module.di(fn.dbg) if fn and fn.dbg is not None else None
        if info and info["name"] in FUNCTIONS and "linkageName" in info and re.match(rf"_Z\d+{info['name']}", symbol):
            names[symbol] = info["name"]
    assert sorted(names.values()) == sorted(FUNCTIONS)
    found = comparer.compare(UNIT, list(names), count=CASES, seed=1, controls=4)
    return {names[r.key[1]]: r for r in found}


@pytest.mark.parametrize("name", FUNCTIONS)
def test_a_rule_agrees_with_the_library(results: dict[str, Comparison], name: str) -> None:
    r = results[name]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert set(r.inconclusive) <= {UNOBSERVED["libPrecondition"], ANOTHER_ERROR}
    if "const char *" not in FUNCTIONS[name] and name not in UNCHECKED:
        assert sum(r.inconclusive.values()) <= UNSET_TEXTS
    assert r.values > 0
    assert r.agreed + sum(r.inconclusive.values()) == CASES
