"""What a search of the programs found in third-party code, and in jumps that no signal handler can reach."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.acceptance import check_determination
from appsec_review.lean.determination.component import ExternalAssumption, Program
from appsec_review.lean.determination.libraries import BundledLibrary, Package, ThirdPartyCode, UnusedName
from appsec_review.lean.determination.searching import NameUse, ProgramSearch, search_answers, search_sha256, why_not_met
from appsec_review.reporting.suite.lean_determination import LibraryCopy

from .examples import NO_HOOK, PATH, Target, claim, closed, freeze, refuted, searching, sha
from .published import PNG, LibraryTarget
from .runs import Decided, make_run
from .test_decision_report import decisions, page, section

HOOK = "set_recv_hook"
OWN = NameUse(HOOK, "serve", PATH, 205, None)


def owned(version: str = "3.0", name: str = HOOK, file: str = "/usr/lib/libssl.so.3") -> NameUse:
    """A use in a library of the build image that one of its packages owns."""
    return NameUse(name, file, None, None, sha(file + version), Package("libssl3", version, f"pkg:deb/ubuntu/libssl3@{version}"))


def linked(version: str = "3.0", *names: str) -> ThirdPartyCode:
    return ThirdPartyCode(V.ThirdPartyKind.LINKED, "libssl3", version, "/usr/lib/libssl.so.3",
                          f"pkg:deb/ubuntu/libssl3@{version}", names or (HOOK,))


def in_copy(user: str = "png_read", line: int | None = 7, folder: str = PNG.path) -> NameUse:
    return NameUse(HOOK, user, f"{folder}/png.c", line, None)


COPY = ThirdPartyCode(V.ThirdPartyKind.BUNDLED, PNG.name, PNG.version, PNG.path, None, (HOOK,))
CHANGED = replace(PNG, changed=("png_write",))


def problems(*uses: NameUse, name: str = HOOK, bundled: tuple[BundledLibrary, ...] = (), missing: tuple[str, ...] = (),
             ) -> tuple[tuple[str, ...], tuple[ThirdPartyCode, ...]]:
    """What speaks against a condition that rules out ``name``, and the libraries that don't."""
    contract = replace(Target().contract, bundled=bundled, programs=(Program("server", PATH, True, None),))
    limit = without(name)
    searches = (ProgramSearch("server", PATH, (name,), uses, missing),)
    [answer] = search_answers(limit, contract, searches)
    assert why_not_met(limit, contract, searches) == answer.problems
    return answer.problems, answer.third_party


def without(name: str) -> ExternalAssumption:
    return replace(NO_HOOK, not_used=(UnusedName(name, ()),))


@pytest.mark.parametrize(("use", "bundled", "library"), [
    pytest.param(owned(), (), linked(), id="library-of-a-package"),
    pytest.param(replace(owned(), package=None), (), None, id="library-of-no-package"),
    pytest.param(in_copy(), (PNG,), COPY, id="unchanged-copy"),
    pytest.param(in_copy("png_table", None), (PNG,), COPY, id="variable-of-an-unchanged-copy"),
    pytest.param(in_copy(), (), None, id="copy-nobody-compared"),
    pytest.param(in_copy(folder="src/png"), (PNG,), None, id="another-folder"),
    pytest.param(in_copy(), (CHANGED,), COPY, id="unchanged-function-of-a-changed-copy"),
    pytest.param(in_copy("png_write"), (CHANGED,), None, id="changed-function"),
    pytest.param(in_copy("png_table", None), (CHANGED,), None, id="variable-of-a-changed-copy"),
    pytest.param(in_copy("png_read<int>"), (CHANGED,), None, id="name-that-is-not-in-the-list-as-written"),
])
def test_only_code_known_to_be_third_party_is_trusted(
        use: NameUse, bundled: tuple[BundledLibrary, ...], library: ThirdPartyCode | None) -> None:
    says, trusted = problems(use, bundled=bundled)
    assert (bool(says), trusted) == ((True, ()) if library is None else (False, (library,)))
    beside, trusted = problems(use, OWN, bundled=bundled)
    assert f"in program server, {HOOK} is used by serve in {PATH}:205" in beside, "the project's own use still counts"
    assert len(beside) == 1 + (library is None) and trusted == ((library,) if library else ())


def test_a_library_that_no_package_owns_says_so() -> None:
    [text], _ = problems(replace(owned(), package=None))
    assert text == (f"in program server, {HOOK} is used by the library /usr/lib/libssl.so.3, and no package of the "
                    "build image owns that file")


@pytest.mark.parametrize("name", ["_ZSt15set_new_handlerPFvvE", "register_printf_specifier", "fcloseall",
                                  "_ZNSt6locale6globalERKS_"])
def test_what_changes_the_projects_own_calls_counts_in_a_library_too(name: str) -> None:
    (text,), trusted = problems(owned(name=name), name=name)
    assert text == f"in program server, {name} is used by the library /usr/lib/libssl.so.3" and not trusted
    assert problems(replace(in_copy(), name=name), name=name, bundled=(PNG,)) == (
        (f"in program server, {name} is used by png_read in {PNG.path}/png.c:7",), ())


def test_a_library_does_not_make_an_incomplete_search_complete() -> None:
    says, trusted = problems(owned(), missing=("The program uses dlopen.",))
    assert says == ("program server could not be searched completely: The program uses dlopen.",) and trusted == (linked(),)


def test_only_a_jump_that_a_signal_handler_can_reach_counts() -> None:
    jump = NameUse("longjmp", "on_error", PATH, 53, None)
    assert problems(jump, name="longjmp") == ((f"in program server, longjmp is used by on_error in {PATH}:53",), ())
    assert problems(replace(jump, outside_handlers=True), name="longjmp") == ((), ())
    for wrong in (replace(OWN, outside_handlers=True), replace(owned(name="longjmp"), outside_handlers=True),
                  replace(OWN, package=owned().package)):
        with pytest.raises(ValueError, match="outside_handlers|must be a library"):
            NameUse.from_mapping(plain(wrong), "use")


def test_the_digest_follows_the_libraries_and_not_their_builds() -> None:
    contract = replace(Target().contract, programs=(Program("server", PATH, True, None),))

    def digest(*uses: NameUse) -> str | None:
        return search_sha256(without(HOOK), contract, (ProgramSearch("server", PATH, (HOOK,), uses, ()),))

    assert len({digest(), digest(owned()), digest(owned("3.1")), digest(OWN), digest(OWN, owned())}) == 5
    assert digest(owned()) == digest(replace(owned(), library_sha256=sha("built again")))


def refutation(*uses: tuple[str, tuple[NameUse, ...]], **settings: Any) -> tuple[Any, ...]:
    base = Target(**searching(*uses))
    target = LibraryTarget(**{name: getattr(base, name) for name in base.__dataclass_fields__}, **settings)
    row = claim(target)
    frozen = freeze(target, row)
    return target, row, frozen, closed(refuted(target, row, frozen))


def test_a_refutation_names_the_libraries_it_trusts() -> None:
    ssl, curl = owned(), owned("8", file="/usr/lib/libcurl.so.4")
    target, row, frozen, result = refutation(("server", (ssl, in_copy())), ("client", (curl, ssl)), bundled=(PNG,))
    state = target.checked(row, frozen)
    assert check_determination(result, row, frozen, state) == ()
    [use] = [item for item in result.assumptions if item.third_party]
    assert (use.assumption_id, use.support) == (NO_HOOK.assumption_id, V.AssumptionSupport.SEARCHED)
    assert use.third_party == (COPY, replace(linked("8"), path="/usr/lib/libcurl.so.4"), linked()), "each of them once"
    silent = replace(result, assumptions=tuple(replace(item, third_party=()) for item in result.assumptions))
    assert check_determination(silent, row, frozen, state), "a decision can't leave them out"


@pytest.mark.parametrize(("change", "says"), [
    ({"purl": None}, "needs purl exactly for a linked library"),
    ({"kind": "bundled"}, "needs purl exactly for a linked library"),
    ({"names": []}, "names"),
])
def test_a_library_in_a_decision_needs_its_names_and_its_origin(change: dict[str, Any], says: str) -> None:
    raw = plain(linked())
    assert ThirdPartyCode.from_mapping(raw, "row") == linked()
    with pytest.raises(ValueError, match=says):
        ThirdPartyCode.from_mapping({**raw, **change}, "row")


def test_the_report_names_them_with_the_condition_and_among_the_libraries() -> None:
    target, row, frozen, result = refutation(("server", (owned(), in_copy())), bundled=(PNG,))
    found = decisions(make_run(target, (row,), (Decided(target, (result,), (frozen,)),), ()))
    basis = section(page(found), "Refuted").split("**What it rests on**")[1].split("<details>")[0]
    line, = (text for text in basis.splitlines() if "`limit:libc/no-hook`" in text)
    assert ("Only third-party code does this, and it is assumed to work as documented: "
            f"png 1.6.2 (`{HOOK}`), libssl3 3.0 (`{HOOK}`).") in line
    assert {copy: count for copy, count in found.libraries.items() if copy != LibraryCopy()} == {
        LibraryCopy(PNG): 1, LibraryCopy(file="/usr/lib/libssl.so.3", package=owned().package): 1}
    table = section(page(found), "Libraries and third-party code")
    assert "libssl3 3.0" in table and "/usr/lib/libssl.so.3" in table
