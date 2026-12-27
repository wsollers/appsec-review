"""The evidence cap is shared between files, and excerpts of one file share one verified read."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate


def functions(count, *, sink="recv(s, b, 8, 0)"):
    return "".join(f"int f{n}(int s, char *b) {{\n  return {sink};\n}}\n" for n in range(count))


def lines(items):
    return [(item["reference"]["locator"]["path"], item["reference"]["locator"]["lines"][0]) for item in items]


def omitted(gaps):
    return [gap.partition("cap reached; ")[2] for gap in gaps if "evidence cap reached" in gap]


@pytest.mark.parametrize(("cap", "expected", "left_out"), [
    (2, [("a.c", 1), ("b.c", 1)], ["7 complete recognized subjects omitted"]),
    (6, [("a.c", 1), ("a.c", 4), ("a.c", 7), ("b.c", 1), ("b.c", 4), ("c.c", 1)],
     ["3 complete recognized subjects omitted"]),
    (9, [("a.c", n) for n in range(1, 17, 3)] + [("b.c", 1), ("b.c", 4), ("c.c", 1)], []),
])
def test_evidence_cap_is_shared_between_files_in_read_order(accepted, settings, cap, expected, left_out):
    boundary = accepted({"a.c": functions(6), "b.c": functions(2), "c.c": functions(1)},
                        languages=dict.fromkeys(("a.c", "b.c", "c.c"), "C/C++"))
    items, gaps = evidence.component_evidence(boundary.resolver, "api", boundary.files,
                                              replace(settings, max_evidence_per_component=cap))
    assert lines(items) == expected
    assert omitted(gaps) == left_out


def test_indexed_subject_goes_first_in_its_file_and_omitted_context_is_counted(accepted, settings):
    helper = "int wrap(int s, char *b) {\n  return f0(s, b);\n}\n"
    boundary = accepted({"a.c": functions(3) + helper, "b.c": functions(1)}, hints=(("a.c", 7, 9),),
                        languages=dict.fromkeys(("a.c", "b.c"), "C/C++"))
    items, gaps = evidence.component_evidence(boundary.resolver, "api", boundary.files,
                                              replace(settings, max_evidence_per_component=3))
    assert lines(items) == [("a.c", 7), ("a.c", 1), ("b.c", 1)]
    assert omitted(gaps) == ["1 complete recognized subjects omitted", "1 call-linked context functions omitted"]


def test_subjects_of_one_file_share_one_verified_read_and_equal_single_materialization(accepted, settings):
    key = "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n"
    boundary = accepted({"a.c": "/*\n" + key + "*/\n" + functions(5)}, languages={"a.c": "C/C++"})
    items, _ = evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)
    assert len(items) == 5 and len(boundary.reads) == 2  # one for discovery, one for all five excerpts
    for item in items:
        single = boundary.resolver.materialize(boundary.files[0].identity, component_id="api",
                                               locator=item["reference"]["locator"])
        assert {"component_id": "api", **single} == item
        assert boundary.resolver.resolve(item["reference"], component_id="api") == single


def test_source_changed_between_selection_and_excerpts_is_an_integrity_failure(accepted, settings, monkeypatch):
    boundary = accepted({"a.c": functions(2)}, languages={"a.c": "C/C++"})
    read = evidence.EvidenceResolver.materialize_each

    def changed(self, *args, **kwargs):
        boundary.data["a.c"] = functions(2, sink="recv(s, b, 9, 0)").encode()
        return read(self, *args, **kwargs)

    monkeypatch.setattr(evidence.EvidenceResolver, "materialize_each", changed)
    with pytest.raises(ValueError, match="changed after indexing"):
        evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)


def test_control_subjects_past_the_bound_follow_evidence_order_across_files(accepted, settings):
    rule = next(item for item in PROCEDURES if item.recognizer == "c_input_entry/1")
    control = {"family": rule.family, "version": rule.version, "id": rule.control, "text": rule.control_text}
    row = {"row_id": "row", "control_identity": f"{rule.family}:{rule.version}:{rule.control}",
           "component_id": "api", "evidence_mode": "static_source"}
    boundary = accepted({"a.c": functions(4), "z.c": functions(2)}, hints=(("z.c", 1, 3),),
                        languages=dict.fromkeys(("a.c", "z.c"), "C/C++"))
    items, _ = evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)
    assert lines(items)[0] == ("z.c", 1)

    def chosen(maximum):
        return [(item["subject"]["locator"]["path"], item["subject"]["locator"]["lines"][0])
                for item in instantiate(control, row, items, max_subjects=maximum) if item["supported"]]

    assert [path for path, _ in chosen(1)] == ["z.c"]
    assert [path for path, _ in chosen(2)] == ["a.c", "z.c"]
    assert chosen(6) == sorted(chosen(6)) and len(chosen(6)) == 6
    [gap] = [item for item in instantiate(control, row, items, max_subjects=2) if not item["supported"]]
    assert gap["omitted_subject_count"] == 4 and "4 subjects omitted" in gap["reason"]
