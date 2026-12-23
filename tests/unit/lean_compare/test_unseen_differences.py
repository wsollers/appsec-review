"""Some errors are reported by the model only. A wrong model that differs in nothing else can't be noticed."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from appsec_review.lean.compare.judge import parse

from .test_endless_models import plan

WRITE = "ub oobWrite m 4"
OTHER_WRITE = "ub oobWrite m 5"
REPORT = 'report {"tool": "asan", "message": "heap-buffer-overflow WRITE", "frames": [["f", "a.c", 9]]}'


@pytest.mark.parametrize(
    ("right", "wrong", "unseen"),
    [
        ((WRITE,), ("ub ptrArith m 3", WRITE), True),
        (("ub ptrArith m 3", WRITE), (WRITE,), True),
        (("ub ptrArith m 3", WRITE), ("ub ptrArith m 2", OTHER_WRITE), False),
        ((WRITE,), (OTHER_WRITE,), False),
    ],
    ids=["one-check-more", "one-check-less", "same-line-later", "same-line"],
)
def test_only_an_error_that_native_code_can_show_counts_as_missed(
    right: tuple[str, ...], wrong: tuple[str, ...], unseen: bool
) -> None:
    comparer, p = plan()
    runs = {}
    for k, texts in enumerate((right, wrong)):
        for mark, text in zip(("", "~"), texts, strict=False):
            runs[f"0.0.{k}{mark}"] = parse(f"0.0.{k}{mark} {text}")[1]
    coverage = SimpleNamespace(of=lambda symbol, counted: (1, 1, []))
    native = {"0.0": parse(f"0.0 {REPORT}")[1]}
    comparer.score(0, p, native, runs, lambda site: ("a.c", 9), (set(), set()), {}, coverage)  # type: ignore[arg-type]
    (control,) = p.result.controls
    assert not p.result.mismatches and not control.detected
    assert (control.unseen, control.differs) == (unseen, False)
