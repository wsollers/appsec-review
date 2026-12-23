"""What the job for claims takes over from the job for facts."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import tomllib
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_lean_determination.inputs import with_facts
from appsec_review.jobs.job_lean_determination.lemmas import FactLemmas
from appsec_review.jobs.job_lean_determination.pieces import Draft, Lemma, Shelf, assemble
from tests.unit.job_lean_determination.run import Given, Writer, finding, gives_up, lemma, lemmas, run, target, usable
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target
from tests.unit.lean_determination.examples import sha

READ = "Model.t.read_u16"
ROOT = Path(__file__).resolve().parents[3]


def with_a_fact() -> Any:
    """A claim about this needs a fact about an object."""
    return usable(buffer_target(called=("parse",), scope=("buffer_drop",), proved=False,
                                keepers={"kept_by": ("buffer_add", "buffer_drop", "parse")}))


def test_without_published_facts_only_claims_that_need_one_stay_open(tmp_path: Path) -> None:
    where = with_a_fact()
    done = run(tmp_path / "needed", Given.of(where, finding(where)), source=BUFFER_SOURCE, facts=False)
    assert done.decided == {"V-1": ("undecided", "internal_fact_not_proved")}
    assert [row["code"] for row in done.unit["gaps"]] == ["input_unavailable"]
    other = target()
    done = run(tmp_path / "not-needed", Given.of(other, finding(other)), facts=False)
    assert done.decided == {"V-1": ("refuted", None)} and not done.unit["gaps"]


def test_a_job_for_facts_that_failed_twice_does_not_stop_the_other_claims(tmp_path: Path) -> None:
    where, other = with_a_fact(), target()
    done = run(tmp_path / "needed", Given.of(where, finding(where)), source=BUFFER_SOURCE, facts_failed=True)
    assert done.decided == {"V-1": ("undecided", "internal_fact_not_proved")}
    assert [row["code"] for row in done.unit["gaps"]] == ["input_unavailable"]
    done = run(tmp_path / "not-needed", Given.of(other, finding(other)), facts_failed=True)
    assert done.decided == {"V-1": ("refuted", None)} and not done.unit["gaps"]


def test_settings_changed_after_the_start_take_effect(tmp_path: Path) -> None:
    where = target()
    done = run(tmp_path, Given.of(where, finding(where)), Writer(lambda _: lemmas(lemma("wrong"))),
               refuses=lambda _: "unsolved goals", settings={"tries_per_function": 1}, revised={"tries_per_function": 3})
    assert done.decided == {"V-1": ("undecided", "no_proof_or_counterexample")} and len(done.writer.requests) == 3


@pytest.mark.parametrize("revised", [None, {"seed": 2}])
def test_facts_that_were_searched_for_with_other_settings_are_named(tmp_path: Path, revised: Any) -> None:
    where = with_a_fact()
    done = run(tmp_path, Given.of(where, finding(where)), Writer(lambda _: gives_up()), source=BUFFER_SOURCE,
               settings={"seed": 1}, revised=revised)
    assert done.decided == {"V-1": ("undecided", "internal_fact_not_proved")}
    assert ["other settings" in row["reason"] for row in done.unit["gaps"]] == ([True] if revised else [])


def test_facts_proved_for_other_claims_are_refused(tmp_path: Path) -> None:
    where = target()
    done = run(tmp_path, Given.of(where, finding(where)))
    other: Any = SimpleNamespace(claims=SimpleNamespace(ref=None), grounds={})
    with pytest.raises(ValueError, match="other claims or models"):
        with_facts(done.context, other)


def _ground(model: str, library: str) -> Any:
    manifest = SimpleNamespace(ref=target().state.manifest.ref.__class__(model, sha(model)))
    return SimpleNamespace(contract_id="packet", component=SimpleNamespace(manifest=manifest),
                           state=SimpleNamespace(proof_library_sha256=sha(library)))


def test_lemmas_are_handed_over_with_the_model_and_library_they_were_made_for() -> None:
    before, here = Shelf(), _ground("model", "library")
    for text in ("by\n  omega", "by\n  exact read_u16_1.small \u00a0", "by\n  exact CxxMaps.wp_first h"):
        lemma = Lemma("small", ": 1 < 2", text, True)
        before.keep(assemble(Draft(None, (lemma,)), before.new_name(READ), (READ,), before.pieces, None))
    before.closed["Model.t.parse"] = "nothing worked:\x1b[0m"
    lemmas = FactLemmas.from_mapping(FactLemmas.of(here, before).to_dict())

    after = Shelf()
    lemmas.put_on(after, here)
    assert after.pieces == before.pieces and list(after.closed) == ["Model.t.parse"]
    assert after.new_name(READ) == "read_u16_4"
    for other in (_ground("other", "library"), _ground("model", "other")):
        unused = Shelf()
        lemmas.put_on(unused, other)
        assert not unused.pieces and not unused.closed


@pytest.mark.parametrize("job", ["job_lean_determination", "job_lean_fact_proof"])
def test_the_limits_of_a_profile_take_effect(job: str) -> None:
    """They were once accepted and then ignored, which would have ended a long run after four hours."""
    name = "copilot-prod-opus-5.6"
    written = tomllib.loads((ROOT / "profiles" / f"{name}.toml").read_text(encoding="utf-8"))["jobs"][job]["settings"]
    limits = {key: value for key, value in written.items() if key in {"workers", "total_seconds"}}
    resolved = load_config(ROOT / "appsec-review.toml", profile=name, overlay="").resolved_json
    settings = json.loads(resolved)["jobs"][job]["settings"]
    assert limits == {"workers": 8, "total_seconds": 43_200}
    assert {key: settings[key] for key in limits} == limits
