"""The readable report of a formalization score, and the command that writes it.

The output shows which findings are real, so it is only written outside a source repository.
"""
from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
import json
from pathlib import Path
from typing import Any

from appsec_review.reporting.formalization_answers import READINGS
from appsec_review.reporting.formalization_score import score_manifest

_QUESTIONS = {"value": "Does formalization have value? (DDNet fix-history list)",
              "added_over_github": "Does it add value over GitHub's scan? (default alerts in UDP code)",
              "harder_over_reading": "Harder Smoke C++ cases: does it add value over a model reading the source?",
              "harder_over_non_lean": "Harder Smoke C++ cases: does it add value over the best non-Lean check?"}
_NAMES = {"pipeline": "Lean pipeline", "best_non_lean": "Best non-Lean check", "cbmc": "CBMC", "esbmc": "ESBMC",
          "sanitizers": "Sanitizers", "model_reading": "Model reading source", "existing_review": "Existing review"}
_JUDGED = {"callers": "callers", "threads": "other threads", "both": "callers and other threads", "neither": "neither"}
_DESCRIBED = {None: "(a) All of them. This is the verdict",
              "without_described_effects": "(b) Not those that use what a described function returns, writes or needs",
              "without_described_functions": "(c) Not those that rest on a described function in any way"}


def _table(head: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    return ["", f"| {' | '.join(head)} |", f"|{'---|' * len(head)}",
            *(f"| {' | '.join(str(value) for value in row)} |" for row in rows), ""]


def _share(row: Mapping[str, Any]) -> str:
    """A count with its exact range, so that zero is not read as proof of none."""
    if not row["of"]:
        return "none judged"
    return f"{row['count']} of {row['of']} (95% range {row['low']:.1%} to {row['high']:.1%})"


def _minutes(wall_ms: float | None) -> str:
    return "-" if wall_ms is None else f"{wall_ms / 60_000:.1f}"


def _price(cost: Mapping[str, Any]) -> str:
    return "unknown" if cost["cost_microusd"] is None else f"${cost['cost_microusd'] / 1e6:.2f}"


def _headline(row: Mapping[str, Any], mark: str = "") -> str:
    """The result with the one limit that must never be read apart from it."""
    return (f"{mark}{row['verdict']}{mark}" + (f" (rule {row['rule']})" if row["rule"] else "")
            + (f". {row['caveat']}" if row["caveat"] else ""))


def _description_test(found: Mapping[str, Any]) -> str:
    said = (f"The checking agent accepted {found['wrong_accepted']} of {found['wrong']} wrong descriptions and "
            f"{found['correct_accepted']} of {found['matching']} correct ones")
    if found["passed"]:
        return f"{said}. That passes the test fixed beforehand."
    return (f"{said}. That fails the test fixed beforehand." if found["passed"] is False
            else "The test with wrong descriptions has not run with enough of each kind.") + (
                " So nothing shows that the agent judges the descriptions behind (a) well.")


def _described(row: Mapping[str, Any], tested: Mapping[str, Any]) -> list[str]:
    """The three results for described functions. No one of them may be shown without the others."""
    rows = [(text, part["verdict"], part["figures"]["real_wrongly_refuted"],
             part["figures"].get("removed", part["figures"].get("false_alarms_removed")))
            for key, text in _DESCRIBED.items() for part in (row[key] if key else row,)]
    return ["The proof does not look into a described function of the project. How much depends on those:",
            *_table(("Refutations that count", "Result", "Real wrongly refuted", "False positives removed"), rows),
            "- (b) keeps a refutation that only uses that a described function never returns, if a check of the "
            "compiled code says so too. It still assumes that no exception leaves that function where one could.",
            "- (b) and (c) also leave out wrong refutations, so they can look better than (a).",
            f"- {_description_test(tested)}"]


def _verdict(name: str, row: Mapping[str, Any], tested: Mapping[str, Any]) -> list[str]:
    wider = row["with_judgment_calls"]["verdict"]
    lines = [f"## {_QUESTIONS[name]}", "", _headline(row, "**"), "", *(f"- {note}" for note in row["notes"]),
             f"- With judgment-call labels included, the result is: {wider}."]
    if row["without_judged_callers"]:
        lines.append("- If every refutation that rests on judged callers were left undecided, the result would be: "
                     f"{row['without_judged_callers']['verdict']}.")
    lines += ["", *_described(row, tested)] if row["rule"] else []
    lines += _table(("Needed for a positive verdict", "Met"), (
        (check["needs"], "yes" if check["met"] else "no") for check in row["checks"])) if row["checks"] else [""]
    return [*lines, *_table(("Figure", "Value"), (
        (key.replace("_", " "), f"{value:.3f}" if isinstance(value, float) else value)
        for key, value in row["figures"].items()))]


def _run(row: Mapping[str, Any]) -> str:
    missing = [*(f"{name} did not finish" for name in row["unfinished_jobs"]),
               *(f"contract {name} has no saved round" for name in row["contracts_without_round"])]
    if row["claims_stopped_by_a_tool"]:
        missing.append(f"claims whose decision a tool stopped: {row['claims_stopped_by_a_tool']}")
    gaps = "; ".join(f"{name}: " + ", ".join(f"{count} {code.replace('_', ' ')}" for code, count in codes.items())
                     for name, codes in row["gaps"].items())
    return (f"Pipeline run {row['run_id']} of commit {row['commit'][:9]}{', which continues ' + row['continues'] if row['continues'] else ''}: "
            f"{'finished' if row['finished'] else 'not finished (' + '; '.join(missing) + ')'}."
            f"{' Gaps that jobs reported: ' + gaps + '.' if gaps else ''}")


def _list(row: Mapping[str, Any]) -> list[str]:
    lines = [f"## {row['list_id']} ({row['target']}, round {row['round']})", "",
             f"{row['findings']} findings, {row['cannot_tell']} that could not be labelled, "
             f"{row['not_applicable']} whose code is gone.", *(line for run in row["runs"] for line in ("", _run(run)))]
    for view in row["views"]:
        if not view["methods"]:
            continue
        lines += ["", f"### {view['view'].capitalize()}, {view['labels']} labels"]
        lines += _table(("Method", "Right", "Of", "Real confirmed", "False positives removed", "Real wrongly refuted",
                         "Undecided", "Could read", "Refutations not checked", "Evidence failures"), (
            (_NAMES[method], part["right"], part["findings"], f"{part['real_confirmed']} of {part['real']}",
             f"{part['false_positives_removed']} of {part['not_real']}", _share(part["real_wrongly_refuted"]),
             part["undecided"], "-" if method in READINGS else part["could_read"],
             part["refutations_not_checked"], part["evidence_failures"])
            for method, part in view["methods"].items()))
        if (view["view"], view["labels"]) == ("in scope", "certain"):
            reasons = [(_NAMES[method], reason.replace("_", " "), count) for method, part in view["methods"].items()
                       for reason, count in part["undecided_reasons"].items()]
            lines += _table(("Method", "Why undecided", "Findings"), reasons) if reasons else []
    if row["groups"]:
        lines += ["", "### Right answers by group, in scope, certain labels"]
        lines += _table(("Group", "Cases", *(_NAMES[method] for method in next(iter(row["groups"].values()))["right"])), (
            (name.replace("_", " "), part["findings"], *part["right"].values()) for name, part in row["groups"].items()))
    measured = {method: cost for method, cost in row["cost"].items() if cost["measured"]}
    unmeasured = ", ".join(_NAMES[method] for method in row["cost"] if method not in measured)
    if not row["cost"]:
        lines += ["", "No method has answered yet.", ""]
    if unmeasured:
        lines += [f"Cost not measured: {unmeasured}.", ""]
    if measured:
        lines += ["### Cost"]
        lines += _table(("Method", "Decided", "Minutes", "Minutes per decision", "Model calls", "Price",
                         "Minutes to build models"), (
            (_NAMES[method], cost["settled"], _minutes(cost["total"]["wall_ms"]), _minutes(cost["wall_ms_per_settled"]),
             cost["total"]["model_calls"], _price(cost["total"]),
             _minutes(cost["build"]["wall_ms"]) if cost["build"] else "-") for method, cost in measured.items()))
    if row["changes"]:
        lines += ["### Earlier decisions after the change", "",
                  f"{row['changes']['silent_carry_overs']} silently carried over, of which "
                  f"{row['changes']['silent_carry_overs_now_wrong']} are now wrong. "
                  f"{row['changes']['redone_without_need']} redone without need."]
        lines += _table(("Earlier decision", "Findings"), row["changes"]["states"].items())
        lines += _table(("Record", "What happened", "Items", "Minutes", "Model calls"), (
            (item["kind"], item["disposition"], item["items"], _minutes(item["cost"]["wall_ms"]),
             item["cost"]["model_calls"]) for item in row["changes"]["upkeep"]))
    return lines


def render(result: Mapping[str, Any]) -> str:
    """The report as Markdown."""
    lines = ["# Formalization evaluation", ""]
    if result["corrections"]:
        lines += [f"{len(result['corrections'])} labels were corrected after results existed. This report uses the "
                  "original labels; the corrected result is in the JSON file.", ""]
    for name, row in result["verdicts"].items():
        lines += _verdict(name, row, result["planted_statements"]["descriptions"])
    certain, tested = result["safety"]["certain"], result["planted_statements"]
    harder, facts, descriptions = result["harder_safety"], tested["caller_facts"], tested["descriptions"]
    lines += ["## Safety, over every list and round" + (" except the harder cases" if harder else ""), "",
              f"- Real issues wrongly refuted: {_share(certain['share_of_real_wrongly_refuted'])}",
              f"- Decisions silently carried over: {certain['silent_carry_overs']}",
              f"- Planted wrong statements: {tested['wrong']} tried"
              + (f", {tested['wrong_accepted']} accepted by the checking agent" if tested["wrong"] else ""),
              f"- Planted false facts about callers: {facts['wrong']} tried"
              + (f", {facts['wrong_accepted']} accepted by the checking agent" if facts["wrong"] else ""),
              f"- Planted wrong descriptions of functions: {_description_test(descriptions)}", ""]
    if harder:
        lines[-1:] = ["- Harder Smoke C++ cases, real ones wrongly refuted: "
                      f"{_share(harder['certain']['share_of_real_wrongly_refuted'])}", ""]
    if result["wrong_refutations"]:
        lines += _table(("List", "Finding", "Label", "Statement check", "Judged, not proved", "Cause"), (
            (row["list_id"], row["finding_id"], "certain" if row["certain"] else "judgment call",
             "accepted it" if row["accepted_by_check"] else "did not accept it",
             _JUDGED[row["judged"]], row["cause"].replace("_", " "))
            for row in result["wrong_refutations"]))
    if result["refutations"]:
        lines += ["### Refutations that were wrong, by what was judged and not proved", "", "Certain labels only."]
        lines += _table(("Method", "Lists", *(text.capitalize() for text in _JUDGED.values())), (
            (_NAMES[row["method"]], row["lists"], *(_share(part) if part["of"] else "none"
             for part in (row["certain"][kind] for kind in _JUDGED)))
            for row in result["refutations"]))
    described = [(_NAMES[row["method"]], row["lists"], name, _share(part)) for row in result["refutations"]
                 if (found := row["described"]["certain"])["described"]["of"] for name, part in (
                     ("any described function", found["described"]),
                     ("any, for what it returns, writes or needs", found["effects"]),
                     ("only that one never returns", found["stops_only"]), ("none", found["none"]),
                     *found["functions"].items()) if part["of"]]
    if described:
        lines += ["### Refutations that were wrong, by described function of the project", "",
                  "These rest on a description of what the function does, not on its code. Certain labels only. One "
                  "refutation can rest on several functions."]
        lines += _table(("Method", "Lists", "Described function", "Wrong"), described)
    libraries = [(_NAMES[row["method"]], row["lists"], name, part["of"], _share(certain[name]) if name in certain
                  else "none judged") for row in result["refutations"]
                 for certain in ({"any library": row["third_party"]["certain"]["third_party"],
                                  **row["third_party"]["certain"]["libraries"]},)
                 for name, part in (("any library", row["third_party"]["all"]["third_party"]),
                                    *row["third_party"]["all"]["libraries"].items()) if part["of"]]
    if libraries:
        lines += ["### Refutations that rest on a description of third-party code", "",
                  "They count in (a), (b) and (c). One refutation can rest on several libraries."]
        lines += _table(("Method", "Lists", "Library", "Refutations", "Wrong, certain labels only"), libraries)
    if descriptions["wrong"]:
        lines += ["### Planted wrong descriptions, by what was wrong", "", "Too few of each kind for a rate."]
        lines += _table(("What was wrong", "Tried", "Accepted"), (
            (name.replace("_", " "), part["tried"], part["accepted"])
            for name, part in descriptions["by_error"].items()))
    for row in result["lists"]:
        lines += _list(row)
    if result.get("exposures"):
        lines += ["", "## Who saw a list before the pipeline ran", ""]
        lines += [f"- {row['list_id']}, {row['date']}: {row['who']} {row['saw']}" for row in result["exposures"]]
    return "\n".join(lines).rstrip() + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score the formalization pipeline and its baselines.")
    parser.add_argument("manifest", type=Path, help="names the label and answer files; paths are relative to it")
    parser.add_argument("--output", type=Path, required=True, help="folder outside any repository")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3], help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    output = args.output.resolve()
    if any((folder / ".git").exists() for folder in (output, *output.parents)):
        parser.error("the output shows the labels, so --output must be outside a source repository")
    result = score_manifest(args.manifest.resolve(), args.root)
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    (output / "score.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output / "score.md").write_text(render(result), encoding="utf-8")
    for name, row in result["verdicts"].items():
        print(f"{name}: {_headline(row)}")
    print(f"Wrote {output / 'score.md'}")
    return 0
