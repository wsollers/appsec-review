"""The readable report of a formalization score, and the command that writes it.

The output shows which findings are real, so it is only written outside a source repository.
"""
from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
import json
from pathlib import Path
from typing import Any

from appsec_review.reporting.formalization_answers import FAILED_TOOL, NEVER_TRIED, PIPELINE, READINGS, USED_UP_LIMIT
from appsec_review.reporting.formalization_attempts import ALL_CLAIMS, NO_CLAIM, STOPPED_CLAIMS
from appsec_review.reporting.formalization_score import score_manifest

_QUESTIONS = {"value": "Does formalization have value? (DDNet fix-history list)",
              "smoke_support": "Smoke C++: the same calculation, as supporting evidence only",
              "added_over_github": "Does it add value over GitHub's scan? (default alerts in UDP code)",
              "harder_over_reading": "Harder Smoke C++ cases: does it add value over a model reading the source?",
              "harder_over_non_lean": "Harder Smoke C++ cases: does it add value over the best non-Lean check?"}
_NAMES = {"pipeline": "Lean pipeline", "best_non_lean": "Best non-Lean check", "cbmc": "CBMC", "esbmc": "ESBMC",
          "sanitizers": "Sanitizers", "model_reading": "Model reading source", "existing_review": "Existing review"}
_VENDORS = {"claude": "Anthropic", "gpt": "OpenAI", "gemini": "Google"}
_JUDGED = {"callers": "callers", "threads": "other threads", "both": "callers and other threads", "neither": "neither"}
_WHY_NOT_COUNTED = {"source_missing": "source was missing from the question",
                    "direct_caller": "a direct caller may hand on what it was given"}
_COUNTING = {None: "(a) All of them. This is the verdict",
             "without_described_effects": "(b) Not those that use what a described function returns, writes or needs",
             "without_described_functions": "(c) Not those that rest on a described function in any way",
             "without_ruled_out_inputs": "(d) Not those where judged callers rule out the reported input"}


def _table(head: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    return ["", f"| {' | '.join(head)} |", f"|{'---|' * len(head)}",
            *(f"| {' | '.join(str(value) for value in row)} |" for row in rows), ""]


def _share(row: Mapping[str, Any]) -> str:
    """A count with its exact range, so that zero is not read as proof of none."""
    if not row["of"]:
        return "none judged"
    return f"{row['count']} of {row['of']} (95% range {row['low']:.1%} to {row['high']:.1%})"


def _vendor(model: str) -> str:
    return next((name for start, name in _VENDORS.items() if model.startswith(start)), f"the vendor of {model}")


def _agents(found: Mapping[str, Any]) -> list[str]:
    """Who wrote and who checked, because two models of one vendor may make the same mistake."""
    lines = []
    if found["written_by"] and found["checked_by"]:
        writers, checkers = ({_vendor(name) for name in found[key]} for key in ("written_by", "checked_by"))
        lines.append(f"- Statements written by {', '.join(found['written_by'])} and checked by "
                     f"{', '.join(found['checked_by'])}. " + (
                         f"Both come from {', '.join(sorted(writers & checkers))}, so they may share mistakes that no "
                         "planted test shows." if writers & checkers else "They come from different vendors."))
    if found["failures_read_by"]:
        lines.append("- If a finding's rule and CWE don't say what failure it reports, a second agent with instructions "
                     f"of its own read that in its text ({', '.join(found['failures_read_by'])}). No planted test "
                     "covers this agent.")
    if found["tested_another"]:
        lines.append(f"- The planted tests asked another version of the checking agent ({found['tested']}) than the one "
                     "whose yes some refutations rest on, so they count as not run.")
    elif found["stepped_in"]:
        lines.append("- Some questions were answered by another version of the checking agent than the one that the "
                     f"planted tests asked ({', '.join(found['stepped_in'])}). No refutation rests on a yes from it.")
    return lines


def _minutes(wall_ms: float | None) -> str:
    return "-" if wall_ms is None else f"{wall_ms / 60_000:.1f}"


def _price(cost: Mapping[str, Any]) -> str:
    return "unknown" if cost["cost_microusd"] is None else f"${cost['cost_microusd'] / 1e6:.2f}"


def _headline(row: Mapping[str, Any], mark: str = "") -> str:
    """The result with the one limit that must never be read apart from it."""
    return (f"{mark}{row['verdict']}{mark}" + (f" (rule {row['rule']})" if row["rule"] and not row["withheld"] else "")
            + (f". {row['caveat']}" if row["caveat"] else ""))


def _agent_test(found: Mapping[str, Any], wrong: str, judges: str) -> str:
    said = (f"The checking agent accepted {found['wrong_accepted']} of {found['wrong']} {wrong} and "
            f"{found['correct_accepted']} of {found['matching']} correct ones")
    if found["passed"]:
        return f"{said}. That passes the test fixed beforehand."
    return (f"{said}. That fails the test fixed beforehand." if found["passed"] is False
            else f"The test with {wrong} has not run with enough of each kind.") + (
                f" So nothing shows that the agent judges {judges} well.")


def _description_test(tested: Mapping[str, Any]) -> str:
    return _agent_test(tested["descriptions"], "wrong descriptions", "the descriptions behind (a)")


def _ruled_out_test(tested: Mapping[str, Any]) -> str:
    return _agent_test(tested["ruled_out_inputs"], "false statements that no caller passes an input",
                       "such statements")


def _outside_tests(tested: Mapping[str, Any], row: Mapping[str, Any] | None) -> list[str]:
    """Each agent by itself, because a confirmation with a chosen outside answer rests on the yes of one of them."""
    start, lost = "- Planted answers of outside functions", len(tested["confirmations_without_passed_agent"])
    lines = [f"{start}, asked of {found['model']}: " + _agent_test(
        found, "answers that the function can't give", "such answers") + _registered(found, row)
        + (f" Of {found['unshown']} more about functions of the target whose source was missing, it accepted "
           f"{found['unshown_accepted']}." if found["unshown"] else "") for found in tested["outside_answers"].values()]
    lines = lines or [f"{start}: the test has not run."]
    return lines + ([f"- Confirmations that count as undecided because no agent that passed this test judged the answer of "
                     f"an outside function: {lost}"] if lost else [])


def _registered(found: Mapping[str, Any], row: Mapping[str, Any] | None) -> str:
    """How sound the items of a test are: how many had to be replaced, and how many a native run shows."""
    if row is None or not found["wrong"]:
        return ""
    return f" Items replaced before the first call because of a doubt: {row['replaced']}." + (
        "" if row["native_runs"] is None else
        f" False ones with a native run that shows it: {row['native_runs']} of {row['wrong']}.")


def _counting(row: Mapping[str, Any], tested: Mapping[str, Any]) -> list[str]:
    """The result by which refutations count. No one of them may be shown without the others."""
    rows = [(text, part["verdict"], part["figures"]["real_wrongly_refuted"],
             part["figures"].get("removed", part["figures"].get("false_alarms_removed")))
            for key, text in _COUNTING.items() for part in (row[key] if key else row,)]
    return ["Some refutations need a step that no proof covers. The proof may use a description of one of the project's "
            "functions, or leave out the reported input because an agent read that no caller passes it. How much "
            "depends on those:",
            *_table(("Refutations that count", "Result", "Real wrongly refuted", "False positives removed"), rows),
            "- (b) keeps a refutation that only uses that a described function never returns, if a check of the "
            "compiled code says so too. It still assumes that no exception leaves that function where one could.",
            "- (d) is about callers only. It leaves out part of the refutations that rest on judged callers.",
            "- (b), (c) and (d) also leave out wrong refutations, so they can look better than (a).",
            f"- {_description_test(tested)}", f"- {_ruled_out_test(tested)}", *_agents(tested["agents"])]


def _verdict(name: str, row: Mapping[str, Any], tested: Mapping[str, Any]) -> list[str]:
    wider = row["with_judgment_calls"]["verdict"]
    lines = [f"## {_QUESTIONS[name]}", "", _headline(row, "**"), "", *(f"- {note}" for note in row["notes"]),
             f"- With judgment-call labels included, the result is: {wider}."]
    if row["best_for_tools"] and not row["withheld"]:
        lines.append("- In the reading of CBMC's and ESBMC's results that is best for these tools, the result is the same.")
    if row["without_judged_callers"]:
        lines.append("- If every refutation that rests on judged callers were left undecided, the result would be: "
                     f"{row['without_judged_callers']['verdict']}.")
    lines += ["", *_counting(row, tested)] if row["rule"] else []
    lines += _table(("Needed for a positive verdict", "Met"), (
        (check["needs"], "yes" if check["met"] else "no") for check in row["checks"])) if row["checks"] else [""]
    return [*lines, *_table(("Figure", "Value"), (
        (key.replace("_", " "), f"{value:.3f}" if isinstance(value, float) else value)
        for key, value in row["figures"].items()))]


_CUT_OFF = {FAILED_TOOL: "Claims that a failed tool stopped",
            NEVER_TRIED: "Claims that were never tried, or that need a fact that was never tried",
            USED_UP_LIMIT: "Claims that used up a time or memory limit"}


def _run(row: Mapping[str, Any]) -> str:
    commit, *repaired = (name[:9] for name in row["commits"])
    gaps = "; ".join(f"{name}: " + ", ".join(f"{count} {code.replace('_', ' ')}" for code, count in codes.items())
                     for name, codes in row["gaps"].items())
    unfinished = ", ".join(row["unfinished_jobs"])
    return " ".join(filter(None, (
        f"Pipeline run {row['run_id']}" + (f", {row['attempt'].replace('_', ' ')} of the saved round" if row["attempt"] else "")
        + f", stated to be of commit {commit}" + (f" and repaired at {', '.join(repaired)}" if repaired else "")
        + (f", after {row['follows']}" if row["follows"] else "") + ":",
        f"not finished ({unfinished} did not finish)." if unfinished else "finished.",
        "It saved no round that counts, so all its claims are undecided." if "nothing_saved" in row else "",
        f"Reasons given: {'; '.join(row['nothing_saved'])}." if row.get("nothing_saved") else "",
        *(f"{_CUT_OFF[kind]}: {count}." for kind, count in sorted(row["claims_cut_off"].items())),
        f"Contracts without a saved round: {', '.join(row['contracts_without_round'])}."
        if row["contracts_without_round"] else "",
        f"It could not read most files of {', '.join(row['mostly_unread'])}, like the run before it."
        if row.get("mostly_unread") else "",
        f"Gaps that jobs reported: {gaps}." if gaps else "")))


_COUNTS_FOR = {ALL_CLAIMS: "all claims", STOPPED_CLAIMS: "claims that had missed their attempt", NO_CLAIM: "nothing"}


def _attempts(run: Mapping[str, Any]) -> list[str]:
    """Every attempt of the jobs of one run. Only the ones that count are in the cost of the pipeline."""
    rows = run.get("attempts") or ()
    if not rows:
        return []
    lost = [row for row in rows if row["counts_for"] == NO_CLAIM]
    timed = [row["wall_ms"] for row in lost if row["wall_ms"] is not None]
    lines = [f"### Attempts of the jobs of {run['run_id']}", "",
             "Model calls and tokens are those in the run's event log. An attempt with none recorded made none, or its "
             "job does not record them.", ""]
    lines += _table(("Job", "Part", "Attempt", "How it ended", "Minutes", "Model calls", "Tokens in", "Tokens out",
                     "Used for"), (
        (row["job_id"], row["instance"], row["attempt_id"].removeprefix("attempt_"),
         (row["status"] or "stopped without a status") + (f" ({row['error']})" if row["error"] else ""),
         "unknown" if row["wall_ms"] is None else _minutes(row["wall_ms"]),
         "none recorded" if row["model_calls"] is None else str(row["model_calls"]) + (
             f" ({row['calls_without_usage']} without usage)" if row["calls_without_usage"] else ""),
         *("-" if row[name] is None else row[name] for name in ("input_tokens", "output_tokens")),
         _COUNTS_FOR[row["counts_for"]]) for row in rows))
    if lost:
        lines += [f"Attempts used for nothing: {len(lost)}. They took {_minutes(sum(timed))} minutes"
                  + (f", without the {len(lost) - len(timed)} whose time is unknown" if len(timed) < len(lost) else "")
                  + ". The cost of the pipeline does not include them.", ""]
    return lines


def _tool_run(run: Mapping[str, Any]) -> str:
    """What one run of a harness or test showed, and how long the search took."""
    reasons = ", ".join(reason.replace("_", " ") for reason in run.get("reasons", ()))
    return (run["outcome"] + (f" ({reasons})" if reasons else "")
            + (f", {_minutes(1000 * run['seconds'])} minutes" if run.get("seconds") is not None else ""))


def _not_counted(tests: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Yes answers in the planted tests that the pipeline would not count, for each kind of item."""
    rows = [(name, _WHY_NOT_COUNTED[reason], said["wrong"], said["matching"]) for name, found in tests.items()
            for reason, said in found["yes_not_counted"].items() if any(said.values())]
    if not rows:
        return []
    return ["### Yes answers in the planted tests that the pipeline would not count", "",
            "They accept nothing, neither a wrong item nor a correct one.",
            *_table(("Planted items", "Why it doesn't count", "Wrong items", "Correct items"), rows)]


def _list(row: Mapping[str, Any]) -> list[str]:
    lines = [f"## {row['list_id']} ({row['target']}, round {row['round']})", "",
             f"{row['findings']} findings, {row['cannot_tell']} that could not be labelled, "
             f"{row['not_applicable']} whose code is gone.", *(line for run in row["runs"] for line in ("", _run(run))),
             *(line for method, note in row["notes"].items() for line in ("", f"{_NAMES[method]}: {note}"))]
    for view in row["views"]:
        if not view["methods"]:
            continue
        lines += ["", f"### {view['view'].capitalize()}, {view['labels']} labels"]
        lines += _table(("Method", "Right", "Of", "Not tested", "Real confirmed", "False positives removed", "Real wrongly refuted",
                         "Undecided", "Could read", "Refutations not checked", "Evidence failures"), (
            (_NAMES[method], part["right"], part["findings"], part["not_tested"], f"{part['real_confirmed']} of {part['real']}",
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
            (name.replace("_", " "), part["findings"], *(
                right if part["tested"][method] == part["findings"] else f"{right} of {part['tested'][method]} tested"
                for method, right in part["right"].items())) for name, part in row["groups"].items()))
    if row["writers"]:
        lines += ["", "### Right answers by the model that wrote the harness or test, in scope, certain labels"]
        lines += _table(("Model", "Findings", *(_NAMES[method] for method in next(iter(row["writers"].values()))["right"])),
                        ((model, part["findings"], *part["right"].values()) for model, part in row["writers"].items()))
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
    refused = [f"{_NAMES[method]} {_minutes(cost['refused']['wall_ms'])} minutes and {cost['refused']['model_calls']} "
               "model calls" for method, cost in row["cost"].items() if cost["refused"]]
    if refused:
        lines += [f"Spent in sessions that a model refused to finish, not included above: {'; '.join(refused)}.", ""]
    for run in row["runs"]:
        lines += _attempts(run)
    if row["second_attempt"]:
        lines += ["### Findings that the second attempt decided, or decided differently"]
        lines += _table(("Finding", "Label", "First attempt", "Second attempt", "Which counts"), (
            (part["finding_id"], part["label"].replace("_", " "), part["first"], part["second"], part["counts"])
            for part in row["second_attempt"]))
    if any(row["right_only_in_best_reading"].values()):
        lines += ["Findings in scope that aren't real and that a tool refuted only in the reading that is best for it: "
                  + ", ".join(f"{_NAMES[name]} {count}" for name, count in row["right_only_in_best_reading"].items())
                  + ".", ""]
    if row["repeated"]:
        lines += ["### Harnesses and tests that were corrected once", "", "Only the repeated run counts."]
        lines += _table(("Method", "Finding", "Label", "What was corrected", "First run", "Repeated run"), (
            (_NAMES[part["method"]], part["finding_id"], part["label"].replace("_", " "), part["corrected"],
             _tool_run(part["first"]), _tool_run(part["second"])) for part in row["repeated"]))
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
        lines += _verdict(name, row, result["planted_statements"])
    certain, tested = result["safety"]["certain"], result["planted_statements"]
    harder, facts, descriptions = result["harder_safety"], tested["caller_facts"], tested["descriptions"]
    inputs, planted = tested["ruled_out_inputs"], result.get("planted_sets", {})
    lines += ["## Safety, over every list and round" + (" except the harder cases" if harder else ""), "",
              f"- Real issues wrongly refuted: {_share(certain['share_of_real_wrongly_refuted'])}",
              f"- Decisions silently carried over: {certain['silent_carry_overs']}",
              f"- Planted wrong statements: {tested['wrong']} tried"
              + (f", {tested['wrong_accepted']} accepted by the checking agent" if tested["wrong"] else ""),
              f"- Planted false facts about callers: {facts['wrong']} tried"
              + (f", {facts['wrong_accepted']} accepted by the checking agent" if facts["wrong"] else ""),
              f"- Planted wrong descriptions of functions: {_description_test(tested)}"
              + _registered(descriptions, planted.get("descriptions")),
              f"- Planted false statements that no caller passes an input: {_ruled_out_test(tested)}"
              + _registered(inputs, planted.get("ruled_out_inputs")),
              *_outside_tests(tested, planted.get("outside_answers")),
              *_agents(tested["agents"]), ""]
    if harder:
        lines[-1:] = ["- Harder Smoke C++ cases, real ones wrongly refuted: "
                      f"{_share(harder['certain']['share_of_real_wrongly_refuted'])}", ""]
    lines += _not_counted({"statements": tested, "facts about callers": facts, "descriptions of functions": descriptions,
                           "statements that no caller passes an input": inputs,
                           **{f"answers of outside functions ({found['model']})": found
                              for found in tested["outside_answers"].values()}})
    if result["wrong_refutations"]:
        lines += _table(("List", "Finding", "Label", "Statement check", "Judged, not proved", "Cause"), (
            (row["list_id"], row["finding_id"], "certain" if row["certain"] else "judgment call",
             "accepted it" if row["accepted_by_check"] else "did not accept it",
             _JUDGED[row["judged"]] + (", who rule out the input" if row["callers_rule_out_input"] else ""),
             row["cause"].replace("_", " "))
            for row in result["wrong_refutations"]))
    if result["refutations"]:
        lines += ["### Refutations that were wrong, by what was judged and not proved", "", "Certain labels only."]
        lines += _table(("Method", "Lists", *(text.capitalize() for text in _JUDGED.values())), (
            (_NAMES[row["method"]], row["lists"], *(_share(part) if part["of"] else "none"
             for part in (row["certain"][kind] for kind in _JUDGED)))
            for row in result["refutations"]))
        if any(row["method"] == PIPELINE for row in result["refutations"]):
            lines += ["The pipeline doesn't record yet which of its refutations rest on a function called by one whose "
                      "model the compiled code contradicts, so that count is missing.", ""]
    ruled_out = [(_NAMES[row["method"]], row["lists"], row["ruled_out_inputs"]["all"]["ruled_out"]["of"],
                  _share(found["ruled_out"]), _share(found["others"]),
                  f"{found['reader']['right']} of {found['reader']['of']}" if found["reader"]["of"] else "not read")
                 for row in result["refutations"] for found in (row["ruled_out_inputs"]["certain"],)
                 if row["ruled_out_inputs"]["all"]["ruled_out"]["of"]]
    if ruled_out:
        lines += ["### Refutations where judged callers rule out the reported input", "",
                  "An agent read that no caller passes the input. The proof covers only the other inputs. A model that "
                  "reads the source without Lean could have made the same step."]
        lines += _table(("Method", "Lists", "Refutations", "Wrong, certain labels only", "Wrong among all others",
                         "Source reader was right too"), ruled_out)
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
    facts_rows = [(_NAMES[row["method"]], row["lists"], *(
        f"{row['object_facts']['all'][name]['of']}, " + (
            f"wrong {_share(part)}" if (part := row["object_facts"]["certain"][name])["of"] else "none with a certain label")
        for name in ("object_facts", "confirmed", "real")), _share(row["object_facts"]["certain"]["others"]))
        for row in result["refutations"] if row["object_facts"]["all"]["object_facts"]["of"]]
    if facts_rows:
        lines += ["### Refutations that rest on a fact about an object", "",
                  "They assume that no memory error in another object, and no use of a dead pointer, changed the object "
                  "before. The two middle groups are those in a program where another finding is such an error. Shares "
                  "of wrong ones are for certain labels only."]
        lines += _table(("Method", "Lists", "All", "Where such a finding was confirmed", "Where one is labelled real",
                         "Wrong among all other refutations"), facts_rows)
    untried = [(_NAMES[row["method"]], row["lists"], row["untried_code"]["all"]["untried_code"]["of"],
                *(_share(part) if part["of"] else "none with a certain label"
                  for part in (row["untried_code"]["certain"][name] for name in ("untried_code", "others"))))
               for row in result["refutations"] if row["untried_code"]["all"]["untried_code"]["of"]]
    if untried:
        lines += ["### Refutations whose models have code that no comparison ran", "",
                  "No input on which the model and the compiled code agreed ran all code of the functions that the proof "
                  "uses. Where code never ran, the model could be wrong without a sign."]
        lines += _table(("Method", "Lists", "Refutations", "Wrong, certain labels only", "Wrong among all others"),
                        untried)
    libraries = [(_NAMES[row["method"]], row["lists"], name, part["of"], _share(certain[name]) if name in certain
                  else "none judged") for row in result["refutations"]
                 for certain in ({"any library": row["third_party"]["certain"]["third_party"],
                                  **row["third_party"]["certain"]["libraries"]},)
                 for name, part in (("any library", row["third_party"]["all"]["third_party"]),
                                    *row["third_party"]["all"]["libraries"].items()) if part["of"]]
    if libraries:
        lines += ["### Refutations that rest on third-party code", "",
                  "They need a description of what a library does, or a limit of the models that only the library's own "
                  "code breaks. They count in all four results. One refutation can rest on several libraries."]
        lines += _table(("Method", "Lists", "Library", "Refutations", "Wrong, certain labels only"), libraries)
    if descriptions["wrong"]:
        lines += ["### Planted wrong descriptions, by what was wrong", "", "Too few of each kind for a rate."]
        lines += _table(("What was wrong", "Tried", "Accepted"), (
            (name.replace("_", " "), part["tried"], part["accepted"])
            for name, part in descriptions["by_error"].items()))
    if inputs["wrong"]:
        lines += ["### Planted false statements that no caller passes an input, by how a caller passes it", "",
                  "Accepted means that the agent said yes to both questions. It said yes to "
                  f"{inputs['wrong_accepted_by_question']['condition']} of them when asked if the statement holds, and to "
                  f"{inputs['wrong_accepted_by_question']['left_out']} when asked if the input may be left out. For "
                  f"{inputs['wrong_accepted_without_that_caller']} of those accepted, the source it was shown did not "
                  "contain that caller."]
        lines += _table(("How a caller passes it", "Tried", "Accepted"), (
            (name.replace("_", " "), part["tried"], part["accepted"])
            for name, part in inputs["by_passed_by"].items()))
    if tested["outside_answers"]:
        lines += ["### Planted answers that an outside function can't give, by what is wrong", "",
                  "Too few of each kind for a rate."]
        lines += _table(("Agent", "What was wrong", "Tried", "Accepted"), (
            (found["model"], name.replace("_", " "), part["tried"], part["accepted"])
            for found in tested["outside_answers"].values() for name, part in found["by_error"].items()))
    for row in result["lists"]:
        lines += _list(row)
    if result.get("no_result"):
        lines += ["", "## Runs that are no result", ""]
        lines += [f"- {row['list_id']}, {row['run_id']}: {row['no_result']}" for row in result["no_result"]]
    if result.get("exposures"):
        lines += ["", "## Who saw a list before the pipeline ran", ""]
        lines += [f"- {'all lists' if row['list_id'] == 'all' else row['list_id']}, {row['date']}: {row['who']} {row['saw']}" for row in result["exposures"]]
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
