"""Status, confidence and score of one CVE for one library instance."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import math
import re

from .analysis import ABSENT, FOUND, INLINED, MAYBE_INLINED
from .ends import SHOWN, TRUSTED_INPUT
from .functions import FIX_COMMIT, FUNCTION
from .inventory import PROVEN
from .linkage import CONTAINS, STRING_ONLY, Instance
from .reverse import UNSURE

ATTACKER, UNPROVEN, TRUSTED = "reachable_attacker_input", "reachable_input_unproven", "reachable_trusted_input"
PRESENT, CONDITION, CODE_ABSENT = "present_reachability_unknown", "condition_not_met", "version_match_code_absent"
NOT_PRESENT, FIXED = "not_present", "fixed"
STATUSES = (ATTACKER, UNPROVEN, TRUSTED, PRESENT, CONDITION, CODE_ABSENT, NOT_PRESENT, FIXED)
CANDIDATES_ABSENT, POSSIBLE_CALLERS, NO_CALLER = "candidate_functions_absent", "only_possible_callers", "no_caller_found"
_ASKABLE = frozenset((POSSIBLE_CALLERS, NO_CALLER, "shared_address_only", "not_followed"))
NOT_IN_BINARY = "compiled_but_in_no_checked_binary"
REACHABLE = frozenset((ATTACKER, UNPROVEN, TRUSTED))
_LEVELS = ("low", "medium", "high")
_BIG_ENDIAN = re.compile(r"\bbig[- ]endian\b", re.IGNORECASE)
_POSSIBLE = {"inferred": "only the address is passed on there, or the function may be inlined",
             "ambiguous": "the source has several functions of that name", "folded": "the linker gave the address to several functions"}


def _has_path(trace: Mapping | None) -> bool:
    """Whether product code calls it by real calls or through a table. A pointer that somebody holds is no call."""
    return bool(trace and trace["first_caller_count"]) and not trace["shared_address_only"] and trace["best_edge"] not in UNSURE


def judge(instance: Instance, details: Mapping, code: Mapping, trace: Mapping | None, *, shipping: bool = False,
          patch: Mapping | None = None, description: str = "", condition: Mapping | None = None,
          more_limits: Iterable[tuple[int, str]] = ()) -> dict:
    """One status with its reasons. Missing data never makes it better."""
    limits: list[tuple[int, str]] = list(more_limits)
    if instance.version_state != PROVEN:
        limits.append((1, f"the version is {instance.version_state}: {instance.version_reason}"))
    if code["state"] == "absent":
        return _verdict(CODE_ABSENT, code["reason"], [*limits, (1, "an absent pattern is not a proof of safety")])
    if code["state"] == "fixed_pattern":
        return _verdict(FIXED, code["reason"], limits)
    if condition is not None:
        return _verdict(CONDITION, f"{condition['text']}, and {condition['evidence']}", limits, condition=dict(condition))
    binary, source = (trace or {}).get("binary"), (trace or {}).get("source")
    elsewhere = bool(binary and source and source["first_caller_count"] and not binary["first_caller_count"])
    if elsewhere:  # this binary was followed and nobody calls it there: the callers in the source are part of other binaries
        source = None
    limits += _patch_limits(patch or {}, code)
    if instance.conditions and "always" not in instance.conditions:
        limits.append((1, "the build recipe links it only when: " + "; ".join(instance.conditions[:4])))
    if not instance.binary and NOT_IN_BINARY in instance.gaps:
        return _verdict(PRESENT, "it was compiled, but no binary that was checked contains it", [*limits, (0, "no binary")],
                        library_reached=_has_path(source), unknown_because="in_no_checked_binary")
    if instance.linkage == STRING_ONLY:
        return _verdict(PRESENT, "the binary has a text of the library, but none of its functions could be found", [*limits, (0, "no function to follow")],
                        unknown_because="only_a_string")
    if details["level"] != FUNCTION:
        unnamed = "fix_functions_not_in_this_copy" if details["fix"].get("all_names_known") else "fix_functions_not_in_symbols"
        reached = _has_path(binary) or _has_path(source)
        fix = details["fix"]
        reason = ("the advisory names only a file" if details["level"] == "file" else "no vulnerable function is known") + (
            "; product code calls into " + ("that file" if details["level"] == "file" else "the library") if reached else "")
        return _verdict(PRESENT, reason, [*limits, (0, "no function to follow")], library_reached=reached,
                        function_unknown_because=unnamed if fix["state"] == "candidates" else fix["state"],
                        unknown_because="only_a_file_named" if details["level"] == "file" else
                        "no_function_known_but_library_called" if reached else "no_function_known")
    where = (trace or {}).get("where", {})
    candidates = any(item.get("basis") == FIX_COMMIT for item in details["functions"])
    absent = where and all(value == ABSENT for value in where.values()) and instance.linkage in CONTAINS
    if absent and candidates:
        return _verdict(PRESENT, f"the fix changed {', '.join(sorted(where))}, which this binary doesn't hold; the fault may be in other code",
                        [*limits, (0, "no function to follow")], unknown_because=CANDIDATES_ABSENT)
    if absent and not details["also_named"]:
        return _verdict(NOT_PRESENT, f"complete symbols of this binary hold neither {', '.join(sorted(where))} nor an inlined copy", limits)
    if details["only_if_called_not_found"]:
        text = "only programs that call this are affected, and it wasn't found: " + ", ".join(details["only_if_called_not_found"])
        if not details["only_if_called"]:
            return _verdict(PRESENT, text, [*limits, (0, "no function to follow")], unknown_because="caller_condition_not_found")
        limits.append((1, text))
    if candidates:
        limits.append((min(_LEVELS.index(item["confidence"]) for item in details["functions"]),
                       "the function was taken from the fix commit: the fix changed it, which doesn't show that the fault is in it"))
    elif any(item["confidence"] != "high" for item in details["functions"]):
        limits.append((1, "the function name was taken from a word in the description"))
    if where and not {FOUND, INLINED} & set(where.values()):
        limits.append((0, "the function may only be inlined" if MAYBE_INLINED in where.values() else "the binary's symbols don't show the function"))
    if binary and _BIG_ENDIAN.search(description):
        limits.append((0, "the advisory is about big-endian machines, and this binary is for a little-endian one"))
    if not shipping:
        limits.append((1, "not checked in a shipping binary"))
    if instance.gaps:
        limits.append((1, "linkage has gaps: " + ", ".join(sorted(instance.gaps))))
    seen_binary, seen_source = _has_path(binary), _has_path(source)
    if not (seen_binary or seen_source):
        shared = next((side for side in (binary, source) if side and side["shared_address_only"]), None)
        if shared:
            return _verdict(PRESENT, "calls only reach an address that the linker gave to several functions with the same code, so they may mean another one; "
                            "calls through unknown pointers can't be excluded", [*limits, (0, "no path")], unknown_because="shared_address_only")
        # A binary that was followed settles which of several same-named functions the source means.
        possible = [side for side in (binary, source) if side and side["first_caller_count"] and not (binary and side["best_edge"] == "ambiguous")]
        if possible:
            steps = [step for side in possible for step in _open_steps(side)]
            at = f" from {steps[0]['from']} to {steps[0]['to']}" if steps else ""
            why = sorted({_POSSIBLE[side["best_edge"]] for side in possible})
            return _verdict(PRESENT, f"a way from product code leads there, but its step{at} isn't a proven call: {'; '.join(why)}",
                            [*limits, (0, "no path")], unknown_because=POSSIBLE_CALLERS, open_steps=steps)
        others = (binary or {}).get("possible_callers")
        why = f"no caller of {', '.join(sorted(where)[:3])} outside the library was found" if binary or source else "neither the binary nor the source could be followed"
        if elsewhere:
            why += " in this binary; the source has callers, but none of their calls is in it"
        return _verdict(PRESENT, f"{why}; {_open_ways(others)}", [*limits, (0, "no path")],
                        unknown_because=NO_CALLER if binary or source else "not_followed", **({"possible_callers": others} if others else {}))
    if seen_binary:
        if binary["best_edge"] == "table":
            limits.append((1, "the path goes through a function table"))
    if not seen_source:
        limits.append((1, "only the binary shows the path"))
    elif not seen_binary:
        limits.append((0, "only the source shows the path"))
    sides = [side for side, seen in ((binary, seen_binary), (source, seen_source)) if seen]
    if not any(side["program_starts"] for side in sides):
        limits.append((1, "the path starts at a function whose caller isn't known, and not at a program start"))
    ways = [path for side in sides for path in side["paths"]]
    if ways and all(path["weakest_edge"] in UNSURE for path in ways):
        limits.append((1, "the product calls the library, but each way written here from a program start to that call has a step that isn't proven"))
    shown = [side for side in sides if side["input"]["verdict"] == SHOWN]
    trusted = [side for side in sides if side["input"]["verdict"] == TRUSTED_INPUT]
    if shown:
        status, chosen = ATTACKER, shown
    elif trusted and not any(side["input"][name] for side in sides if side not in trusted for name in ("returned_to", "possible_entries", "local_entries")):
        status, chosen = TRUSTED, trusted
        limits.append((1, "the list of input functions may be incomplete"))
    else:
        status, chosen = UNPROVEN, sides[:1]
    senders = sorted({tag for side in shown or trusted for row in side["input"]["entries"] or side["input"]["local_entries"] for tag in row["tags"]})
    return _verdict(status, chosen[0]["input"]["reason"], limits, library_reached=True,
                    input_shown_in=[name for name, side in (("binary", binary), ("source", source)) if side in shown], input_functions=senders)


def _open_steps(side: Mapping) -> list[dict]:
    """The steps that aren't proven, on the written path that needs the fewest of them."""
    open_steps = [[{"from": step["function"], "to": following["function"], "binary": step.get("binary", ""), "kind": step["to_next"]}
                   for step, following in zip(path["steps"], path["steps"][1:], strict=False) if step["to_next"] in UNSURE]
                  for path in side.get("paths", ())]
    return min((steps for steps in open_steps if steps), key=len, default=[])


def _open_ways(possible: Mapping | None) -> str:
    """Where a call could still come from, as far as the binary shows it."""
    ways = []
    if possible and possible["exported_count"]:
        ways.append("it can be called by its exported name")
    if possible and possible["table_count"]:
        ways.append("its address is in a table that no followed code reads")
    return "; ".join([*ways, "calls through unknown pointers can't be excluded"])


def askable(row: Mapping) -> bool:
    """Rows for which the whole-program source analysis can add something."""
    return row["vulnerable"]["level"] == FUNCTION and (row["status"] in (UNPROVEN, TRUSTED) or row["status"] == PRESENT and row["unknown_because"] in _ASKABLE)


def with_program_answer(row: Mapping, answer: Mapping | None) -> dict:
    """The row with the answer of the whole-program analysis. Only "reachable" changes the status."""
    if answer is None or answer["result"] != "reachable":
        return {**row, "program_answer": answer}
    changed = {key: value for key, value in row.items() if key != "unknown_because"}
    limits = [*row["confidence_limits"], "only the whole-program source analysis shows that untrusted input arrives"]
    return {**changed, "status": ATTACKER, "reason": "the whole-program source analysis shows untrusted input at the function", "library_reached": True,
            "confidence": "low" if row["confidence"] == "low" else "medium", "confidence_limits": limits,
            "input_shown_in": ["program_store"], "program_answer": answer}


def _patch_limits(patch: Mapping, code: Mapping) -> Iterable[tuple[int, str]]:
    """Reasons to doubt that the code is still the vulnerable release."""
    if patch.get("mentions_cve"):
        yield 0, "the compiled source mentions this CVE, so a fix may be in it"
    if patch.get("changed_files"):
        yield 0, "the file with the vulnerable function was changed against the official release"
    elif patch.get("state") == "modified":
        yield 1, "other files of this copy were changed against the official release"
    elif patch.get("state") != "unmodified" and not (code["state"] == "present" and code.get("commits")):  # the old code was seen there
        yield 1, "can't tell whether a fix was applied by hand: " + patch.get("reason", "no source of this copy")


def _verdict(status: str, reason: str, limits: Iterable[tuple[int, str]], **more: object) -> dict:
    limits = list(limits)
    level = min((value for value, _reason in limits), default=2)
    return {"status": status, "reason": reason, "confidence": _LEVELS[level], "confidence_limits": [text for _value, text in limits], **more}


# --- CVSS 3.x with threat and environment metrics (specification section 7) ---------------------------------

_WEIGHTS = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "UI": {"N": 0.85, "R": 0.62},
            "C": {"H": 0.56, "L": 0.22, "N": 0.0}, "E": {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91},
            "RL": {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}, "RC": {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92},
            "CR": {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}}
_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _round_up(value: float) -> float:
    whole = round(value * 100000)
    return whole / 100000 if whole % 10000 == 0 else (math.floor(whole / 10000) + 1) / 10


def environmental(vector: str | None, changes: Mapping[str, str]) -> float | None:
    """CVSS 3.0/3.1 environmental score of ``vector`` after ``changes``; ``None`` for other versions."""
    if not vector or not vector.startswith("CVSS:3."):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    metrics.update(changes)

    def value(name: str) -> str:
        changed = metrics.get("M" + name, "X")
        return metrics[name] if changed == "X" else changed

    try:
        scope = value("S")
        lost = 1.0
        for name in "CIA":
            lost *= 1 - _WEIGHTS["C"][value(name)] * _WEIGHTS["CR"][metrics.get(name + "R", "X")]
        lost = min(1 - lost, 0.915)
        if scope == "U":
            impact = 6.42 * lost
        elif metrics.get("CVSS", vector[5:8]) == "3.0":
            impact = 7.52 * (lost - 0.029) - 3.25 * (lost - 0.02) ** 15
        else:
            impact = 7.52 * (lost - 0.029) - 3.25 * (lost * 0.9731 - 0.02) ** 13
        if impact <= 0:
            return 0.0
        ease = 8.22 * _WEIGHTS["AV"][value("AV")] * _WEIGHTS["AC"][value("AC")] * _PRIVILEGES[scope][value("PR")] * _WEIGHTS["UI"][value("UI")]
        temporal = _WEIGHTS["E"][metrics.get("E", "X")] * _WEIGHTS["RL"][metrics.get("RL", "X")] * _WEIGHTS["RC"][metrics.get("RC", "X")]
        combined = impact + ease if scope == "U" else 1.08 * (impact + ease)
    except KeyError:
        return None
    return _round_up(_round_up(min(combined, 10)) * temporal)


_CHOICES = {"MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC", "MC": "XHLN", "MI": "XHLN", "MA": "XHLN",
            "CR": "XHML", "IR": "XHML", "AR": "XHML"}


def checked_environment(items: Iterable[str]) -> dict[str, str]:
    """``METRIC:VALUE`` texts as a mapping; anything that isn't a CVSS 3 environmental metric is refused."""
    found = {}
    for item in items:
        name, _colon, setting = item.partition(":")
        if len(setting) != 1 or setting not in _CHOICES.get(name, ""):
            raise ValueError(f"{item!r} is not a CVSS 3 environmental metric such as CR:H")
        found[name] = setting
    return found


def severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    return next(name for limit, name in ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (-1, "none")) if score >= limit)


def score(facts: Mapping, environment: Mapping[str, str]) -> dict:
    """Base score unchanged, plus the environmental score and each metric that was set, with its reason."""
    cvss = facts["cvss"] or {}
    changes: dict[str, str] = {}
    reasons = []
    if (facts["kev"] or {}).get("listed"):
        changes["E"] = "H"
        reasons.append("E:H, listed as exploited in KEV")
    for name, setting in sorted(environment.items()):
        changes[name] = setting
        reasons.append(f"{name}:{setting}, set by the operator")
    base = cvss.get("base_score")
    return {"cvss_base": base, "cvss_vector": cvss.get("vector"), "cvss_version": cvss.get("version"), "cvss_source": cvss.get("source"),
            "severity": severity(base), "cvss_environmental": environmental(cvss.get("vector"), changes), "environment_reasons": reasons,
            "epss": facts["epss"], "kev": facts["kev"], "weaknesses": facts["weaknesses"]}


def rank(row: Mapping) -> tuple:
    """Most urgent first."""
    scores = row["score"]
    return (STATUSES.index(row["status"]), not (scores["kev"] or {}).get("listed", False), -(scores["cvss_base"] or 0),
            -((scores["epss"] or {}).get("score") or 0), row["cve_id"], row["binary"])
