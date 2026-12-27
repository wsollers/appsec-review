"""Status, confidence and score of one CVE for one library instance."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import math
import re

from .analysis import ABSENT, FOUND, INLINED, MAYBE_INLINED
from .ends import SHOWN
from .functions import FUNCTION
from .inventory import PROVEN
from .linkage import CONTAINS, STRING_ONLY, Instance

ATTACKER, UNPROVEN, TRUSTED = "reachable_attacker_input", "reachable_input_unproven", "reachable_trusted_input"
PRESENT, CODE_ABSENT, NOT_PRESENT, FIXED = "present_reachability_unknown", "version_match_code_absent", "not_present", "fixed"
STATUSES = (ATTACKER, UNPROVEN, TRUSTED, PRESENT, CODE_ABSENT, NOT_PRESENT, FIXED)
NOT_IN_BINARY = "compiled_but_in_no_checked_binary"
REACHABLE = frozenset((ATTACKER, UNPROVEN, TRUSTED))
_LEVELS = ("low", "medium", "high")
_BIG_ENDIAN = re.compile(r"\bbig[- ]endian\b", re.IGNORECASE)
_UNSURE = frozenset(("inferred", "ambiguous", "folded"))


def _has_path(trace: Mapping | None, *, source: bool = False) -> bool:
    if not trace or not trace["first_caller_count"] or trace["shared_address_only"]:
        return False
    return not source or any(path["weakest_edge"] not in _UNSURE for path in trace["paths"])


def judge(instance: Instance, details: Mapping, code: Mapping, trace: Mapping | None, *, shipping: bool = False,
          patch: Mapping | None = None, description: str = "") -> dict:
    """One status with its reasons. Missing data never makes it better."""
    limits: list[tuple[int, str]] = []
    if instance.version_state != PROVEN:
        limits.append((1, f"the version is {instance.version_state}: {instance.version_reason}"))
    if code["state"] == "absent":
        return _verdict(CODE_ABSENT, code["reason"], [*limits, (1, "an absent pattern is not a proof of safety")])
    if code["state"] == "fixed_pattern":
        return _verdict(FIXED, code["reason"], limits)
    binary, source = (trace or {}).get("binary"), (trace or {}).get("source")
    limits += _patch_limits(patch or {})
    if instance.conditions and "always" not in instance.conditions:
        limits.append((1, "the build recipe links it only when: " + "; ".join(instance.conditions[:4])))
    if not instance.binary and NOT_IN_BINARY in instance.gaps:
        return _verdict(PRESENT, "it was compiled, but no binary that was checked contains it", [*limits, (0, "no binary")],
                        library_reached=_has_path(source, source=True), unknown_because="in_no_checked_binary")
    if instance.linkage == STRING_ONLY:
        return _verdict(PRESENT, "the binary has a text of the library, but none of its functions could be found", [*limits, (0, "no function to follow")],
                        unknown_because="only_a_string")
    if details["level"] != FUNCTION:
        reached = _has_path(binary) or _has_path(source, source=True)
        reason = ("the advisory names only a file" if details["level"] == "file" else "no vulnerable function is known") + (
            "; product code calls into " + ("that file" if details["level"] == "file" else "the library") if reached else "")
        return _verdict(PRESENT, reason, [*limits, (0, "no function to follow")], library_reached=reached,
                        unknown_because="only_a_file_named" if details["level"] == "file" else
                        "no_function_known_but_library_called" if reached else "no_function_known")
    where = (trace or {}).get("where", {})
    if where and all(value == ABSENT for value in where.values()) and instance.linkage in CONTAINS and not details["also_named"]:
        return _verdict(NOT_PRESENT, f"complete symbols of this binary hold neither {', '.join(sorted(where))} nor an inlined copy", limits)
    if details["only_if_called_not_found"]:
        text = "only programs that call this are affected, and it wasn't found: " + ", ".join(details["only_if_called_not_found"])
        if not details["only_if_called"]:
            return _verdict(PRESENT, text, [*limits, (0, "no function to follow")], unknown_because="caller_condition_not_found")
        limits.append((1, text))
    if any(item["confidence"] != "high" for item in details["functions"]):
        limits.append((1, "the function name was taken from a word in the description"))
    if where and not {FOUND, INLINED} & set(where.values()):
        limits.append((0, "the function may only be inlined" if MAYBE_INLINED in where.values() else "the binary's symbols don't show the function"))
    if binary and _BIG_ENDIAN.search(description):
        limits.append((0, "the advisory is about big-endian machines, and this binary is for a little-endian one"))
    if not shipping:
        limits.append((1, "not checked in a shipping binary"))
    if instance.gaps:
        limits.append((1, "linkage has gaps: " + ", ".join(sorted(instance.gaps))))
    seen_binary, seen_source = _has_path(binary), _has_path(source, source=True)
    if not (seen_binary or seen_source):
        shared = next((side for side in (binary, source) if side and side["shared_address_only"]), None)
        if shared:
            return _verdict(PRESENT, "calls only reach an address that the linker gave to several functions with the same code, so they may mean another one; "
                            "calls through unknown pointers can't be excluded", [*limits, (0, "no path")], unknown_because="shared_address_only")
        why = f"no caller of {', '.join(sorted(where)[:3])} outside the library was found" if binary or source else "neither the binary nor the source could be followed"
        return _verdict(PRESENT, f"{why}; calls through unknown pointers can't be excluded", [*limits, (0, "no path")],
                        unknown_because="no_caller_found" if binary or source else "not_followed")
    if seen_binary:
        weakest = _best_edge(binary)
        if weakest in _UNSURE:
            limits.append((0, "the path rests on an address that is only passed around"))
        elif weakest == "table":
            limits.append((1, "the path goes through a function table"))
    if not seen_source:
        limits.append((1, "only the binary shows the path"))
    elif not seen_binary:
        limits.append((0, "only the source shows the path"))
    sides = [side for side, seen in ((binary, seen_binary), (source, seen_source)) if seen]
    if not any(side["program_starts"] for side in sides):
        limits.append((1, "the path starts at a function whose caller isn't known, and not at a program start"))
    shown = [side for side in sides if side["input"]["verdict"] == SHOWN]
    chosen = shown[0] if shown else sides[0]
    return _verdict(ATTACKER if shown else UNPROVEN, chosen["input"]["reason"], limits,
                    library_reached=True, input_shown_in=[name for name, side in (("binary", binary), ("source", source)) if side in shown])


def _patch_limits(patch: Mapping) -> Iterable[tuple[int, str]]:
    """Reasons to doubt that the code is still the vulnerable release."""
    if patch.get("mentions_cve"):
        yield 0, "the compiled source mentions this CVE, so a fix may be in it"
    if patch.get("changed_files"):
        yield 0, "the file with the vulnerable function was changed against the official release"
    elif patch.get("state") == "modified":
        yield 1, "other files of this copy were changed against the official release"
    elif patch.get("state") != "unmodified":
        yield 1, "can't tell whether a fix was applied by hand: " + patch.get("reason", "no source of this copy")


def _best_edge(trace: Mapping) -> str:
    order = ("direct", "import", "code_graph", "name", "table", "ambiguous", "inferred", "folded")
    return min((path["weakest_edge"] for path in trace["paths"]), key=order.index, default="inferred")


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
