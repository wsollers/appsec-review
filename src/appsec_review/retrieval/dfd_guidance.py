"""Resolve only exact operator-catalog wording; target-derived prose is never recoverable here."""
from collections.abc import Mapping
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re

from appsec_review.machine_faults import raise_machine_fault

from .model import sanitize_producer_data


_DIRECTORY = Path(__file__).resolve().parents[3] / "data/reference/threat-model"
_FIELDS = ("supplier_role", "missing_fact", "unmapped_reason")
_LIMIT = 1024 * 1024


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@lru_cache(maxsize=4)
def _catalog(directory: Path, templates_pin: str, crosswalk_pin: str):
    def read(filename, pin):
        with (directory / filename).open("rb") as stream:
            data = stream.read(_LIMIT + 1)
        if len(data) > _LIMIT or hashlib.sha256(data).hexdigest() != pin:
            raise ValueError("DFD reference pin unavailable")
        return json.loads(data)

    try:
        templates = read("threat-templates.json", templates_pin)
        crosswalk = read("threat-crosswalk.json", crosswalk_pin)
        if (templates["schema"] != "appsec-review/threat-templates/1"
                or crosswalk["schema"] != "appsec-review/threat-crosswalk/1"):
            return None
        records = {_digest(t["template_id"]): (
                       t["obligations"], crosswalk["templates"][t["template_id"]]["control_selection"])
                   for t in (*templates["templates"], *templates["element_templates"])}
        return crosswalk["control_release"], records
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise_machine_fault(exc)
        return None


def _pinned_catalog(pins):
    if isinstance(pins, Mapping):
        keys = [pins.get(k) for k in ("threat_templates_sha256", "crosswalk_sha256")]
        if all(isinstance(k, str) and re.fullmatch(r"[0-9a-f]{64}", k) for k in keys):
            return _catalog(_DIRECTORY, *keys)
    return None


def guidance_available(pins) -> bool:
    """Availability affects the bytes written and so must participate in the shard fingerprint."""
    return _pinned_catalog(pins) is not None


def _wording(binding, assessment):
    catalog = _pinned_catalog(binding)
    if not catalog or not isinstance(binding.get("template_key"), str) or binding["template_key"] not in catalog[1]:
        return {}
    release, records = catalog
    obligations, selection = records[binding["template_key"]]
    expected = assessment.get("expected")
    if expected is None:
        if selection["requirements"]:
            return {}
    elif (not isinstance(expected, Mapping) or expected.get("release") != release["release"]
          or expected.get("release_sha256") != release["sha256"]
          or expected.get("failure_mode") not in selection["requirements"].get(str(expected.get("requirement_id")), ())):
        return {}
    wording = {"supplier_role": selection["supplier_role"], "unmapped_reason": selection.get("unmapped_reason")}
    subjects = binding.get("subjects")
    if assessment.get("state") == "cannot_verify":
        if binding.get("unresolved_citation") is True and expected is not None:
            wording["missing_fact"] = (f"Supply resolving evidence for {expected['requirement_id']} on this operation. "
                                       + " ".join(obligations))
        elif _subject_ids(subjects):
            wording["missing_fact"] = f"For {', '.join(subjects)}: {' '.join(obligations)}"
    return wording


def _subject_ids(subjects):
    return (isinstance(subjects, (list, tuple)) and 0 < len(subjects) <= 64
            and all(isinstance(s, str) and re.fullmatch(r"(?:flow|proc|store|ext):[0-9a-f]{16}", s) for s in subjects))


def bind_guidance(pins, threat, assessment):
    """Do not publish a digest of unknown (possibly target-derived) text."""
    expected = assessment.get("expected")
    mode = expected["failure_mode"] if expected is not None else None
    protected_mode = mode is not None and sanitize_producer_data(mode) == "<redacted>"
    protected = [k for k in _FIELDS if isinstance(assessment.get(k), str)
                 and sanitize_producer_data(assessment[k]) == "<redacted>"]
    template = threat.get("template_id")
    if not (protected or protected_mode) or not isinstance(template, str) or not isinstance(pins, Mapping):
        return (None if protected_mode else mode), {}
    binding = {k: pins.get(k) for k in ("threat_templates_sha256", "crosswalk_sha256")}
    binding["template_key"] = _digest(template)
    subjects = threat.get("flow_ids") or threat.get("element_ids")
    if "missing_fact" in protected and _subject_ids(subjects):
        binding["subjects"] = subjects
    wording = _wording(binding, assessment)
    if ("missing_fact" in protected and expected is not None and assessment["state"] == "cannot_verify"
            and wording.get("missing_fact") != assessment["missing_fact"]):
        binding["unresolved_citation"] = True
        wording = _wording(binding, assessment)
    matched = {k: _digest(wording[k]) for k in protected if wording.get(k) == assessment[k]}
    return (mode if wording or not protected_mode else None), (
        {"public_guidance": {**binding, "fields": matched}} if matched else {})


def restore_guidance(payload):
    """Return installed public wording only on both file-pin and per-field digest agreement."""
    binding = payload.pop("public_guidance", None)
    protected = [k for k in _FIELDS if payload.get(k) == "<redacted>"]
    if not protected:
        return
    wording = _wording(binding, payload)
    digests = binding.get("fields") if isinstance(binding, Mapping) else None
    for k in protected:
        candidate = wording.get(k)
        if isinstance(candidate, str) and isinstance(digests, Mapping) and digests.get(k) == _digest(candidate):
            payload[k] = candidate
        else:
            payload.setdefault("guidance_gaps", []).append(
                f"{k}: exact public wording unavailable; consult this attempt's threat-model.json")
