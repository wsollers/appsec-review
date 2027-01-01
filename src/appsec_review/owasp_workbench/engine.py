from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from contextvars import copy_context
import hashlib
from pathlib import PurePosixPath
import re
import threading
from typing import Any

from appsec_review.runtime.oom_guard import is_memory_retry, is_reduced_concurrency_enabled
from appsec_review.start_refusal import SteadyThreadPoolExecutor
from appsec_review.storage import canonical_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .batching import without_location
from .build_files import NOT_COMPILED
from .call_context import CallContext
from .c_subjects import CRYPTOGRAPHY, INPUT_ENTRY, LOGIN_CHECK, REMOTE_REQUEST, of_family, only_apart
from .guidance import assign, load_registry
from .known_callers import KNOWN_CALLERS
from .logged_secrets import logs_secret
from .request_code import called_function
from .observations import EARLIER_TO_CHECK
from .standards import StandardCatalog, control_records, digest


COMPONENT_ROLES = {
    "application_api_server", "web_frontend", "android_mobile", "ios_mobile",
    "authentication_identity", "cryptography_data_protection", "storage", "network",
    "platform_integration", "build_supply_chain", "deployment_operations",
    "administrative_tooling", "test_development_only",
}
APPLICATION_ROLES = {"application_api_server", "web_frontend", "authentication_identity",
                     "administrative_tooling"}
MOBILE_ROLES = {"android_mobile", "ios_mobile"}
APPLICABILITY_OUTCOMES = {
    "applicable", "not_applicable", "conditional", "cannot_determine",
    "unsupported_missing_evidence",
}
RESULT_STATUSES = {"satisfied", "not_satisfied", "not_applicable", "cannot_verify", "not_assessed"}
def _hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def package_identity(package: Mapping[str, Any]) -> str:
    """The id of a package's content, which is the same whichever attempt built it."""
    content = {key: value for key, value in package.items()
               if key not in {"package_id", "guidance", "guidance_by_role", KNOWN_CALLERS}}  # The last is never sent.
    if "retrieval_manifest" in content:
        content["retrieval_manifest"] = without_location(content["retrieval_manifest"])
    return f"package-{_hash(content)[:24]}"


def _citation_valid(citation: Mapping[str, Any]) -> bool:
    source = str(citation.get("source_identity", ""))
    artifact = str(citation.get("artifact_sha256", ""))
    lines = citation.get("lines")
    return (bool(source) and len(artifact) == 64 and all(character in "0123456789abcdef" for character in artifact)
            and isinstance(lines, list) and len(lines) == 2 and all(type(value) is int and value >= 1 for value in lines)
            and lines[1] >= lines[0])


CLASSIFICATION_SCHEMA = "appsec-review/component-classification/2"
APPLICABILITY_RULE = "applicability-rules/4"
WORK_SCHEMA = "appsec-review/validation-work/1"
# T-5008: the control family a target class admits. A component without the class gets every selected
# control of the family as not_applicable, citing the class assignment; no batch is dispatched for it.
FAMILY_TARGET_CLASSES = {"ASVS": "target:web-api", "MASVS": "target:mobile"}
# Run 2026-11-16-0005 (D3): a non-HTTP network listener (target:network-service) admits only the
# transport-agnostic ASVS 5.0 chapters, named by chapter id in the ingested catalog: V1 Encoding and
# Sanitization (its V1.4 holds the memory-safety controls ASVS 4.0 kept at V5.4), V2 Validation and
# Business Logic, V5 File Handling, V7 Session Management and V16 Security Logging and Error Handling.
# The chapters in ``APART_CHAPTERS`` apply as well: V6 Authentication, V8 Authorization, V11 Cryptography and
# V12 Secure Communication (its question is about certificate checks). Each is admitted with a chapter set of
# its own, so that the rows and batches of the other chapters, and with them the answers already paid for, stay
# as they are. Its C/C++ functions come from one recogniser family with places of its own in the evidence.
# The ``WEB_ONLY_CHAPTERS`` are about browsers, web services, OAuth and WebRTC and stay not_applicable with the
# class cited. Every other chapter applies to a network service but has no reviewed question for one: it is
# unresolved, never not_applicable.
FAMILY_PARTIAL_TARGET_CLASSES: Mapping[str, Mapping[str, frozenset[str]]] = {
    "ASVS": {"target:network-service": frozenset({"V1", "V2", "V5", "V7", "V16"})},
}
APART_CHAPTERS: Mapping[str, str] = {"V6": LOGIN_CHECK, "V8": REMOTE_REQUEST, "V11": CRYPTOGRAPHY,
                                    "V12": CRYPTOGRAPHY}
WEB_ONLY_CHAPTERS = frozenset({"V3", "V4", "V10", "V17"})
_NETWORK_FACETS = frozenset({"mechanism:http", "mechanism:networked-listener", "mechanism:rpc"})
UNRESOLVED_OUTCOMES = frozenset({"cannot_determine", "unsupported_missing_evidence"})


def chapter_of(control_id: str) -> str:
    """The ASVS chapter id of a control id (``V1.4.2`` -> ``V1``)."""
    return str(control_id).split(".", 1)[0]


def _chapter_order(chapter: str) -> tuple[int, str]:
    digits = "".join(character for character in chapter if character.isdigit())
    return (int(digits) if digits else 0, chapter)


def class_admission(family: str, control_id: str, classes: set[str]
                    ) -> tuple[bool, str | None, frozenset[str] | None]:
    """``(admitted, basis_class, admitted_chapters)`` of one control for a component's target classes.

    The full class admits every chapter (``admitted_chapters`` is None); a partial class admits only
    its chapters, those of ``APART_CHAPTERS`` each with a chapter set of its own; no class admits nothing.
    A family with no gate is admitted with no basis.
    """
    required = FAMILY_TARGET_CLASSES.get(family)
    if required is None:
        return True, None, None
    if required in classes:
        return True, required, None
    for partial, chapters in sorted(FAMILY_PARTIAL_TARGET_CLASSES.get(family, {}).items()):
        if partial in classes:
            if family == "ASVS" and chapter_of(control_id) in APART_CHAPTERS:
                return True, partial, frozenset({chapter_of(control_id)})
            return chapter_of(control_id) in chapters, partial, chapters
    return False, None, None


def _partial_chapters(family: str, basis: str) -> list[str]:
    chapters = FAMILY_PARTIAL_TARGET_CLASSES[family][basis] | (APART_CHAPTERS.keys() if family == "ASVS" else set())
    return sorted(chapters, key=_chapter_order)


def _receives_requests(tags: Iterable[str], graph_context: Iterable[Mapping[str, Any]]) -> bool:
    """Whether accepted facts show that a component gets data from another machine.

    That is a tag for a listener, an HTTP or a remote-procedure mechanism, which declared entry points carry as
    well, or a remote entry point in the code graph that a recorded build does not leave out.
    """
    if _NETWORK_FACETS.intersection(tags):
        return True
    for record in graph_context:
        if not isinstance(record, Mapping) or record.get("kind") != "entry_point":
            continue
        context = record.get("context")
        result = context.get("result") if isinstance(context, Mapping) else None
        if (isinstance(result, Mapping) and result.get("source_class") == "remote"
                and result.get("build_membership") != NOT_COMPILED):
            return True
    return False


def _unsupported_source(component: Mapping[str, Any]) -> bool:
    """D2: accepted sources exist but no recogniser reads any of them, and no evidence was selected."""
    support = component.get("source_support")
    return (isinstance(support, Mapping) and support.get("evidence_count") == 0
            and support.get("supported_files") == 0 and int(support.get("unsupported_files") or 0) > 0)


def _procedure_languages(component: Mapping[str, Any]) -> tuple[str, ...] | None:
    """The recogniser languages of the component's accepted sources, or None when unrecorded."""
    support = component.get("source_support")
    if isinstance(support, Mapping) and isinstance(support.get("languages"), list):
        return tuple(str(item) for item in support["languages"])
    return None


def _language_label(languages: Sequence[str]) -> str:
    from .subject_selection import LANGUAGE_LABELS
    return " or ".join(LANGUAGE_LABELS.get(item, item) for item in languages)
# Collation facets and classes (docs/architecture/collation-pass.md) to the control roles the catalogs
# name. The workbench keeps no classifier of its own: a role exists only when a tag establishes it.
FACET_COMPONENT_ROLES: Mapping[str, tuple[str, ...]] = {
    "role:auth": ("authentication_identity",), "role:session": ("authentication_identity",),
    "role:authorization": ("authentication_identity",),
    "role:storage": ("storage",), "state:persistent-store": ("storage",),
    "role:crypto": ("cryptography_data_protection",), "asset:keys": ("cryptography_data_protection",),
    "asset:credentials": ("cryptography_data_protection",),
    "mechanism:http": ("application_api_server", "network"), "mechanism:rpc": ("application_api_server", "network"),
    "mechanism:networked-listener": ("network",), "target:web-api": ("application_api_server",),
    "target:network-service": ("network",),
    "component:android-mobile": ("android_mobile",), "component:ios-mobile": ("ios_mobile",),
    "role:build-glue": ("build_supply_chain",), "exposure:build-time": ("build_supply_chain",),
    "target:build-tooling": ("build_supply_chain",),
    "role:test": ("test_development_only",), "target:test-only": ("test_development_only",),
}
_TAG = re.compile(r"^[a-z][a-z0-9-]*(?::[a-z0-9][a-z0-9.-]*){1,3}$")
_NO_CLASS = "collation assigned no target class to this component; applicability cannot be determined"
_CLASS_NOT_READ = "target class not read: routing cap omitted tag records; applicability cannot be determined"
_NO_CLASS_NETWORK = ("collation assigned no target class to this component, but accepted facts show that it receives "
                     "data over a network; only the controls of a network service are asked, the rest cannot be "
                     "determined")
_CLASS_GAPS = (_NO_CLASS, _CLASS_NOT_READ)
_MAX_NAMED_COMPONENTS = 40
INHERITED_BASIS = "inherited"
# A network service only through a linked library, a class of the reviewed code or a declared message handler
# (``service_classes``, ``listening_calls``).
SERVICE_BASES = frozenset({"linked-listener", "listening-call", "message-handler"})
_ROUTING_BASES = frozenset({"declared", "invoked", "derived", "reported"})
_FACET_NAMESPACES = frozenset({"role", "exposure", "trust", "mechanism", "asset", "state"})


def _routing_tag(record: Any) -> tuple[str, str] | None:
    """``(tag, basis)`` of one accepted routing record, or None when it establishes nothing.

    The entity ``name`` carries the tag: the index sanitizer redacts payload strings that look like
    secrets (``asset:credentials``). Only a grammatical tag with a recorded basis counts.
    """
    if not isinstance(record, Mapping) or not isinstance(record.get("basis"), str) \
            or record["basis"] not in _ROUTING_BASES:
        return None
    for key in ("name", "tag"):
        value = record.get(key)
        if isinstance(value, str) and _TAG.match(value):
            return value, str(record["basis"])
    return None


def classify_components(
    components: Sequence[Mapping[str, Any]], *,
    max_components: int = 128,
    assessment_mode: str = "qualification",
) -> tuple[dict[str, Any], ...]:
    """Read each component's target class and control roles from its accepted collation tags.

    No target tree is read and nothing is inferred: ``target:*`` and facet assignments of the tags
    index (``routing_context``) are the only source, each cited by identity and assignment id. A
    component without a target class is ``low`` confidence and records the gap; it never guesses.
    ``inherited_target_classes`` (:mod:`.linked_classes`) are the classes of the programs that contain a
    library; each is cited with its program and the build facts, and adds no role. ``service_evidence``
    (:mod:`.service_classes`) does the same for a program that listens through a linked library or declares
    message handlers.
    """
    if not 1 <= len(components) <= max_components:
        raise ValueError("component characterization input exceeds its configured bound")
    seen: set[str] = set()
    results = []
    for raw in components:
        component_id = str(raw.get("component_id", ""))
        project_id = str(raw.get("project_id", ""))
        if not component_id or not project_id or component_id in seen:
            raise ValueError("component/project identities must be present and unique")
        seen.add(component_id)
        citations = [dict(value) for value in raw.get("evidence", ()) if isinstance(value, Mapping)]
        if not citations or any(not (
                value.get("schema") == "appsec-review/owasp-evidence-reference/1"
                if assessment_mode == "assessment" else _citation_valid(value)) for value in citations):
            raise ValueError(f"component {component_id} lacks resolving evidence citations")
        routing = list(raw.get("routing_context", ()))
        tag_citations: list[dict[str, Any]] = []
        seen_citations: set[tuple[str, str, str, str]] = set()
        tags: dict[str, str] = {}
        basis_rank = {"derived": 0, "declared": 1, "invoked": 2, "reported": 3}
        for record in routing:
            parsed = _routing_tag(record)
            if parsed is None:
                continue
            tag, basis = parsed
            namespace = tag.split(":", 1)[0]
            if namespace == "target" and basis != "derived":
                continue  # a class is only ever derived by collation
            if namespace not in _FACET_NAMESPACES and namespace != "target" and tag not in FACET_COMPONENT_ROLES:
                continue
            if tag not in tags or basis_rank.get(basis, 99) < basis_rank.get(tags[tag], 99):
                tags[tag] = basis
            subject = record.get("subject") if isinstance(record.get("subject"), Mapping) else {}
            assignment_id = record.get("assignment_id") if isinstance(record.get("assignment_id"), str) else None
            resolved_aid = assignment_id or subject.get("assignment_id")
            citation_key = (tag, basis, str(record.get("identity") or ""), str(resolved_aid or ""))
            if citation_key not in seen_citations:
                seen_citations.add(citation_key)
                tag_citations.append({"tag": tag, "basis": basis, "identity": record.get("identity"),
                                      "assignment_id": resolved_aid,
                                      "usage": "routing_only"})
        inherited = [item for item in raw.get("inherited_target_classes", ()) if item["tag"] not in tags]
        for item in inherited:
            tag_citations.append({
                "tag": item["tag"], "basis": INHERITED_BASIS, "identity": None,
                "assignment_id": f"contained in program {item['program']} ({', '.join(item['program_components'])})",
                "usage": "routing_only", **{key: item[key] for key in (
                    "program", "program_components", "program_count", "program_class_basis", "facts")}})
        for item in raw.get("service_evidence", ()):
            if item["tag"] not in tags:
                inherited.append(item)
                tag_citations.append({"tag": item["tag"], "basis": item["basis"], "identity": None,
                                      "assignment_id": item["label"], "usage": "routing_only",
                                      **{key: value for key, value in item.items() if key not in {"tag", "basis", "label"}}})
        target_classes = sorted({tag for tag in tags if tag.startswith("target:")} | {item["tag"] for item in inherited})
        facets = sorted(tag for tag in tags if tag.split(":", 1)[0] in _FACET_NAMESPACES)
        roles: set[str] = set()
        reasons: list[str] = []
        for tag in sorted(tags):
            mapped = FACET_COMPONENT_ROLES.get(tag)
            if mapped:
                roles.update(mapped)
                reasons.append(f"accepted {tags[tag]} tag {tag} routes the roles {', '.join(mapped)}; "
                               "it is not control proof or deployment evidence")
        if "target:mobile" in tags and not roles & MOBILE_ROLES:
            roles.update(MOBILE_ROLES)
            reasons.append("target:mobile without a platform tag routes both mobile roles; the platform is unknown")
        # D9: a class the routing cap kept from being read is an unread class, not an unassigned one.
        unread = bool(raw.get("tag_records_omitted")) or raw.get("tag_scan_complete") is False
        gaps = list(raw.get("gaps", ()))
        network = not target_classes and _receives_requests(tags, raw.get("graph_context", ()))
        if not target_classes:
            gaps.append(_NO_CLASS_NETWORK if network else _CLASS_NOT_READ if unread else _NO_CLASS)
        result = {
            "schema": CLASSIFICATION_SCHEMA,
            "target_id": str(raw.get("target_id", "target")),
            "project_id": project_id,
            "component_id": component_id,
            "target_classes": target_classes,
            "facets": facets,
            "roles": sorted(roles),
            "confidence": "high" if target_classes else "low",
            "reasons": reasons,
            "tag_citations": sorted(tag_citations, key=lambda item: (item["tag"], str(item["identity"]))),
            "evidence": citations,
            "assessment_mode": assessment_mode,
            "routing_context": routing,
            "graph_context": list(raw.get("graph_context", ())),
            "source_support": dict(raw["source_support"]) if isinstance(raw.get("source_support"), Mapping) else None,
            "target_class_unread": bool(unread and not target_classes),
            **({"network_evidence": True} if network else {}),
            **({"target_class_links": dict(raw["target_class_links"])} if raw.get("target_class_links") else {}),
            **({"class_gap": dict(raw["class_gap"])} if raw.get("class_gap") and not target_classes else {}),
            "evidence_fingerprint": raw.get("evidence_fingerprint"),
            "limitations": list(raw.get("limitations", ())),
            "ambiguity": list(gaps),
            "negative_evidence_limits": [
                "absence from accepted bounded indexes is not evidence that a role or class is absent"
            ],
            "gaps": gaps,
            "input_fingerprint": _hash(raw),
        }
        if assessment_mode == "assessment":
            from .assessment import _semantic
            result["input_fingerprint"] = _hash(_semantic(raw))
            result["classification_fingerprint"] = _hash(_semantic(result))
        else:
            result["classification_fingerprint"] = _hash(result)
        results.append(result)
    return tuple(sorted(results, key=lambda item: (item["project_id"], item["component_id"])))


def classification_gaps(classifications: Sequence[Mapping[str, Any]]) -> list[str]:
    """The gaps of all components, each stated once.

    A missing target class is worded the same for every component, so it becomes one line that names the
    components, with the number of supported source files that were therefore not assessed.
    """
    result = {gap for item in classifications for gap in item.get("gaps", ()) if gap not in _CLASS_GAPS}
    for text in _CLASS_GAPS:
        found = sorted(((int((item.get("source_support") or {}).get("supported_files") or 0),
                         str(item["component_id"])) for item in classifications if text in item.get("gaps", ())),
                       key=lambda pair: (-pair[0], pair[1]))
        if found:
            named = ", ".join(f"{component} ({count})" for count, component in found[:_MAX_NAMED_COMPONENTS])
            more = len(found) - _MAX_NAMED_COMPONENTS
            result.add(f"{text}; {len(found)} of {len(classifications)} components are not assessed for this reason, "
                       f"with {sum(count for count, _ in found)} supported source files (files per component): {named}"
                       + (f"; {more} more" if more > 0 else ""))
    reasons: dict[str, list[str]] = {}
    for item in classifications:
        if gap := item.get("class_gap"):
            detail = f" ({gap['detail']})" if gap.get("detail") else ""
            reasons.setdefault(gap["reason"], []).append(f"{item['component_id']}{detail}")
    for reason, names in reasons.items():
        more = len(names) - _MAX_NAMED_COMPONENTS
        result.add(f"no target class because {reason}: {', '.join(sorted(names)[:_MAX_NAMED_COMPONENTS])}"
                   + (f"; {more} more" if more > 0 else ""))
    return sorted(result)


def _inherits(citations: Iterable[Mapping[str, Any]]) -> bool:
    return any(item.get("basis") == INHERITED_BASIS for item in citations)


def _class_basis(citations: Sequence[Mapping[str, Any]]) -> str:
    if any(item.get("basis") in SERVICE_BASES for item in citations):
        return ("the class rests on listening code that the component calls or links, or on declared message handlers, "
                "with the lines and build facts cited")
    return ("the class is inherited from the programs that contain this library, with the build facts cited"
            if _inherits(citations) else "the class assignment is cited, not inferred")


def _link_reason(component: Mapping[str, Any]) -> str:
    """Why an unclassified component has no class and no program's class reached it, as far as that was looked at."""
    gap = component.get("class_gap")
    why = f": {gap['reason']}" + (f" ({gap['detail']})" if gap.get("detail") else "") if gap else ""
    links = component.get("target_class_links")
    if not links:
        return why
    count = links["programs_without_class_count"]
    if not count:
        return why + ", and no accepted build fact puts it into a program that has one"
    more = count - len(links["programs_without_class"])
    return (why + ", and these programs that contain it have none either: " + ", ".join(links["programs_without_class"])
            + (f" and {more} more" if more else ""))


def target_class_ledger(classifications: Sequence[Mapping[str, Any]], rows: Sequence[Mapping[str, Any]]
                        ) -> dict[str, Any]:
    """``target-class-ledger/1``: per component and control family, whether the class admits the family.

    A ``not_applicable`` verdict here is a result of positive class evidence, not a gap; the row
    outcomes it summarises carry the same citations.
    """
    entries = []
    for component in classifications:
        cid = component["component_id"]
        for family, required in sorted(FAMILY_TARGET_CLASSES.items()):
            family_rows = [row for row in rows if row["component_id"] == cid and row["standard"] == family]
            outcomes: dict[str, int] = {}
            for row in family_rows:
                outcomes[row["outcome"]] = outcomes.get(row["outcome"], 0) + 1
            classes = list(component.get("target_classes", ()))
            partial = FAMILY_PARTIAL_TARGET_CLASSES.get(family, {})
            basis = next((name for name in sorted(partial) if name in classes), None)
            verdict = ("applicable" if required in classes else
                       "partially_applicable" if basis else
                       "not_applicable" if classes else "cannot_determine")
            entries.append({
                "component_id": cid, "family": family, "required_class": required, "target_classes": classes,
                "verdict": verdict,
                "basis_class": required if required in classes else basis,
                "admitted_chapters": _partial_chapters(family, basis) if basis else None,
                "reason": ("target class not read: routing cap omitted tag records" if component.get("target_class_unread")
                           else "collation assigned no target class" + _link_reason(component)) if not classes else
                          f"class {required if required in classes else basis or ', '.join(classes)} decides {family}; "
                          + _class_basis(component.get("tag_citations", ())),
                "outcomes": dict(sorted(outcomes.items())), "selected_controls": len(family_rows),
                "citations": [item for item in component.get("tag_citations", ()) if item["tag"].startswith("target:")],
            })
    return {"schema": "appsec-review/target-class-ledger/1", "rule": "target-class-gate/1", "entries": entries}


def select_profiles(catalogs: Mapping[str, StandardCatalog], *, asvs_level: int = 2,
                    masvs_profile: str = "L2") -> dict[str, Any]:
    controls = control_records(catalogs, asvs_level=asvs_level, masvs_profile=masvs_profile)
    counts = Counter(str(control["family"]) for control in controls)
    # D4: every selected family records why it is selected, so the selection record is auditable.
    gate = ("applicability is decided per component by the target-class gate: target:web-api admits every "
            "ASVS chapter, target:network-service the transport-agnostic chapters "
            + ", ".join(_partial_chapters("ASVS", "target:network-service"))
            + "; target:mobile admits MASVS")
    reasons = {
        "ASVS": [f"selected by configuration policy asvs_level={asvs_level}: {counts.get('ASVS', 0)} controls at this level",
                 gate],
        "MASVS": [f"selected by configuration policy masvs_profile={masvs_profile}: {counts.get('MASVS', 0)} controls",
                  "MASVS/MASTG retained pending the target-class gate; any non-mobile class makes every row "
                  "not_applicable with the class cited (a ledger line, not a gap)"],
        "MASTG": ["supporting test documents crosswalked to MASVS; no controls are selected from this family",
                  "MASVS/MASTG retained pending the target-class gate"],
        "OWASP_API_TOP_10": ["OWASP API Top 10 is routing context; no controls are selected from this family"],
        "OWASP_TOP_10": ["OWASP Top 10 is routing context; no controls are selected from this family"],
    }
    selections = []
    for family in sorted(catalogs):
        catalog = catalogs[family]
        profile = (f"L{asvs_level}" if family == "ASVS" else
                   masvs_profile if family == "MASVS" else "supporting" if family == "MASTG" else "context")
        selections.append({
            "family": family, "version": catalog.version, "profile": profile,
            "authority": catalog.authority, "snapshot_id": catalog.snapshot_id,
            "catalog_sha256": catalog.catalog_sha256,
            "selected_controls": counts.get(family, 0),
            "reasons": reasons.get(family, [f"{family} is a supported family with no selection rule"]),
        })
    value = {"schema": "appsec-review/owasp-selection/1", "selections": selections,
             "control_count": len(controls), "policy": {"asvs_level": asvs_level,
             "masvs_profile": masvs_profile}}
    value["selection_fingerprint"] = _hash(value)
    return value


def build_applicability(catalogs: Mapping[str, StandardCatalog],
                        classifications: Sequence[Mapping[str, Any]],
                        selection: Mapping[str, Any], *,
                        dynamic_authorized: bool = False,
                        assessment_mode: str = "qualification",
                        set_evidence: Sequence[Mapping[str, Any]] = ()) -> tuple[dict[str, Any], ...]:
    """One row for each control and component, plus one for each question set that asks this control about it.

    ``set_evidence`` are the records with a ``question_set``. Their rows stand apart, so every other row, and the
    batch it is in, is the same with and without them.
    """
    asked_by_set = _asked_by_set(set_evidence)
    policy = selection.get("policy", {})
    controls = control_records(catalogs, asvs_level=int(policy.get("asvs_level", 0)),
                               masvs_profile=str(policy.get("masvs_profile", "")))
    rows = []
    for control in controls:
        family = str(control["family"])
        allowed = APPLICATION_ROLES if family == "ASVS" else MOBILE_ROLES
        for component in classifications:
            roles = set(component.get("roles", ()))
            citations = list(component.get("evidence", ()))
            row_id = _hash({"control": control["control_identity"],
                            "component": component["component_id"]})
            matched = roles.intersection(set(control.get("component_roles", ())))
            family_match = bool(roles.intersection(allowed))
            classes = set(component.get("target_classes", ()))
            required_class = FAMILY_TARGET_CLASSES.get(family)
            class_citations = [item for item in component.get("tag_citations", ())
                               if str(item.get("tag", "")).startswith("target:")]
            admitted, basis_class, admitted_chapters = class_admission(family, str(control["id"]), classes)
            if component.get("network_evidence") and family == "ASVS":
                # No class, but it receives data over a network: ask what a network service is asked.
                admitted, _, admitted_chapters = class_admission(family, str(control["id"]), {"target:network-service"})
            if admitted_chapters is not None:
                # A network service is admitted by its class; its `network` role is inside the boundary.
                family_match = bool(roles.intersection(allowed | {"network"}))
            basis = ", ".join(str(item.get("assignment_id") or item.get("identity")) for item in class_citations)
            gated = True
            if not classes and not admitted:
                outcome = "cannot_determine"
                # D9: an unread class (routing cap) is named as such, never as an unassigned one.
                reason = ("component target class not read: routing cap omitted tag records"
                          if component.get("target_class_unread") else
                          "component target class is unresolved: collation assigned no target tag"
                          + _link_reason(component))
                gaps = ["target class unresolved; no control of this component is dispatched"
                        if not component.get("network_evidence") else
                        "target class unresolved; only the controls of a network service are asked"]
            elif not admitted and admitted_chapters is None:
                outcome = "not_applicable"
                reason = (f"component target class {', '.join(sorted(classes))} excludes {family}: "
                          f"{required_class} is required; basis {basis}")
                gaps = []
            elif not admitted and chapter_of(str(control["id"])) in WEB_ONLY_CHAPTERS:
                outcome = "not_applicable"
                reason = (f"component target class {basis_class} admits {family} only for the transport-agnostic "
                          f"chapters {', '.join(_partial_chapters(family, str(basis_class)))}; "
                          f"{chapter_of(str(control['id']))} is web-only; basis {basis}")
                gaps = []
            elif not admitted:
                outcome = "unsupported_missing_evidence"
                reason = (f"{chapter_of(str(control['id']))} can apply to a component of class {basis_class}, but no "
                          "reviewed question covers it for a program that is not a web service")
                gaps = [reason]
            elif _unsupported_source(component):
                # D2: the class admits the control, but no recogniser reads this component's sources.
                outcome = "unsupported_missing_evidence"
                reason = "no supported source language for this component"
                gaps = ["no supported source language for this component; the subject recognisers read "
                        "Python and C/C++ (T-5011/T-5013)"]
            elif component.get("confidence") == "low" or not roles:
                gated = False
                outcome = "cannot_determine"
                reason = "component purpose/trust role is unresolved"
                gaps = ["bounded component classification did not resolve applicability"]
            elif not family_match:
                gated = False
                outcome = "not_applicable"
                reason = (f"positive classification evidence identifies roles outside the {family} routing boundary: "
                          + ", ".join(sorted(roles)))
                gaps = []
            elif not control.get("component_roles"):
                # T-5013: the ingested catalogs name no roles; standards.control_records derives them per
                # chapter. A control no map covers is unresolved, never hidden as not applicable.
                gated = False
                outcome = "unsupported_missing_evidence"
                reason = ("no control role is derivable for this control: the catalog names none and the "
                          f"chapter role map does not cover {chapter_of(str(control['id']))}")
                gaps = [reason]
            elif not matched:
                gated = False
                outcome = "not_applicable"
                reason = ("positive classification evidence identifies no role named by this control: "
                          + ", ".join(sorted(roles)))
                gaps = []
            elif control.get("evidence_mode") in {"dynamic_runtime", "manual_observation"} and not dynamic_authorized:
                gated = False
                outcome = "unsupported_missing_evidence"
                reason = "the selected control requires separately authorized dynamic/runtime or manual evidence"
                gaps = ["required dynamic/runtime or manual evidence is not authorized"]
            else:
                gated = False
                outcome = "applicable"
                reason = "component roles and selected control routing rules intersect"
                gaps = []
            if assessment_mode == "assessment" and not gated:
                from .obligations import procedures_for
                languages = _procedure_languages(component)
                rule = next(iter(procedures_for(control, languages=languages)), None)
                # Routing uncertainty is not positive N/A evidence. A concrete accepted source
                # subject can still be assessed conditionally without inventing a component role.
                if outcome == "not_applicable" and not family_match and family == "MASVS" and roles & APPLICATION_ROLES:
                    pass
                elif rule is None:
                    outcome = "unsupported_missing_evidence"
                    reason = ("no reviewed versioned proof procedure for this selected control"
                              + (f": no {_language_label(languages)} recogniser for this control" if languages else ""))
                    gaps = [reason]
                elif rule.evidence_mode in {"dynamic_runtime", "manual_observation"}:
                    outcome = "unsupported_missing_evidence"
                    reason = "no accepted environment-bound runtime/manual evidence adapter is available"
                    gaps = [reason]
                else:
                    outcome = "applicable" if roles else "conditional"
                    reason = "assess only named accepted source subjects; classification is routing context"
                    gaps = []
            if outcome == "not_applicable" and (not citations or not reason):
                raise ValueError("not_applicable requires positive resolving evidence and a reason")
            row = {
                "schema": "appsec-review/control-applicability/1",
                "row_id": row_id,
                "target_id": component["target_id"], "project_id": component["project_id"],
                "component_id": component["component_id"],
                "control_identity": control["control_identity"], "control_id": control["id"],
                "standard": family, "version": control["version"],
                "profile": (f"L{policy['asvs_level']}" if family == "ASVS" else policy["masvs_profile"]),
                "domain": control["domain"], "evidence_mode": control["evidence_mode"],
                "required_tools": list(control.get("required_tools", ())),
                "outcome": outcome, "reason": reason, "evidence": citations,
                "confidence": component["confidence"], "gaps": gaps,
                "target_classes": sorted(classes), "target_class_citations": class_citations,
                "basis_class": basis_class,
                "admitted_chapters": (sorted(admitted_chapters, key=_chapter_order)
                                      if admitted_chapters is not None else None),
                "assessment_mode": assessment_mode,
                "rule_version": APPLICABILITY_RULE,
            }
            if outcome not in APPLICABILITY_OUTCOMES:
                raise AssertionError("invalid applicability outcome")
            if assessment_mode == "assessment":
                from .assessment import _semantic
                row["applicability_fingerprint"] = _hash(_semantic(row))
            else:
                row["applicability_fingerprint"] = _hash(row)
            rows.append(row)
            if assessment_mode == "assessment":
                rows.extend(_set_rows(row, control, asked_by_set.get(str(component["component_id"]), {}),
                                      admitted=not gated, known_roles=bool(roles)))
    return tuple(sorted(rows, key=lambda item: (item["component_id"], item["control_identity"],
                                                item.get("question_set", ""))))


def _asked_by_set(evidence: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, set[str]]]:
    """For each component the controls its declared handlers are asked about, and what its late functions show."""
    found: dict[str, dict[str, set[str]]] = {}
    for item in evidence:
        asked = item["question_set"]
        values = asked.get("asks") or (item.get("source_subject") or {}).get("recognisers") or ()
        found.setdefault(str(item["component_id"]), {}).setdefault(asked["name"], set()).update(values)
    return found


_SET_REASONS = {
    "messages": "the program declares handlers of remote messages in this component, and this control has a question "
                "about them",
    "late-read": "functions that only the second reading of the source finds, asked apart from the others",
}


def _set_rows(row: Mapping[str, Any], control: Mapping[str, Any], sets: Mapping[str, set[str]], *,
              admitted: bool, known_roles: bool) -> Iterable[dict[str, Any]]:
    from .assessment import _semantic
    from .obligations import MESSAGES, set_procedures
    for name, values in sorted(sets.items()):
        rule = next(iter(set_procedures(control, name)), None)
        # A declared handler shows by itself that the component receives messages, whatever class it was given.
        if rule is None or (str(control["id"]) not in values if name == MESSAGES
                            else not admitted or rule.recognizer not in values):
            continue
        value = {**{key: item for key, item in row.items() if key != "applicability_fingerprint"},
                 "row_id": _hash({"control": row["control_identity"], "component": row["component_id"],
                                  "question_set": name}),
                 "outcome": "applicable" if known_roles else "conditional", "reason": _SET_REASONS[name], "gaps": [],
                 "question_set": name}
        yield {**value, "applicability_fingerprint": _hash(_semantic(value))}


def _chunks(values: list[Mapping[str, Any]], size: int) -> Iterable[list[Mapping[str, Any]]]:
    if not values:
        return
    batch_count = (len(values) + size - 1) // size
    base, remainder = divmod(len(values), batch_count)
    offset = 0
    for index in range(batch_count):
        step = base + (1 if index < remainder else 0)
        yield values[offset:offset + step]
        offset += step


def partition_work(rows: Sequence[Mapping[str, Any]], repository_root, *, max_batch_size: int = 12,
                   max_components: int = 5) -> dict[str, Any]:
    if not 1 <= max_batch_size <= 10_000 or not 1 <= max_components <= 512:
        raise ValueError("batch/component limits are outside supported bounds")
    registry = load_registry(repository_root)
    dispatchable = [row for row in rows if row["outcome"] in {"applicable", "conditional"}]
    nondispatch = [row for row in rows if row["outcome"] not in {"applicable", "conditional"}]
    # Batches of components with a class from links or handlers come last, so the others keep their place and cell.
    late = {row["component_id"] for row in dispatchable if any(
        item.get("basis") in {INHERITED_BASIS, *SERVICE_BASES} for item in row.get("target_class_citations", ()))}
    grouped: dict[tuple[Any, ...], list[Mapping[str, Any]]] = defaultdict(list)
    for row in dispatchable:
        assignment = assign(registry, role="control_assessor", domain=str(row["domain"]))
        key = (row["project_id"], row["component_id"], row["standard"], row["version"], row["profile"],
               row["domain"], row["evidence_mode"], tuple(sorted(row["required_tools"])),
               assignment["role"], assignment["persona"],
               # Chapters with evidence of their own share no source with the others, and would only move them.
               tuple(sorted(row.get("admitted_chapters") or ())),
               *((row["question_set"],) if row.get("question_set") else ()))
        grouped[key].append(row)
    batches = []
    for key in sorted(grouped, key=lambda value: tuple(str(item) for item in value)):
        values = sorted(grouped[key], key=lambda item: item["row_id"])
        for part in _chunks(values, max_batch_size):
            components = sorted({str(item["component_id"]) for item in part})
            if len(components) > max_components:
                raise ValueError("a batch exceeds the configured component limit")
            batch_base = {
                "schema": "appsec-review/control-validation-batch/1",
                "row_ids": [item["row_id"] for item in part],
                "component_ids": components,
                "standard": key[2], "version": key[3], "profile": key[4],
                "domain": key[5], "evidence_mode": key[6], "required_tools": list(key[7]),
                "assignment": {"role": key[8], "persona": key[9]},
                "limits": {"max_batch_size": max_batch_size, "max_components": max_components},
                **({"question_set": key[11]} if len(key) > 11 else {}),
            }
            fingerprint = _hash({"rows": [item["applicability_fingerprint"] for item in part],
                                 "routing": batch_base})
            batch_base["batch_id"] = f"batch-{fingerprint[:20]}"
            batch_base["fingerprint"] = fingerprint
            batches.append(batch_base)
    assigned = [row_id for batch in batches for row_id in batch["row_ids"]]
    expected = [row["row_id"] for row in dispatchable]
    if sorted(assigned) != sorted(expected) or len(assigned) != len(set(assigned)):
        raise ValueError("batch partitioning failed exactly-once dispatch accounting")
    return {
        "schema": WORK_SCHEMA,
        "batches": sorted(batches, key=lambda item: ("question_set" in item, not late.isdisjoint(item["component_ids"]),
                                                     item["batch_id"])),
        "non_dispatch_dispositions": [
            {"row_id": row["row_id"], "outcome": row["outcome"], "reason": row["reason"]}
            for row in sorted(nondispatch, key=lambda item: item["row_id"])
        ],
        "accounting": {"selected_rows": len(rows), "dispatched_rows": len(dispatchable),
                       "non_dispatch_rows": len(nondispatch)},
    }


_ACCESS_CONTROL, _LOGGING, _INPUT_HANDLING = "V8", "V16", frozenset({"V1", "V2", "V5"})
_LOGGING_RANK = 4


def _takes_input(subject: Mapping[str, Any]) -> bool:
    """Whether a function reads outside input itself, or handles a request that another machine sent."""
    return bool(subject.get("entries")) or not {INPUT_ENTRY, REMOTE_REQUEST}.isdisjoint(subject.get("recognisers") or ())


def question_ranks(package: Mapping[str, Any]) -> list[int]:
    """How early each question of this package is worth its money, 0 first.

    0 is access control where requests arrive. 1 is the question about secrets in logs for a function that passes
    one to a logging call, wherever it runs. 2 is input handling where requests arrive, 3 is every other question,
    then logging and error handling: 4 where requests arrive and 5 elsewhere.
    """
    control = str(package["control"]["id"])
    chapter = chapter_of(control)
    records = {record["evidence_id"]: record for record in package.get("evidence_references") or ()}
    tags = {parsed[0] for parsed in map(_routing_tag, package.get("routing_context") or ()) if parsed}
    receives = _receives_requests(tags, package.get("graph_context") or ())
    of_messages = package.get("question_set") == "messages"
    ranks = []
    for item in package["proof_obligations"]:
        if not item.get("supported"):
            continue
        reached = receives or _takes_input((item.get("subject") or {}).get("source_subject") or {})
        ranks.append((0 if chapter == _ACCESS_CONTROL else 2) if of_messages
                     else 1 if logs_secret(control, item, records)
                     else (_LOGGING_RANK if reached else _LOGGING_RANK + 1) if chapter == _LOGGING
                     else 0 if chapter == _ACCESS_CONTROL and reached
                     else 2 if chapter in _INPUT_HANDLING and reached else 3)
    return ranks


def admit_batches(batches: Sequence[Mapping[str, Any]], packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]],
                  limit: int, reach: Mapping[str, int] | None = None) -> set[str]:
    """The ids of at most ``limit`` batches: the most valuable questions first, then spread over the catalogue.

    With ``reach`` (``network_order.batches_by_reach``) the nearest places come before all else. Next comes the batch
    with the best question (``question_ranks``), one that is not mostly about logging before one that is. Among equals
    it is the batch of the least-sampled chapter, then of the least-sampled component, then the one with the most
    controls not asked about yet, then the first in the given order.
    Only the choice changes: what a batch holds, and so what its requests say, does not depend on this order.
    """
    if limit >= len(batches):
        return {batch["batch_id"] for batch in batches}
    waiting = []
    for batch in batches:
        packages = packages_by_batch[batch["batch_id"]]
        asked = [package for package in packages if any(
            item.get("supported") for item in package["proof_obligations"])] or packages
        controls = {(package["standard"], str(package["control"]["id"])) for package in asked}
        ranks = [rank for package in asked for rank in question_ranks(package)]
        value = ((reach or {}).get(batch["batch_id"], len(batches) if reach else 0),
                 min(ranks, default=_LOGGING_RANK + 1), sum(rank >= _LOGGING_RANK for rank in ranks) * 2 > len(ranks))
        waiting.append((batch["batch_id"], {(standard, re.sub(r"-\d+$", "", chapter_of(control)))
                                            for standard, control in controls},
                        {package["component"]["component_id"] for package in asked}, controls, value))
    chapters: Counter[tuple[str, str]] = Counter()
    components: Counter[str] = Counter()
    seen: set[tuple[str, str]] = set()
    admitted: set[str] = set()
    while len(admitted) < limit:
        position = min(range(len(waiting)), key=lambda index: (
            waiting[index][4], min(chapters[item] for item in waiting[index][1]),
            min(components[item] for item in waiting[index][2]),
            -len(waiting[index][3] - seen), index))
        batch_id, of_chapters, of_components, controls, _ = waiting.pop(position)
        chapters.update(of_chapters)
        components.update(of_components)
        seen |= controls
        admitted.add(batch_id)
    return admitted


def _may_call(first: Mapping[str, Any], second: Mapping[str, Any]) -> bool:
    """Whether either record names the other's function; ``prerequisite_binding`` can only accept such a pair."""
    names = [(record.get("source_subject") or {}).get("name") for record in (first, second)]
    texts = [record.get("excerpt") for record in (first, second)]
    return any(isinstance(name, str) and isinstance(text, str) and name in text
               for name, text in zip(names, reversed(texts)))


def _importance(binding: Mapping[str, Any], record: Mapping[str, Any]) -> int:
    """Which optional context goes first: called checks, callers, called functions that change something, the rest."""
    if binding["kind"] == "caller":
        return 1
    return {0: 0, 1: 2}.get(called_function(record["source_subject"]["name"]), 3)


def _paths(references: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    return {item["source_identity"]: item["locator"]["path"] for item in references
            if (item.get("locator") or {}).get("path")}


def build_finding_packages(batch: Mapping[str, Any], rows: Sequence[Mapping[str, Any]],
                           controls: Sequence[Mapping[str, Any]],
                           classifications: Sequence[Mapping[str, Any]],
                           evidence: Sequence[Mapping[str, Any]], *,
                           retrieval_manifest: Mapping[str, Any],
                           assessment_mode: str = "qualification",
                           max_subjects: int = 8, max_evidence: int = 200,
                           max_evidence_bytes: int | None = None,
                           call_context: CallContext | None = None) -> tuple[dict[str, Any], ...]:
    if max_evidence_bytes is not None and (type(max_evidence_bytes) is not int or max_evidence_bytes < 1):
        raise ValueError("package evidence byte budget must be a positive integer")
    evidence_cap = 200 if max_evidence_bytes is None else 1000
    if type(max_evidence) is not int or not 1 <= max_evidence <= evidence_cap:
        raise ValueError(f"package evidence bound must be between 1 and {evidence_cap}")
    row_by_id = {row["row_id"]: row for row in rows}
    control_by_id = {control["control_identity"]: control for control in controls}
    component_by_id = {item["component_id"]: item for item in classifications}
    by_component: dict[str, list[Mapping[str, Any]]] = {
        row_by_id[row_id]["component_id"]: [] for row_id in batch["row_ids"]}
    for item in evidence:
        if item.get("component_id") in by_component:
            by_component[item["component_id"]].append(item)
    packages = []
    for row_id in batch["row_ids"]:
        row = row_by_id[row_id]
        control = control_by_id[row["control_identity"]]
        component = component_by_id[row["component_id"]]
        question_set = row.get("question_set")
        observations = [dict(item) for item in by_component[row["component_id"]]
                        if item.get("control_id") in {None, row["control_id"]} and not item.get("question_set")]
        of_set = [dict(item) for item in by_component[row["component_id"]]
                  if question_set and _in_set(item, question_set, control)]
        apart = [item for item in observations if only_apart(item)]
        if apart:
            observations = [item for item in observations if not only_apart(item)]
            family = APART_CHAPTERS.get(chapter_of(row["control_id"]))
            apart = [item for item in (of_family(item, family) for item in apart) if item] if family else []
        omitted = max(0, len(observations) - max_evidence)
        observations = [*observations[:max_evidence], *apart]
        package = {
            "schema": "appsec-review/finding-package/1",
            "row_id": row_id, "batch_id": batch["batch_id"],
            "standard": row["standard"], "version": row["version"], "profile": row["profile"],
            "control": {"identity": row["control_identity"], "id": row["control_id"],
                        "family": row["standard"], "version": row["version"],
                        "title": control["title"], "text": control["text"]},
            "component": {"target_id": row["target_id"], "project_id": row["project_id"],
                          "component_id": row["component_id"], "roles": component["roles"],
                          "evidence": component["evidence"]},
            "evidence_references": observations,
            **({"question_set": question_set} if question_set else {}),
            "allowed_retrieval_tools": sorted(set(batch["required_tools"]) |
                                              {"find", "read_excerpt", "resolve_evidence"}),
            "retrieval_manifest": dict(retrieval_manifest),
            "assessment_mode": assessment_mode,
            "routing_context": component.get("routing_context", []),
            "graph_context": component.get("graph_context", []),
            "proof_obligations": [{"obligation_id": f"{row_id}:primary",
                                   "evidence_mode": row["evidence_mode"],
                                   "required_tools": row["required_tools"]}],
            "prohibited_claims": ["compliance certification", "uncited vulnerability",
                                  "severity without independent validation", "runtime state from static evidence"],
        }
        if assessment_mode == "assessment":
            from .evidence import prerequisite_binding
            from .obligations import instantiate
            package["proof_obligations"] = instantiate(
                control, row, of_set if question_set else observations, max_subjects=max_subjects,
                languages=_procedure_languages(component),
                omitted_by_kind=None if question_set else (component.get("source_support") or {}).get("omitted_subjects"))
            cited = {identity for item in package["proof_obligations"] for identity in item["evidence_ids"]}
            primary_records = sorted((record for record in (of_set if question_set else observations)
                                      if record.get("evidence_id") in cited),
                                     key=lambda record: str(record["evidence_id"]))
            prereqs: list[tuple[int, dict[str, Any]]] = []
            if any(
                item.get("supported") and (item.get("subject") or {}).get("language") == "c-cpp"
                for item in package["proof_obligations"]
            ):
                for candidate in sorted(
                    (record for record in observations if record.get("evidence_id") not in cited),
                    key=lambda record: str(record.get("evidence_id", "")),
                ):
                    ranks = []
                    for primary in primary_records:
                        if not _may_call(primary, candidate):
                            continue
                        try:
                            ranks.append(_importance(prerequisite_binding(primary, candidate), candidate))
                        except (ValueError, KeyError, TypeError):
                            continue
                    if ranks:
                        prereqs.append((min(ranks), candidate))
            prereq_records = [record for _, record in sorted(prereqs, key=lambda item: item[0])]
            observations = [*primary_records, *prereq_records]
            package["evidence_references"] = observations
            package["limitations"] = [
                *component.get("limitations", []),
                "Assessment covers named source subjects, not the entire component or deployed system.",
            ]
        if omitted:
            package.setdefault("limitations", []).append(
                f"package evidence bound omitted {omitted} accepted records; no obligations use omitted evidence")
        if assessment_mode == "assessment" and max_evidence_bytes is not None:
            # A question always keeps its own cited source; the byte bound only limits optional context.
            # Requests are split later, per question, to fit the model's input (batching.plan_parts).
            kept = list(primary_records)
            used = sum(len(canonical_json(item)) for item in kept)
            for item in prereq_records:
                size = len(canonical_json(item))
                if used + size > max_evidence_bytes:
                    continue
                kept.append(item)
                used += size
            references = [item["reference"] for item in observations
                          if isinstance(item.get("reference"), Mapping) and item["reference"].get("source_identity")]
            package["expansion_identities"] = sorted({item["source_identity"] for item in references})
            package["expansion_paths"] = _paths(references)
            dropped = len(observations) - len(kept)
            package["evidence_references"] = kept
            if dropped:
                package.setdefault("limitations", []).append(
                    f"package evidence bounded to {max_evidence_bytes} bytes per request; {dropped} accepted "
                    "records are reachable only through expansion by identity")
        if call_context is not None:
            call_context.attach(package)
        package["package_id"] = package_identity(package)
        packages.append(package)
    return tuple(packages)


def _in_set(record: Mapping[str, Any], question_set: str, control: Mapping[str, Any]) -> bool:
    """Whether a record belongs to the question set and this control asks about it."""
    from .obligations import MESSAGES, set_procedures
    asked = record.get("question_set") or {}
    if asked.get("name") != question_set:
        return False
    if question_set == MESSAGES:
        return str(control["id"]) in asked["asks"]
    return any(rule.recognizer in ((record.get("source_subject") or {}).get("recognisers") or ())
               for rule in set_procedures(control, question_set))


def assess_batch(batch: Mapping[str, Any], packages: Sequence[Mapping[str, Any]], *,
                 worker: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 fail: bool = False, assessment_mode: str = "qualification") -> dict[str, Any]:
    if assessment_mode == "assessment" and not fail:
        if worker is None:
            raise ValueError("assessment mode requires a wired inference worker")
        return dict(worker({"batch": batch, "packages": packages}))
    if assessment_mode not in {"assessment", "qualification"}:
        raise ValueError("unknown OWASP assessment mode")
    if fail:
        return {"schema": "appsec-review/validator-batch-result/1", "batch_id": batch["batch_id"],
                "fingerprint": batch["fingerprint"], "terminal_state": "failed",
                "results": [{"row_id": package["row_id"], "status": "cannot_verify",
                             "observations": [], "evidence_used": [],
                             "gaps": ["validator worker failed; successful sibling batches remain valid"],
                             "assessment_mode": assessment_mode, "lead_eligible": False,
                             "execution_completion": "failed", "verification_status": "pending",
                             "coverage_completeness": "unresolved",
                             "disagreements": []} for package in packages],
                "metrics": {"model_calls": 0, "retrieval_calls": 0, "input_tokens": None,
                            "output_tokens": None, "cost_usd": None, "duration_ms": 0, "retries": 0}}
    results = []
    retrieval_calls = 0
    for package in packages:
        mode = package["proof_obligations"][0]["evidence_mode"]
        admissible = []
        contradictions = []
        for evidence in package["evidence_references"]:
            citation = evidence.get("citation")
            if not isinstance(citation, Mapping) or not _citation_valid(citation):
                continue
            if evidence.get("disposition") == "supports":
                admissible.append(dict(evidence))
            elif evidence.get("disposition") == "refutes":
                contradictions.append(dict(evidence))
        observations = []
        metrics = {"input_tokens": 0, "output_tokens": 0}
        if worker is not None:
            proposal = dict(worker(package))
            raw_observations = proposal.get("observations", [])
            if not isinstance(raw_observations, list) or len(raw_observations) > 20:
                raw_observations = []
            observations = [{"state": "proposed_observation", **dict(value)}
                            for value in raw_observations if isinstance(value, Mapping)]
            metrics = {"input_tokens": int(proposal.get("input_tokens", 0)),
                       "output_tokens": int(proposal.get("output_tokens", 0))}
        if mode in {"dynamic_runtime", "manual_observation"}:
            status = "cannot_verify"
            gaps = [f"{mode} obligation requires separately authorized evidence"]
        elif admissible and contradictions:
            status = "cannot_verify"
            gaps = ["admissible evidence conflicts; disagreement preserved for adjudication"]
        elif contradictions:
            status = "not_satisfied"
            gaps = []
        elif admissible:
            status = "satisfied"
            gaps = []
        else:
            status = "cannot_verify"
            gaps = ["no admissible resolving evidence was supplied"]
        results.append({
            "row_id": package["row_id"], "package_id": package["package_id"], "status": status,
            "assessment_mode": "qualification", "lead_eligible": False,
            "execution_completion": "qualification_completed",
            "coverage_completeness": "fixture_only", "verification_status": "qualification_only",
            "observations": observations, "evidence_used": [item["citation"] for item in admissible + contradictions],
            "gaps": gaps, "disagreements": ([{"kind": "evidence_conflict",
                "support_count": len(admissible), "refute_count": len(contradictions)}]
                if admissible and contradictions else []), "metrics": metrics,
        })
    return {"schema": "appsec-review/validator-batch-result/1", "batch_id": batch["batch_id"],
            "fingerprint": batch["fingerprint"], "terminal_state": "succeeded", "results": results,
            "metrics": {"model_calls": 0, "retrieval_calls": retrieval_calls,
                        "input_tokens": None, "output_tokens": None,
                        "cost_usd": None, "duration_ms": 0, "retries": 0}}


DEFAULT_MAX_WORKERS = 6
# Batches open at one time. Their threads only plan parts and wait for them: the model calls are
# limited by the part pool and the shared model-call capacity, not by this number.
MAX_OPEN_BATCHES = 24


def _reviews_at_once(usual: int, after_memory_fault: int) -> int:
    if is_memory_retry():
        return after_memory_fault
    return usual // 2 if is_reduced_concurrency_enabled() else usual


def _submit_without_worker_scope(
    pool: ThreadPoolExecutor,
    fn: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
):
    from appsec_review.fault_context import activity, fault_context_fields
    from appsec_review.runtime.execution_safety import operation
    from appsec_review.storage.validation import (
        _ACTIVE as _VAL_ACTIVE,
        bind_validation_copy,
        reset_validation,
    )

    parent_validation = _VAL_ACTIVE.get()

    def guarded():
        token = bind_validation_copy(parent_validation) if parent_validation is not None else None
        try:
            with (
                operation(f"thread.{getattr(fn, '__name__', type(fn).__name__)}"),
                activity("worker.task"),
            ):
                return fn(*args, **kwargs)
        except BaseException as exc:
            fault_context_fields(exc)
            raise
        finally:
            try:
                from appsec_review.retrieval.core import close_current_thread_retrieval_pools

                close_current_thread_retrieval_pools()
            finally:
                if token is not None:
                    reset_validation(token)

    return pool.submit(copy_context().run, guarded)


def batch_requires_independent_review(batch: Mapping[str, Any]) -> bool:
    if batch.get(EARLIER_TO_CHECK):
        return True
    if "worker" in batch:
        worker = batch["worker"]
        return (
            isinstance(worker, Mapping)
            and worker.get("status") != "not_dispatched"
            and worker.get("proposal") is not None
        )
    if batch.get("terminal_state") in {"failed", "not_dispatched"}:
        return False
    return True


def review_batches(
    batch_results: Sequence[Mapping[str, Any]],
    *,
    reviewer: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    max_workers: int = DEFAULT_MAX_WORKERS,
    use_worker_scope: bool = True,
) -> list[dict[str, Any]]:
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    if use_worker_scope:
        effective_workers = min(max_workers, _reviews_at_once(6, 2))
    else:
        effective_workers = min(max_workers, _reviews_at_once(MAX_OPEN_BATCHES, 4))
    items = list(batch_results)
    if not items:
        return []
    eligible_indices = [
        idx for idx, batch in enumerate(items)
        if batch_requires_independent_review(batch)
    ]
    eligible_set = set(eligible_indices)
    outcomes: dict[int, dict[str, Any]] = {}
    for idx, batch in enumerate(items):
        if idx not in eligible_set:
            outcomes[idx] = dict(reviewer(batch))
    if not eligible_indices:
        return [outcomes[idx] for idx in range(len(items))]
    worker_count = max(1, min(len(eligible_indices), effective_workers))
    if not use_worker_scope and worker_count <= 1:
        for idx in eligible_indices:
            outcomes[idx] = dict(reviewer(items[idx]))
        return [outcomes[idx] for idx in range(len(items))]

    queue: deque[int] = deque(eligible_indices)
    queue_lock = threading.Lock()

    def _worker_loop() -> dict[int, dict[str, Any]]:
        local: dict[int, dict[str, Any]] = {}
        while True:
            with queue_lock:
                if not queue:
                    return local
                idx = queue.popleft()
            local[idx] = dict(reviewer(items[idx]))

    pool_cls = PublicationThreadPoolExecutor if use_worker_scope else SteadyThreadPoolExecutor
    with pool_cls(
        max_workers=worker_count,
        thread_name_prefix="owasp-independent-review",
    ) as pool:
        if use_worker_scope:
            futures = [pool.submit(_worker_loop) for _ in range(worker_count)]
        else:
            futures = [_submit_without_worker_scope(pool, _worker_loop) for _ in range(worker_count)]
        pending = set(futures)
        first_exc: BaseException | None = None
        while pending:
            done, pending = wait(pending, return_when=FIRST_EXCEPTION)
            for fut in done:
                exc = fut.exception()
                if exc is not None and first_exc is None:
                    first_exc = exc
            if first_exc is not None:
                with queue_lock:
                    queue.clear()
                for fut in pending:
                    fut.cancel()
                break
        if first_exc is not None:
            raise first_exc
        for fut in futures:
            outcomes.update(fut.result())
    return [outcomes[idx] for idx in range(len(items))]


def verify_results(batch_results: Sequence[Mapping[str, Any]], *,
                   independent_reviews: Mapping[str, Mapping[str, Any]] | None = None,
                   assessment_mode: str = "qualification",
                   reviewer: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                   max_workers: int = DEFAULT_MAX_WORKERS) -> tuple[dict[str, Any], ...]:
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    if assessment_mode == "assessment":
        if reviewer is None:
            raise ValueError("assessment mode requires a wired independent reviewer")
        reviewed = review_batches(batch_results, reviewer=reviewer, max_workers=max_workers)
        return tuple(sorted((dict(result) for batch in reviewed for result in batch["results"]),
                            key=lambda item: item["row_id"]))
    reviews = independent_reviews or {}
    verified = []
    for batch in batch_results:
        for raw in batch.get("results", ()):
            result = dict(raw)
            for citation in result.get("evidence_used", ()):
                if not _citation_valid(citation):
                    raise ValueError("control result contains an unresolved evidence citation")
            accepted_observations = []
            for observation in result.get("observations", ()):
                severity = str(observation.get("severity", "")).lower()
                blocking = bool(observation.get("ship_blocking", False))
                elevated = severity in {"high", "critical"} or blocking
                review = reviews.get(str(observation.get("observation_id", "")))
                if elevated and (not review or review.get("disposition") != "confirmed" or
                                 not review.get("evidence_citations")):
                    accepted_observations.append({**observation, "state": "awaiting_independent_verification"})
                    result.setdefault("gaps", []).append(
                        "elevated or ship-blocking observation lacks independent verification")
                elif review and review.get("disposition") == "refuted":
                    accepted_observations.append({**observation, "state": "refuted",
                                                  "independent_review": dict(review)})
                elif review and review.get("disposition") == "confirmed":
                    accepted_observations.append({**observation, "state": "confirmed",
                                                  "independent_review": dict(review)})
                else:
                    accepted_observations.append(observation)
            result["observations"] = accepted_observations
            if result["status"] not in RESULT_STATUSES:
                raise ValueError("validator returned an unsupported control status")
            result["verification_status"] = (
                "qualification_only")
            result["assessment_mode"] = "qualification"
            result["lead_eligible"] = False
            result["observations"] = [{**item, "state": "qualification_only"} for item in accepted_observations]
            verified.append(result)
    return tuple(sorted(verified, key=lambda item: item["row_id"]))


def deterministic_join(rows: Sequence[Mapping[str, Any]], verified_results: Sequence[Mapping[str, Any]],
                       notes: Mapping[str, Mapping[str, Sequence[str]]] | None = None,
                       by_cards: Collection[str] = ()) -> dict[str, Any]:
    """One record per selected row; ``notes`` adds gaps and limitations by row, for example of an earlier attempt.

    ``by_cards`` names the rows without a question of their own that a reviewed check card claim has a result for.
    """
    by_row: dict[str, Mapping[str, Any]] = {}
    for result in verified_results:
        row_id = str(result["row_id"])
        if row_id in by_row:
            raise ValueError(f"duplicate control result: {row_id}")
        by_row[row_id] = result
    joined = []
    for row in rows:
        row_id = str(row["row_id"])
        dispatchable = row["outcome"] in {"applicable", "conditional"}
        result = by_row.pop(row_id, None)
        note = (notes or {}).get(row_id, {})
        if dispatchable and result is None:
            raise ValueError(f"missing terminal control result: {row_id}")
        if not dispatchable and result is not None and row_id not in by_cards:
            raise ValueError(f"non-dispatch applicability row has a validator result: {row_id}")
        joined.append({
            "row_id": row_id, "control_identity": row["control_identity"],
            "component_id": row["component_id"], "applicability": row["outcome"],
            "target_snapshot": row["target_id"], "project_id": row["project_id"],
            "standard": row["standard"], "version": row["version"], "profile": row["profile"],
            "assessment_mode": row.get("assessment_mode", "qualification"),
            "execution_completion": result.get("execution_completion", "completed") if result else "not_dispatched",
            "worker_attempt_count": result.get("worker_attempt_count", 0) if result else 0,
            "reviewer_attempt_count": result.get("reviewer_attempt_count", 0) if result else 0,
            **({"shared_answer_count": result["shared_answer_count"]}
               if result and result.get("shared_answer_count") else {}),
            **({"shared_answers": result["shared_answers"]} if result and result.get("shared_answers") else {}),
            "coverage_completeness": result.get("coverage_completeness", "unresolved") if result else
                                     "not_applicable" if row["outcome"] == "not_applicable" else "unresolved",
            "control_status": result["status"] if result else "not_assessed",
            "verification_status": result.get("verification_status") if result else "not_required",
            "evidence_used": result.get("evidence_used", []) if result else row["evidence"],
            "observations": result.get("observations", []) if result else [],
            "obligations": result.get("obligations", []) if result else [],
            "lead_eligible": bool(result and result.get("lead_eligible")
                                  and row.get("assessment_mode") == "assessment"),
            "disagreements": result.get("disagreements", []) if result else [],
            "gaps": [*row.get("gaps", ()), *(result.get("gaps", ()) if result else ()), *note.get("gaps", ())],
            "limitations": [*(result.get("limitations", ()) if result else ()), *note.get("limitations", ())],
        })
    if by_row:
        raise ValueError(f"validator returned results outside selection: {sorted(by_row)}")
    identity = _hash(joined)
    return {"schema": "appsec-review/control-result-set/1", "result_set_id": identity,
            "results": joined, "accounting": {"selected": len(rows), "joined": len(joined),
            "exactly_once": len({item["row_id"] for item in joined}) == len(rows)}}


def fingerprint_inputs(*, standards: Mapping[str, Any], selection: Mapping[str, Any],
                       classifications: Sequence[Mapping[str, Any]], rows: Sequence[Mapping[str, Any]],
                       batches: Sequence[Mapping[str, Any]], retrieval_manifest: Mapping[str, Any],
                       configuration_sha256: str, guidance_bundle_sha256: str,
                       model_identity: Mapping[str, Any], parser_versions: Mapping[str, str]) -> dict[str, Any]:
    component_values = {}
    for component in classifications:
        component_id = str(component["component_id"])
        component_rows = [row["applicability_fingerprint"] for row in rows
                          if row["component_id"] == component_id]
        component_batches = [batch["fingerprint"] for batch in batches
                             if component_id in batch["component_ids"]]
        component_values[component_id] = {
            "classification": component["classification_fingerprint"],
            "applicability": _hash(component_rows),
            "validation_work": _hash(component_batches),
        }
    global_inputs = {
        "standards": standards.get("fingerprint"),
        "selection": selection.get("selection_fingerprint"),
        "retrieval_manifest": dict(retrieval_manifest),
        "configuration_sha256": configuration_sha256,
        "guidance_bundle_sha256": guidance_bundle_sha256,
        "model_identity": dict(model_identity), "parser_versions": dict(parser_versions),
    }
    return {"schema": "appsec-review/workbench-fingerprints/1",
            "global": _hash(global_inputs), "global_inputs": global_inputs,
            "components": component_values}


OWASP_GAP_SCHEMA = "appsec-review/owasp-control-gap/1"
MAX_MECHANISM_CHARS = 1024
# Only controls that stand for one weakness; no other control is given a CWE.
CONTROL_CWE_IDS = {"V1.2.4": ("CWE-89",), "V6.2.1": ("CWE-521",), "V8.2.1": ("CWE-862",), "V8.3.1": ("CWE-862",)}
# The controls whose failure only matters when outside input reaches the code: input handling, memory safety and
# access to an object that the caller chooses. A fixed key, a check that is turned off, weak cryptography or a
# secret in a log is a failure wherever it runs. A control that is not listed never waits for that proof.
NEEDS_OUTSIDE_INPUT = frozenset({
    "V1.2.4", "V1.2.5", "V1.3.3", "V1.3.10", "V1.4.1", "V1.4.2", "V1.4.3", "V2.2.1", "V5.3.2", "V8.2.2"})


def agreed_failures(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The failed answers that an independent model confirmed, whatever became of the other questions."""
    return [item for item in record.get("obligations") or ()
            if isinstance(item, Mapping) and item.get("final_outcome") == "not_satisfied"
            and item.get("disposition") == "independently_assessed"]


def verified_control_gap_candidate(record: Mapping[str, Any]) -> bool:
    """True only for assessed, applicable control rows with at least one confirmed failure.

    A row holds the answers about many functions, so a dispute about one of them says nothing about the others. Only a
    row without answers is judged by its own status.
    """
    if str(record.get("assessment_mode") or "") != "assessment":
        return False
    if str(record.get("applicability") or "") not in {"applicable", "conditional"}:
        return False
    if str(record.get("control_status") or "") != "not_satisfied":
        return False
    if record.get("obligations"):
        return bool(agreed_failures(record))
    return record.get("verification_status") == "independently_assessed"


def control_evidence_references(record: Mapping[str, Any]) -> list[Any]:
    """The complete citation set, including independent review and counterevidence."""
    citations = list(record.get("evidence_used") or ())
    for obligation in record.get("obligations") or ():
        if isinstance(obligation, Mapping):
            for assessment in (obligation, obligation.get("independent_assessment") or {},
                               obligation.get("failure_check") or {}):
                citations.extend(assessment.get("supporting") or ())
                citations.extend(assessment.get("contradictory") or ())
    for observation in record.get("observations") or ():
        if isinstance(observation, Mapping):
            citations.extend(observation.get("evidence") or ())
    return list({_hash(citation): citation for citation in citations}.values())


def failing_obligations(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The obligations that make a row fail: the confirmed ones, or all failed ones if none is confirmed."""
    return agreed_failures(record) or [
        item for item in record.get("obligations") or ()
        if isinstance(item, Mapping) and item.get("final_outcome") == "not_satisfied"]


REACH_SHOWN, REACH_NOT_SHOWN = "shown", "not_shown"
AGREED_ONLY = ("not confirmed: two models agree on this failure, but no accepted fact shows that outside input reaches "
               "the failing code")


def untrusted_input_reach(record: Mapping[str, Any]) -> str | None:
    """Whether accepted facts show outside input in a function that makes this row fail.

    Two models that agree have read the same excerpt, so their agreement does not show this. ``None`` means
    that the control does not need it (``NEEDS_OUTSIDE_INPUT``), or that it cannot be settled here: only C and C++
    functions carry the facts.
    """
    if str(record.get("control_identity") or "").rpartition(":")[2] not in NEEDS_OUTSIDE_INPUT:
        return None
    subjects = [((item.get("obligation") or {}).get("subject") or {}).get("source_subject") or {}
                for item in failing_obligations(record)]
    if any(_takes_input(subject) for subject in subjects):
        return REACH_SHOWN
    return REACH_NOT_SHOWN if subjects and all(subject.get("language") == "c-cpp" for subject in subjects) else None


def _failing_references(record: Mapping[str, Any]) -> list[Any]:
    """Citations of the failing code first, then what else was cited for the same obligations.

    Code cited only for a satisfied obligation is left out: it was judged safe.
    """
    failing = failing_obligations(record)
    if not failing:
        return control_evidence_references(record)
    reviews = [item.get("independent_assessment") or {} for item in failing]
    citations = {_hash(citation): citation for relation in ("contradictory", "supporting") for group in (failing, reviews)
                 for item in group for citation in item.get(relation) or ()}
    # A place that no known call ties to the failing function comes last: the first one is taken for the failure's own.
    apart = {_hash(check["reference"]) for item in (*failing, *reviews) for check in item.get("citation_checks") or ()
             if (check.get("prerequisite_binding") or {}).get("kind") == "unlinked"}
    return [citations[key] for key in sorted(citations, key=apart.__contains__)]


def _extract_subject_spans(record: Mapping[str, Any], resolver: Any) -> list[dict[str, Any]]:
    """The places cited for the failures of a row; a citation of its other answers has no say in them."""
    spans: list[dict[str, Any]] = []
    if resolver is None:
        raise ValueError("accepted evidence resolver is unavailable")
    for citation in _failing_references(record):
        if not isinstance(citation, Mapping):
            raise ValueError("citation is not a typed evidence reference")
        material = resolver.resolve(citation, component_id=str(record["component_id"]))
        reference = material["reference"]
        locator = reference["locator"]
        lines = locator.get("lines")
        spans.append({
            "citation_type": locator["kind"],
            "ref": reference["source_identity"],
            "path": locator.get("path"),
            "start_line": lines[0] if lines else None,
            "end_line": lines[1] if lines else None,
            "evidence_reference": dict(reference),
        })
    if not spans:
        raise ValueError("no resolving evidence was supplied for this control")
    return spans


def _failing_mechanisms(record: Mapping[str, Any]) -> list[str]:
    failing = failing_obligations(record)
    failing_ids = {(item.get("obligation") or {}).get("obligation_id") for item in failing}
    stated: dict[Any, list[str]] = {}
    for observation in record.get("observations") or ():
        if (isinstance(observation, Mapping) and str(observation.get("mechanism") or "").strip()
                and (not failing or observation.get("obligation_id") in failing_ids)):
            stated.setdefault(observation.get("obligation_id"), []).append(str(observation["mechanism"]))
    for item in failing:
        key = (item.get("obligation") or {}).get("obligation_id")
        if key not in stated and str(item.get("rationale") or "").strip():
            stated[key] = [str(item["rationale"])]
    return sorted({text.strip()[:MAX_MECHANISM_CHARS] for texts in stated.values() for text in texts})


def _clipped(limitations: Iterable[str]) -> list[str]:
    return sorted({text.strip()[:MAX_MECHANISM_CHARS] for text in limitations if text.strip()})


def _gap_failures(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every failure of a gap with its own reachability: one shown input says nothing about the others.

    A failure that names no function is listed without a place. The list is empty when no failure has one.
    """
    from .failures import limitations_of, obligation_id, place_of, reach_of

    found = []
    failing = failing_obligations(record)
    if not any(map(place_of, failing)):
        return []
    for answer in failing:
        reach = reach_of(record.get("control_identity"), answer)
        found.append({"obligation_id": obligation_id(answer), **(place_of(answer) or {}),
                      **({"untrusted_input": reach} if reach else {}),
                      **({"limitations": limits} if (limits := _clipped(limitations_of([answer]))) else {}),
                      "mechanisms": _failing_mechanisms({**record, "obligations": [answer]})})
    return found


def _with_resolved_failures(row: Mapping[str, Any], resolver: Any) -> tuple[Mapping[str, Any] | None, list[str]]:
    """The row with the confirmed failures whose citations all resolve, and why each other one is left out."""
    agreed = agreed_failures(row)
    kept, unresolved = [], []
    for answer in agreed or [None]:
        try:
            _extract_subject_spans({**row, "obligations": [answer]} if answer else row, resolver)
        except ValueError as exc:
            name = str(((answer or {}).get("obligation") or {}).get("obligation_id") or "")
            unresolved.append(f"{name}: {exc}" if name and len(agreed) > 1 else str(exc))
        else:
            kept.append(answer)
    if not kept:
        return None, unresolved
    return ({**row, "obligations": kept} if agreed else row), unresolved


def extract_verified_control_gaps(
    run_id: str,
    assessment_mode: str,
    results: Sequence[Mapping[str, Any]],
    *,
    resolver: Any = None,
) -> dict[str, Any]:
    """Project only independently assessed failures with re-resolved, pinned evidence.

    A gap holds the confirmed failures of its row and nothing of the disputed or open ones, so its status is theirs.
    A confirmed failure whose evidence does not resolve is named as a coverage gap; the others stay.
    """
    from .failures import limitations_of

    controls_assessed = sum(
        1 for row in results
        if str(row.get("assessment_mode") or "") == "assessment"
        and str(row.get("control_status") or "") in {"satisfied", "not_satisfied"}
    )
    gaps: list[dict[str, Any]] = []
    coverage_gaps: list[dict[str, str]] = []
    counts = {"not_satisfied": 0}
    for row in sorted(results, key=lambda r: (str(r.get("component_id") or ""), str(r.get("control_identity") or ""))):
        if assessment_mode != "assessment" or not verified_control_gap_candidate(row):
            continue
        resolved, unresolved = _with_resolved_failures(row, resolver)
        coverage_gaps.extend({"row_id": str(row["row_id"]), "code": "unresolved_control_evidence", "summary": reason}
                             for reason in unresolved)
        if resolved is None:
            continue
        row = resolved
        spans = _extract_subject_spans(row, resolver)
        verdict = str(row["control_status"])
        counts[verdict] += 1
        control_identity = str(row.get("control_identity") or "")
        asvs_id = control_identity.split(":")[-1] if ":" in control_identity else control_identity
        cwe_ids = set(CONTROL_CWE_IDS.get(asvs_id, ()))
        confirmed_ids = {(item.get("obligation") or {}).get("obligation_id") for item in agreed_failures(row)}
        for obs in row.get("observations", ()):
            if (isinstance(obs, Mapping) and not obs.get("dispute")
                    and (not confirmed_ids or obs.get("obligation_id") in confirmed_ids)):
                cwe_ids.update(str(cwe) for cwe in obs.get("cwe_ids") or ())
        row_id = str(row["row_id"])
        reach = untrusted_input_reach(row)
        gaps.append({
            "gap_id": f"owasp-gap:{row_id[:24]}",
            "row_id": row_id,
            "component_id": str(row.get("component_id") or "unknown"),
            "control_identity": control_identity,
            "asvs_id": asvs_id,
            "verdict": verdict,
            "control_status": "not_satisfied",
            "verification_status": "independently_assessed",
            "lead_eligible": bool(row.get("lead_eligible", False)),
            **({"untrusted_input": reach} if reach else {}),
            "cwe_ids": sorted(cwe_ids),
            "mechanisms": _failing_mechanisms(row),
            **({"limitations": limits} if (limits := _clipped(limitations_of(failing_obligations(row)))) else {}),
            "subject_spans": spans,
            **({"failures": failures} if (failures := _gap_failures(row)) else {}),
        })
    confirmed = sum(gap.get("untrusted_input") != REACH_NOT_SHOWN for gap in gaps)
    return {
        "schema": OWASP_GAP_SCHEMA,
        "run_id": str(run_id),
        "assessment_mode": str(assessment_mode),
        "controls_assessed": controls_assessed,
        "verified_gaps_indexed": confirmed,
        "gaps_by_verdict": counts,
        "control_gaps": gaps,
        "coverage_gaps": coverage_gaps,
        "telemetry": {
            "owasp.controls_assessed": controls_assessed,
            "owasp.verified_gaps_indexed": confirmed,
        },
    }
