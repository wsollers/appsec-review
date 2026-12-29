"""Deterministic STRIDE threat enumeration of the generated threat model (T-107, step ``threats.enumerate``).

Applies both flow-level and element-level STRIDE templates from ``threat-templates.json``, evaluates
corroborated mitigation evidence without promoting ``Basis.DECLARED`` claims, links threats to
assets, roles, assumptions and system pieces, and computes deterministic priority, precondition and
impact summaries.

A verified control failure reaches a threat only when an operation of the threat's own flow lies in
the function that failed and the threat's template expects that control. The threat then cites it.
A satisfied control reaches a threat by the same rule, as evidence about that one function only: it
never changes the priority.

The priority is the sum of the points in ``Threat.priority_factors``. It depends most on where the
input comes from: code that receives data from another machine or another user is above code that
only takes local input. Code in no reviewed build, and test code, is lowered but still listed.
Where the evidence does not say, the threat keeps a middle value and the factor says so.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, replace
from typing import Any, Iterable, Mapping, Sequence

from appsec_review.graph.bounds import BOUNDS_RULE
from appsec_review.threat_model.assemble import (
    IN_REVIEWED_BUILDS, NOT_IN_REVIEWED_BUILDS, REVIEWED_BUILDS_UNKNOWN, SOURCE_ROOT, Assembly, CheckedPlace,
    bounded_evidence, contacts_other_machine, evidence_files, failed_places, passed_places, possible_remote_sender,
    remote_sender, takes_remote_input,
)
from appsec_review.threat_model.contract import (
    Asset, AssetKind, AssetSensitivity, Basis, BoundaryKind, ControlAssessment, ControlAssessmentState, Element, ElementKind,
    EvidenceRef, ExpectedControl, Fact, FactKind, Flow, Interaction,
    Limits, Mitigation, MitigationState, PriorityFactor, PriorityFactorKind, Stride, Threat, ThreatPriority, ThreatState,
    element_id,
)
from appsec_review.threat_model.languages import runtime_family
from appsec_review.threat_model.reference import Reference
from appsec_review.threat_model.view import truncated_gap

THREAT_BOUND = "threats.max_threats"

_EXTERNAL_REPUDIATION_BOUNDARIES = frozenset({
    BoundaryKind.NETWORK, BoundaryKind.PRIVILEGE, BoundaryKind.SUPPLY_CHAIN,
})
_HIGH_RISK_INTERACTIONS = frozenset({
    Interaction.PROCESS_SPAWN,
    Interaction.CODE_LOAD,
    Interaction.DESERIALIZE,
    Interaction.DATASTORE_QUERY,
    Interaction.AUTH_VERIFY,
    Interaction.SECRET_READ,
    Interaction.PRIVILEGE_CHANGE,
})
# A threat about secrets concerns every secret its elements hold; any other threat only those it is tied to.
_SECRET_INTERACTIONS = frozenset({Interaction.SECRET_READ, Interaction.AUTH_VERIFY})
_SECRET_TEMPLATES = frozenset({"argument-secret-exposure", "environment-secret-exposure"})
_STRIDE_IMPACT_PHRASES: Mapping[Stride, str] = {
    Stride.SPOOFING: "caller or peer identity spoofing",
    Stride.TAMPERING: "unauthorized state or payload tampering",
    Stride.REPUDIATION: "unattributed or deniable security-relevant actions",
    Stride.INFORMATION_DISCLOSURE: "unauthorized disclosure of sensitive data or internals",
    Stride.DENIAL_OF_SERVICE: "resource exhaustion or service degradation",
    Stride.ELEVATION_OF_PRIVILEGE: "unauthorized privilege or capability escalation",
}


def _evidence_path(ev: EvidenceRef) -> str | None:
    if ev.kind != "index_entity" or not ev.locator:
        return None
    return ev.locator.split(":", 1)[0]


def _context_only_source(path: str) -> bool:
    parts = path.replace("\\", "/").casefold().split("/")
    stem = parts[-1].rsplit(".", 1)[0]
    return (not {"test", "tests", "fixtures", "examples", "docs", "__tests__"}.isdisjoint(parts[:-1])
            or stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec")))


def _test_source(path: str) -> bool:
    return _context_only_source(path) and {"examples", "docs"}.isdisjoint(path.casefold().split("/")[:-1])


_GENERIC_ROOT_DIRS = frozenset({
    "src", "source", "lib", "app", "pkg", "cmd", "internal",
    "services", "packages", "modules", "crates", "apps",
})


def _top_segment(path: str) -> str:
    stripped = path.strip("/").replace("\\", "/")
    parts = [p for p in stripped.split("/") if p]
    if len(parts) < 2:
        return ""
    if parts[0].lower() in _GENERIC_ROOT_DIRS:
        return f"{parts[0]}/{parts[1]}" if len(parts) >= 3 else ""
    return parts[0]


_MAX_BOUNDARY_CONTROLS_PER_FLOW = 8
# Every threat of a program repeats the ids of all its assets. Together the lists take at most this part of
# ``max_core_bundle_kb``; when they need more, the longest are cut, but never below the minimum.
ASSET_LISTS_SHARE = 8
MIN_LISTED_ASSETS = 100
_LISTED_ASSET_BYTES = 28


def _bounded_asset_lists(threats: Sequence[Threat], limits: Limits) -> tuple[Threat, ...]:
    """Cut the longest asset lists when they do not fit; the assets' ``held_by`` still names every one."""
    room = limits.max_core_bundle_kb * 1024 // ASSET_LISTS_SHARE // _LISTED_ASSET_BYTES
    lengths = sorted(len(item.asset_ids) for item in threats)
    if sum(lengths) <= room:
        return tuple(threats)
    most = MIN_LISTED_ASSETS
    for index, length in enumerate(lengths):
        share = room // (len(lengths) - index)
        if length > share:
            most = max(most, share)
            break
        room -= length
    return tuple(item if len(item.asset_ids) <= most else replace(
        item, asset_ids=item.asset_ids[:most], relevant_asset_count=min(item.relevant_asset_count, most),
        impact_summary=f"{item.impact_summary} This threat lists the first {most}.") for item in threats)


def bind_boundary_controls(
    assembly: Assembly,
    hints: Sequence[Fact],
    limits: Limits,
) -> Assembly:
    """Keep nearby observations as context; never add their citations to a flow's operation evidence."""
    if not assembly.flows:
        return assembly

    elements_by_id: dict[str, Element] = {elem.id: elem for elem in assembly.elements}
    ref_limit = limits.max_evidence_refs_per_element
    valid_hints = [
        fact for fact in hints
        if fact.kind is FactKind.MITIGATION_HINT and fact.evidence and not fact.attributes.get("operation_ref")
        and not fact.attributes.get("passed_places")
    ]

    updated_flows: list[Flow] = []
    changed = False
    for flow in assembly.flows:
        if not flow.crosses:
            updated_flows.append(flow)
            continue
        changed = True
        endpoint_objs = [elements_by_id[eid] for eid in (flow.source, flow.target) if eid in elements_by_id]
        endpoint_ids = {flow.source, flow.target}
        endpoint_names = {e.name.lower() for e in endpoint_objs}
        for e in endpoint_objs:
            if isinstance(pname := e.attributes.get("parent_process"), str) and pname.strip():
                endpoint_names.add(pname.strip().lower())
        endpoint_comps = {c for e in endpoint_objs for c in e.component_ids}
        endpoint_units = {
            u for e in endpoint_objs if isinstance(u := e.attributes.get("build_unit_id"), str) and u
        }
        direct_flow_paths = {lp for ev in flow.evidence if (lp := _evidence_path(ev)) is not None}
        module_paths = set(direct_flow_paths)
        for e in endpoint_objs:
            if isinstance(p := e.attributes.get("path"), str) and p:
                module_paths.add(p)
            for mod_p in (e.attributes.get("source_modules") or ()):
                if isinstance(mod_p, str) and mod_p:
                    module_paths.add(mod_p)
        flow_prefixes = {_top_segment(p) for p in module_paths if _top_segment(p)}

        observations: dict[tuple[str, str], dict[str, Any]] = {}
        for fact in valid_hints:
            attrs = fact.attributes
            target_id = attrs.get("flow_id") or attrs.get("element_id") or attrs.get("target_id")
            comp_id = attrs.get("component_id")
            unit_id = attrs.get("build_unit_id")
            hint_path = attrs.get("path")
            if not isinstance(hint_path, str) or not hint_path:
                hint_path = next((_evidence_path(ev) for ev in fact.evidence if _evidence_path(ev)), None)

            scope = "run"
            if isinstance(target_id, str) and target_id.strip():
                scope = "subject"
                t_norm = target_id.strip()
                if t_norm != flow.id and t_norm not in endpoint_ids and t_norm.lower() not in endpoint_names:
                    continue
            elif isinstance(hint_path, str) and hint_path.strip():
                scope = "file" if hint_path in module_paths else "directory"
                is_sink_specific = bool(attrs.get("sink_class"))
                if is_sink_specific and direct_flow_paths:
                    if hint_path not in direct_flow_paths:
                        continue
                else:
                    h_top = _top_segment(hint_path)
                    path_hit = (
                        hint_path in module_paths
                        or (bool(h_top) and h_top in flow_prefixes)
                    )
                    if not path_hit:
                        continue
            elif isinstance(comp_id, str) and comp_id.strip():
                scope = "component"
                if comp_id not in endpoint_comps and comp_id.lower() not in endpoint_names:
                    continue
            elif isinstance(unit_id, str) and unit_id.strip():
                scope = "build unit"
                if unit_id not in endpoint_units:
                    continue

            ev = fact.evidence[0]
            label = attrs.get("control_id") or attrs.get("mitigation_kind") or fact.name
            observations[str(label), ev.ref] = {
                "control_id": str(label), "kind": attrs.get("mitigation_kind"), "state": "context_only",
                "source": attrs.get("source"), "scope": scope,
                "summary": f"{scope.capitalize()} context: {attrs.get('summary') or fact.name}"[:160],
                "locator": ev.locator, "evidence": asdict(ev),
            }
        selected = sorted(observations)[:min(_MAX_BOUNDARY_CONTROLS_PER_FLOW, ref_limit)]
        updated_flows.append(replace(flow, attributes={
            **flow.attributes, "boundary_controls": tuple(observations[key] for key in selected),
            "control_state": "context_only", "boundary_observations_omitted": len(observations) - len(selected),
        }))

    if not changed:
        return assembly
    return replace(assembly, flows=tuple(updated_flows))


_FAILURE_FOUND = "Fix or refute the verified failure of "
_AND_THEN = ". Also: "


def _same_control(control_id: str, expected: ExpectedControl) -> bool:
    """Whether ``ASVS:<version>:<requirement>`` is the requirement of the expected control's release."""
    standard, _, rest = control_id.partition(":")
    version, _, requirement = rest.partition(":")
    return (requirement == expected.requirement_id and bool(version)
            and f"{expected.release}-".startswith(f"{standard.lower()}-{version}-"))


def _places_text(places: Sequence[CheckedPlace]) -> str:
    first = places[0]
    more = len({(item.path, item.start_line, item.control_id) for item in places}) - 1
    return (f"{first.control_id} in {first.function or 'the function'} at {first.path}:{first.start_line}"
            f"{f' and {more} more' if more else ''}")


def _distinct(places: Iterable[CheckedPlace]) -> list[CheckedPlace]:
    found: dict[tuple[str, str, int], CheckedPlace] = {}
    for item in places:
        found.setdefault((item.control_id, item.path, item.start_line), item)
    return list(found.values())


def failure_note(missing_fact: str) -> str:
    """The part of a control's missing fact that names a found failure, or nothing."""
    head, then, _ = missing_fact.partition(_AND_THEN)
    return head + then if head.startswith(_FAILURE_FOUND) else ""


def without_failure(threat: Threat, assessments: Sequence[ControlAssessment],
                    ) -> tuple[Threat, tuple[ControlAssessment, ...]]:
    """The threat and its assessments as they are when no citation of the found failure resolves."""
    factors = tuple(item for item in threat.priority_factors if item.factor is not PriorityFactorKind.MITIGATION)
    return replace(threat, priority=_priority(factors), priority_factors=factors), tuple(
        replace(row, missing_fact=row.missing_fact.removeprefix(failure_note(row.missing_fact)))
        for row in assessments)


def _assess_controls(
    reference: Reference, template_id: str, subjects: tuple[str, ...], obligations: tuple[str, ...],
    evidence: tuple[EvidenceRef, ...], scoped: Mapping[str, Sequence[Fact]], *,
    assess_operation: bool, examined: bool, ref_limit: int, failures: Sequence[CheckedPlace] = (),
    passes: Sequence[CheckedPlace] = (),
) -> tuple[Mitigation, tuple[ControlAssessment, ...]]:
    # Several components share a function, and each has its own row for the same failure: cite one.
    distinct = _distinct(failures)
    failed = {item.evidence.ref: item.evidence for item in distinct[:max(1, ref_limit // 2)]}
    proofs = []
    if assess_operation:
        for anchor in evidence:
            for fact in scoped.get(anchor.ref, ()):
                proofs.append((anchor, fact))
    proofs.sort(key=lambda pair: (pair[0].ref, pair[1].evidence[0].ref))
    used: dict[str, EvidenceRef] = {}
    assessments = []
    supplier = reference.supplier_role_for(template_id)
    missing = f"For {', '.join(subjects)}: {' '.join(obligations)}"
    for expected in reference.expected_controls_for(template_id):
        decision = ControlAssessment(expected, ControlAssessmentState.CANNOT_VERIFY, None, (), missing, supplier)
        for anchor, fact in proofs:
            attrs = fact.attributes
            if attrs.get("control_id") != expected.requirement_id:
                continue
            if (attrs.get("mitigation_kind") == "reviewed_function_permission"
                    and expected.failure_mode in {"FM-AUTHZ-ABSENT", "FM-AUTHZ-DECISION"}
                    and anchor.rule == "owasp.recognized_route" and anchor.locator
                    and anchor.publication.job == "job_owasp_control_assessment"
                    and any(ev.rule == "owasp.reviewed_permission" and ev.basis is Basis.VERIFIED_SEMANTIC
                            and ev.entity_id == anchor.entity_id and ev.publication == anchor.publication
                            and ev.locator == anchor.locator.removesuffix("/obligation/subject") + "/final_outcome"
                            for ev in fact.evidence)):
                rest = "Verify permission policy on the remaining operations and entry paths."
            elif (attrs.get("mitigation_kind") == BOUNDS_RULE and anchor.entity_kind == "entry_point"
                  and anchor.publication.job == "job_code_graph_index" and anchor.basis is Basis.VERIFIED_SEMANTIC
                  and {"dataflow_path", "guard_fact"} <= {
                      ev.entity_kind for ev in fact.evidence if ev.rule == BOUNDS_RULE
                      and ev.basis is Basis.VERIFIED_SEMANTIC and ev.publication.job == anchor.publication.job}
                  and attrs.get("failure_mode") == expected.failure_mode == "FM-BUFFER-WRITE"):
                rest = "Verify lower bounds, other uses of lengths and indices, and the remaining paths."
            else:
                continue
            citations = {ev.ref: ev for ev in (*fact.evidence, anchor)}
            if len(used.keys() | citations.keys() | failed.keys()) > ref_limit:
                decision = replace(decision, missing_fact=(
                    f"Publish the complete operation and supporting citation set for {expected.requirement_id}; "
                    f"the configured {ref_limit}-reference limit cannot retain it."
                ), supplier_role="Review operator")
                continue
            used.update(citations)
            decision = ControlAssessment(expected, ControlAssessmentState.PARTIALLY_SUPPORTED, attrs["summary"],
                                         tuple(sorted(citations)), rest, supplier)
            break
        if assess_operation and decision.state is ControlAssessmentState.CANNOT_VERIFY:
            shown, support = [], {}
            for item in _distinct(passes):
                if not _same_control(item.control_id, expected):
                    continue
                anchor = next(ev for ev in evidence if item.holds(ev))
                more = {**support, item.evidence.ref: item.evidence, anchor.ref: anchor}
                if len(used.keys() | more.keys() | failed.keys()) <= ref_limit:
                    shown.append(item)
                    support = more
            if shown:
                used.update(support)
                decision = ControlAssessment(
                    expected, ControlAssessmentState.PARTIALLY_SUPPORTED,
                    f"Two independent assessments found the control satisfied: "
                    f"{', '.join(_places_text([item]) for item in shown)}. "
                    "This covers only the named code, not the threat.",
                    tuple(sorted(support)),
                    f"Check {expected.requirement_id} in every other operation and entry path of the flow. {missing}",
                    supplier)
        broken = [item for item in distinct if _same_control(item.control_id, expected)]
        if broken:
            decision = replace(decision, missing_fact=(
                f"{_FAILURE_FOUND}{_places_text(broken)}{_AND_THEN}{decision.missing_fact}"))
        assessments.append(decision)
    if not assessments:
        assessments.append(ControlAssessment(None, ControlAssessmentState.CANNOT_VERIFY, None, (), missing,
                                             supplier, reference.control_selections[template_id].unmapped_reason))
    if failed:
        cited = {**used, **failed}
        return Mitigation(MitigationState.GAP_IDENTIFIED, tuple(cited[k] for k in sorted(cited))), tuple(assessments)
    mitigation = (Mitigation(MitigationState.PARTIALLY_MITIGATED, tuple(used[k] for k in sorted(used))) if used
                  else Mitigation(MitigationState.NOT_FOUND_IN_EVIDENCE if examined
                                  else MitigationState.NOT_EXAMINED))
    return mitigation, tuple(assessments)


class _InputOrigins:
    """Where the input of a flow or element comes from, as the points and reason of its factor.

    A program the model shows in several parts is one process at run time: what one part receives can
    reach the others. The part that receives it ranks one step above the rest of its program.

    "Local input only" is said only of a program whose extent is known, which its build unit states. Code
    without one is grouped by folder, so the code that receives its input may stand in another folder group.
    A program known only by a project whose entries could not all be followed may have further files too.
    """

    def __init__(self, assembly: Assembly, reference: Reference) -> None:
        self._reference = reference
        processes = [item for item in assembly.elements if item.kind is ElementKind.PROCESS]
        self._processes = {item.id: item.name for item in processes}
        self._program = {item.id: str(item.attributes.get("parent_process_id") or item.id) for item in processes}
        self._parts: dict[str, list[str]] = defaultdict(list)
        for item in sorted(processes, key=lambda item: (item.name, item.id)):
            self._parts[self._program[item.id]].append(item.id)
        self._remote = {(item.process, item.interaction) for item in assembly.entry_points
                        if remote_sender(item.source_class)}
        self._possible = {(self._program.get(item.process), item.interaction) for item in assembly.entry_points
                          if possible_remote_sender(item.source_class)}
        self._receiving = {pid for pid, _ in self._remote}.union(
            end for flow in assembly.flows if self._receives(flow) for end in self._ends(flow))
        self._exposed = {self._program[item] for boundary in assembly.boundaries
                         if boundary.kind is BoundaryKind.DEPLOYMENT_EXPOSURE
                         for item in boundary.inside if item in self._program}
        self._loose = {self._program[item.id] for item in processes if item.attributes.get("build_unit_id") is None}
        self._list_open = {self._program[item.id] for item in processes if item.attributes.get("project_list_open")}
        self._neighbour = self._receiving_neighbours(processes)
        self._flows: dict[str, list[Flow]] = defaultdict(list)
        for flow in assembly.flows:
            for end in self._ends(flow):
                self._flows[end].append(flow)

    def _receiving_neighbours(self, processes: Sequence[Element]) -> dict[str, str]:
        """For each program of unknown extent, one it may be the same program as and that may receive remote input.

        Both share a language, and a component unless none is recorded for either. The text says which.
        """
        languages: dict[str, set[str]] = defaultdict(set)
        components: dict[str, set[str]] = defaultdict(set)
        receiving: dict[str, str] = {}
        possible = {program for program, _ in self._possible} | self._exposed
        for item in sorted(processes, key=lambda item: (item.name, item.id)):
            program = self._program[item.id]
            if program not in self._loose:
                continue
            paths = {str(path) for key in ("source_paths", "source_modules") for path in item.attributes.get(key) or ()}
            languages[program].update(filter(None, (item.attributes.get("runtime"), *map(runtime_family, paths))))
            components[program].update(item.component_ids)
            if item.id in self._receiving or program in possible:
                receiving.setdefault(program, item.name)
        return {program: f"{name}, in the same " + ("component and language" if components[program] else
                                                    "language (no component is recorded for either)")
                for program in sorted(languages) for other, name in sorted(
                    receiving.items(), key=lambda found: (found[1], found[0]), reverse=True)
                if other != program and languages[program] & languages[other]
                and (components[program] & components[other] or not components[program] and not components[other])}

    def _ends(self, flow: Flow) -> tuple[str, ...]:
        return tuple(end for end in (flow.source, flow.target) if end in self._processes)

    def _receives(self, flow: Flow) -> bool:
        return takes_remote_input(self._reference, flow.interaction) or any(
            (end, flow.interaction) in self._remote for end in self._ends(flow))

    def _others(self, item: str) -> list[str]:
        """The other parts of the program ``item`` is a part of."""
        return [part for part in self._parts.get(self._program.get(item, ""), ()) if part != item]

    def of_flow(self, flow: Flow) -> tuple[int, str]:
        ends = self._ends(flow)
        if self._receives(flow):
            return 5, "receives input from another machine or another user"
        if contacts_other_machine(self._reference, flow.interaction):
            return 3, "exchanges data with another machine that it contacts itself"
        receiving = sorted(self._processes[end] for end in ends if end in self._receiving)
        if receiving:
            return 2, (f"local input, but {', '.join(receiving)} also receives input from another machine or "
                       "another user (whether that reaches this place is not shown)")
        receiving = [self._processes[part] for end in ends for part in self._others(end) if part in self._receiving]
        if receiving:
            return 2, (f"local input, but {receiving[0]}, another part of the same program, receives input from "
                       "another machine or another user (whether that reaches this place is not shown)")
        if any((self._program[end], flow.interaction) in self._possible for end in ends):
            return 2, "unknown: the sender is only possibly another machine or another user"
        programs = [self._program[end] for end in ends]
        if any(program in self._exposed for program in programs):
            return 2, "unknown: a declared deployment exposes it, but no flow shows who reaches it"
        if neighbours := [self._neighbour[program] for program in programs if program in self._neighbour]:
            return 2, (f"unknown: no build says which program this code belongs to, and {neighbours[0]}, "
                       "receives or may receive input from another machine or another user")
        if any(program in self._list_open for program in programs):
            return 2, ("unknown: only local input is seen in the files its project names, but not every entry of that "
                       "project could be followed, so it may have code that receives other input")
        if any(program in self._loose for program in programs):
            return 1, "only local input is seen in this code; no build says which program it belongs to"
        return 1, "takes local input only"

    def of_element(self, element_ids: Sequence[str], touching: Iterable[Flow], exposed: bool) -> tuple[int, str]:
        if any(item in self._receiving for item in element_ids):
            return 4, "receives input from another machine or another user"
        origins = [self.of_flow(flow) for flow in touching]
        points, reason = max(origins, default=(2, "unknown: no flow shows where its input comes from"))
        if points == 1 and (exposed or any(self._program.get(item) in self._exposed for item in element_ids)):
            points, reason = 2, "unknown: a declared deployment exposes it, but no flow shows who reaches it"
        points = min(points, 4)
        for part in (part for item in element_ids for part in self._others(item)):
            found, why = (4, "receives input from another machine or another user") if part in self._receiving else max(
                map(self.of_flow, self._flows[part]), default=(0, ""))
            shared = max(2, found - 1) if found > 1 else 0
            if shared > points:
                known = not why.startswith("unknown: ")
                points = shared
                reason = (f"{'' if known else 'unknown: for '}{self._processes[part]}, another part of the same program"
                          f"{',' if known else ':'} {why.removeprefix('unknown: ')}")
        return points, reason


def _reviewed_builds_factor(processes: Sequence[Element], flow_files: frozenset[str]) -> PriorityFactor:
    """The best state among the processes a threat is about: one program in a build is enough."""
    def state(process: Element) -> tuple[int, str]:
        own = {str(path) for key in ("source_paths", "source_modules") for path in process.attributes.get(key) or ()}
        if process.attributes.get("test_only") or own and all(map(_test_source, own)):
            return 2, "test code"
        found = process.attributes.get("reviewed_builds", REVIEWED_BUILDS_UNKNOWN)
        why = process.attributes.get("reviewed_builds_reason") or "the build evidence does not say"
        return {IN_REVIEWED_BUILDS: (0, "in the reviewed builds"),
                NOT_IN_REVIEWED_BUILDS: (3, "not in the reviewed builds")}.get(
                    found, (1, f"unknown: {why}"))

    rank, reason = min(map(state, processes), default=(
        1, "unknown: no program is shown to use this, so the build evidence does not apply"))
    if flow_files and all(map(_test_source, flow_files)):
        rank, reason = 2, "test code"
    return PriorityFactor(PriorityFactorKind.REVIEWED_BUILDS, -3 if rank > 1 else 0, reason)


def _priority_factors(
    *,
    origin: tuple[int, str],
    stride: Stride,
    interactions: frozenset[Interaction],
    sensitivities: frozenset[AssetSensitivity],
    failures: Sequence[CheckedPlace],
    reviewed_builds: PriorityFactor,
) -> tuple[PriorityFactor, ...]:
    kind = PriorityFactorKind
    factors = [PriorityFactor(kind.INPUT_ORIGIN, *origin)]
    if AssetSensitivity.RESTRICTED_SECRET in sensitivities:
        factors.append(PriorityFactor(kind.ASSET, 2, "a secret is tied to it"))
    elif AssetSensitivity.CONFIDENTIAL in sensitivities:
        factors.append(PriorityFactor(kind.ASSET, 1, "a confidential asset is tied to it"))

    risky = sorted(item.value for item in interactions & _HIGH_RISK_INTERACTIONS)
    if risky:
        factors.append(PriorityFactor(kind.INTERACTION, 2, f"high-risk interaction: {', '.join(risky)}"))
    elif stride in {Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING} and interactions:
        factors.append(PriorityFactor(kind.INTERACTION, 1, f"{stride.value.replace('_', ' ')} through an interaction"))

    # A protection never lowers a threat: it is seen in one place, and the threat is about all of them.
    if failures:
        factors.append(PriorityFactor(kind.MITIGATION, 2, f"verified control failure: {_places_text(failures)}"))
    return (*factors, reviewed_builds)


def _priority(factors: Iterable[PriorityFactor]) -> ThreatPriority:
    score = sum(item.points for item in factors)
    if score >= 6:
        return ThreatPriority.PRIORITY_1_IMMEDIATE
    if score >= 4:
        return ThreatPriority.PRIORITY_2_ELEVATED
    if score >= 2:
        return ThreatPriority.PRIORITY_3_STANDARD
    return ThreatPriority.PRIORITY_4_BACKGROUND


def _build_precondition(
    *,
    element_names: Sequence[str],
    flow: Flow | None,
    boundary_names: Sequence[str],
    role_names: Sequence[str],
    interaction: Interaction | None,
) -> str:
    caller = role_names[0] if role_names else "Caller or peer"
    bdesc = boundary_names[0] if boundary_names else "trust boundary"
    if flow is not None:
        return f"{caller} sends or triggers {flow.interaction.value} traffic across {bdesc} involving {', '.join(element_names)}."
    if interaction is not None:
        return f"{caller} reaches {', '.join(element_names)} via {interaction.value} within {bdesc}."
    return f"{caller} interacts with {', '.join(element_names)} across or within {bdesc}."


def _build_impact_summary(
    *,
    stride: Stride,
    element_names: Sequence[str],
    lead_asset: Asset | None,
    relevant: int,
    held: int,
) -> str:
    consequence = _STRIDE_IMPACT_PHRASES[stride]
    target_desc = ", ".join(element_names)
    if lead_asset is not None:
        prop_str = "/".join(item.value for item in lead_asset.cia_concerns)
        text = f"Unmitigated risk enables {consequence} on {target_desc}, threatening {prop_str} of {lead_asset.name}."
    else:
        text = f"Unmitigated risk enables {consequence} affecting {target_desc}."
    if held == relevant:
        return text
    return f"{text} {asset_total(relevant, held)}"


def asset_total(relevant: int, held: int) -> str:
    """How many of the assets a threat's elements hold belong to the threat itself."""
    return (f"Of the {held} assets held there, {relevant or 'none'} "
            f"{'is' if relevant < 2 else 'are'} tied to its own flow, store or files.")


def enumerate_threats(
    assembly: Assembly,
    reference: Reference,
    limits: Limits,
    *,
    unit_id: str = "threats.enumerate",
    emit_element_stride_threats: bool = True,
    mitigation_facts: Sequence[Fact] = (),
) -> tuple[tuple[Threat, ...], tuple[Mapping[str, Any], ...]]:
    """Enumerate deterministic flow and element STRIDE candidate threats, sorted by id."""
    boundaries_by_id = {b.id: b for b in assembly.boundaries}
    elements_by_id = {e.id: e for e in assembly.elements}
    actors_by_id = {a.id: a for a in assembly.actors}
    eps_by_proc: dict[str, set[str]] = {}
    for ep in assembly.entry_points:
        eps_by_proc.setdefault(ep.process, set()).add(ep.id)

    assets_by_holder: dict[str, list[Any]] = {}
    for asset in assembly.assets:
        for holder in asset.held_by:
            assets_by_holder.setdefault(holder, []).append(asset)

    files = {item.id: evidence_files(item.evidence).union(assembly.evidence_files.get(item.id, ()))
             for item in (*assembly.flows, *assembly.assets)}

    def concerned(asset: Asset, template_id: str, flow: Flow | None, element_ids: tuple[str, ...]) -> bool:
        if asset.sensitivity is AssetSensitivity.RESTRICTED_SECRET and (
                template_id in _SECRET_TEMPLATES or flow is not None and flow.interaction in _SECRET_INTERACTIONS):
            return True
        if flow is not None:
            return not files[flow.id].isdisjoint(files[asset.id])
        return any(eid in asset.held_by and elements_by_id[eid].kind is ElementKind.DATA_STORE for eid in element_ids)

    origins = _InputOrigins(assembly, reference)
    flows_by_elem: dict[str, list[Flow]] = {e.id: [] for e in assembly.elements}
    for flow in assembly.flows:
        flows_by_elem.setdefault(flow.source, []).append(flow)
        if flow.target != flow.source:
            flows_by_elem.setdefault(flow.target, []).append(flow)

    elem_boundaries: dict[str, set[str]] = {e.id: set() for e in assembly.elements}
    for b in assembly.boundaries:
        for member in b.inside:
            if member in elem_boundaries:
                elem_boundaries[member].add(b.id)
    for flow in assembly.flows:
        for bid in flow.crosses:
            if bid in boundaries_by_id:
                elem_boundaries.setdefault(flow.source, set()).add(bid)
                elem_boundaries.setdefault(flow.target, set()).add(bid)
    for elem in assembly.elements:
        if elem.kind is ElementKind.DATA_STORE and not elem_boundaries[elem.id]:
            for flow in flows_by_elem.get(elem.id, ()):
                peer_id = flow.source if flow.target == elem.id else flow.target
                elem_boundaries[elem.id].update(elem_boundaries.get(peer_id, ()))

    flow_membership: dict[str, set[str]] = defaultdict(set)
    for flow in assembly.flows:
        for item in flow.evidence:
            flow_membership[item.ref].add(flow.id)
    scoped: dict[str, list[Fact]] = defaultdict(list)
    for fact in mitigation_facts:
        anchor = fact.attributes.get("operation_ref")
        if (fact.kind is not FactKind.MITIGATION_HINT or fact.basis is not Basis.VERIFIED_SEMANTIC
                or not isinstance(anchor, str) or len(flow_membership.get(anchor, ())) != 1):
            continue
        paths = {str(fact.attributes.get("path") or ""), *(_evidence_path(ev) or "" for ev in fact.evidence)}
        if any(_context_only_source(path) for path in paths):
            continue
        scoped[anchor].append(fact)

    def in_flows(places: Iterable[CheckedPlace]) -> dict[str, list[CheckedPlace]]:
        reviewed = [item for item in places if not _context_only_source(item.path)]
        return {flow.id: [item for item in reviewed if any(map(item.holds, flow.evidence))]
                for flow in assembly.flows}

    failed = failed_places(mitigation_facts)
    failed_at = {(item.control_id, item.path, item.start_line) for item in failed}
    flow_failures = in_flows(failed)
    flow_passes = in_flows(item for item in passed_places(mitigation_facts)
                           if (item.control_id, item.path, item.start_line) not in failed_at)

    def concerning(places: Mapping[str, list[CheckedPlace]], template_id: str, flow: Flow | None,
                   element_ids: tuple[str, ...]) -> list[CheckedPlace]:
        """The places inside the flow whose control the threat's template expects."""
        found = places.get(flow.id, ()) if flow is not None else ()
        if not found:
            return []
        components = {item for eid in element_ids for item in elements_by_id[eid].component_ids}
        return [item for item in found
                if (not components or not item.component_id or item.component_id in components)
                and any(_same_control(item.control_id, expected)
                        for expected in reference.expected_controls_for(template_id))]

    def make_threat(
        *,
        identity: str,
        stride: Stride,
        template_id: str,
        title: str,
        question: str,
        element_ids: tuple[str, ...],
        flow_ids: tuple[str, ...],
        boundary_ids: tuple[str, ...],
        evidence: tuple[EvidenceRef, ...],
        obligations: tuple[str, ...],
        flow_obj: Flow | None,
        interactions: frozenset[Interaction],
    ) -> Threat:
        crosswalk = {key: list(values) for key, values in reference.crosswalk_for(template_id).items()}
        assess_operation = (flow_obj is not None and flow_obj.attributes.get("ownership") != SOURCE_ROOT
                            and not any(elements_by_id[eid].attributes.get("test_only") for eid in element_ids))
        failures = concerning(flow_failures, template_id, flow_obj, element_ids)
        mitigation, assessments = _assess_controls(
            reference, template_id, flow_ids or element_ids, obligations, evidence, scoped,
            assess_operation=assess_operation, examined=bool(mitigation_facts),
            ref_limit=limits.max_mitigation_refs_per_threat, failures=failures,
            passes=concerning(flow_passes, template_id, flow_obj, element_ids),
        )

        held = {a.id: a for eid in element_ids for a in assets_by_holder.get(eid, ())}
        tied = {aid for aid, a in held.items() if concerned(a, template_id, flow_obj, element_ids)}
        touching = [flow_obj] if flow_obj is not None else list(
            {f.id: f for eid in element_ids for f in flows_by_elem.get(eid, ())}.values())
        near_files = frozenset().union(*(files[f.id] for f in touching))
        near = {aid for aid in held if aid in tied or not near_files.isdisjoint(files[aid])}
        matched_assets = sorted(
            held.values(),
            key=lambda a: (a.id not in tied, a.id not in near, tuple(AssetSensitivity).index(a.sensitivity),
                           a.asset_kind is AssetKind.APPLICATION_DATA, a.id),
        )
        asset_ids = tuple(a.id for a in matched_assets)

        ep_candidates = set().union(*(eps_by_proc.get(eid, set()) for eid in element_ids)) if element_ids else set()
        b_set = frozenset(boundary_ids)
        e_set = frozenset(element_ids)
        role_objs = [
            r for r in assembly.roles
            if (set(r.boundary_ids) & b_set)
            or (set(r.allowed_entry_point_ids) & ep_candidates)
            or any(
                aid in actors_by_id and actors_by_id[aid].external_entity in e_set
                for aid in r.actor_ids
            )
        ]
        role_ids = tuple(sorted(r.id for r in role_objs))

        subj_scope = e_set | frozenset(flow_ids) | b_set | frozenset(asset_ids) | frozenset(role_ids)
        assumption_ids = tuple(sorted(
            asmp.id for asmp in assembly.assumptions if set(asmp.subject_ids) & subj_scope
        ))

        pids: set[str] = set()
        if flow_obj is not None:
            pids.update(flow_obj.piece_ids)
        if not pids:
            for eid in element_ids:
                if eid in elements_by_id:
                    pids.update(elements_by_id[eid].piece_ids)
        piece_ids = tuple(sorted(pids))

        b_kinds = frozenset(boundaries_by_id[bid].kind for bid in boundary_ids if bid in boundaries_by_id)
        sensitivities = frozenset(held[aid].sensitivity for aid in tied)
        users = {*element_ids, *(end for f in touching for end in (f.source, f.target))}
        named = [elements_by_id[eid] for eid in element_ids if elements_by_id[eid].kind is ElementKind.PROCESS]
        factors = _priority_factors(
            origin=origins.of_flow(flow_obj) if flow_obj is not None else origins.of_element(
                element_ids, touching, BoundaryKind.DEPLOYMENT_EXPOSURE in b_kinds),
            stride=stride,
            interactions=interactions,
            sensitivities=sensitivities,
            failures=failures,
            reviewed_builds=_reviewed_builds_factor(
                named or [elements_by_id[eid] for eid in sorted(users)
                          if elements_by_id[eid].kind is ElementKind.PROCESS],
                files[flow_obj.id] if flow_obj is not None else frozenset()),
        )
        elem_names = [elements_by_id[eid].name for eid in element_ids if eid in elements_by_id] or list(element_ids)
        b_names = [
            boundaries_by_id[bid].name or boundaries_by_id[bid].kind.value
            for bid in boundary_ids if bid in boundaries_by_id
        ]
        r_names = [r.name for r in sorted(role_objs, key=lambda x: x.id)]
        lead_interaction = flow_obj.interaction if flow_obj is not None else (
            min(interactions, key=lambda x: x.value) if interactions else None
        )
        precondition = _build_precondition(
            element_names=elem_names,
            flow=flow_obj,
            boundary_names=b_names,
            role_names=r_names,
            interaction=lead_interaction,
        )
        impact_summary = _build_impact_summary(
            stride=stride,
            element_names=elem_names,
            lead_asset=matched_assets[0] if near else None,
            relevant=len(near),
            held=len(held),
        )

        return Threat(
            identity,
            ThreatState.CANDIDATE,
            stride,
            template_id,
            title,
            question,
            element_ids,
            flow_ids,
            boundary_ids,
            evidence,
            obligations,
            mitigation,
            (),
            crosswalk,
            asset_ids=asset_ids,
            role_ids=role_ids,
            assumption_ids=assumption_ids,
            piece_ids=piece_ids,
            priority=_priority(factors),
            precondition=precondition,
            impact_summary=impact_summary,
            control_assessments=assessments,
            priority_factors=factors,
            relevant_asset_count=len(near),
        )

    threats: dict[str, Threat] = {}
    for flow in assembly.flows:
        direction = flow.attributes.get("direction")
        for boundary in flow.crosses:
            if boundary not in boundaries_by_id:
                continue
            for template in reference.templates_for(flow.interaction, boundaries_by_id[boundary].kind, direction):
                identity = element_id("threat", {"template": template.template_id, "flow": flow.id})
                threats[identity] = make_threat(
                    identity=identity,
                    stride=template.stride,
                    template_id=template.template_id,
                    title=template.title,
                    question=template.question,
                    element_ids=tuple(sorted({flow.source, flow.target})),
                    flow_ids=(flow.id,),
                    boundary_ids=flow.crosses,
                    evidence=flow.evidence,
                    obligations=template.obligations,
                    flow_obj=flow,
                    interactions=frozenset((flow.interaction,)),
                )

    if emit_element_stride_threats and assembly.boundaries:
        ref_limit = limits.max_evidence_refs_per_element
        for elem in assembly.elements:
            touching = flows_by_elem.get(elem.id, ())
            touching_interactions = frozenset(f.interaction for f in touching)
            if elem.kind is ElementKind.EXTERNAL_ENTITY:
                ext_bids = tuple(sorted({
                    bid for f in touching for bid in f.crosses
                    if bid in boundaries_by_id and boundaries_by_id[bid].kind in _EXTERNAL_REPUDIATION_BOUNDARIES
                }))
                if not ext_bids:
                    continue
                for etmpl in reference.element_templates_for(ElementKind.EXTERNAL_ENTITY, None):
                    identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                    threats[identity] = make_threat(
                        identity=identity,
                        stride=etmpl.stride,
                        template_id=etmpl.template_id,
                        title=etmpl.title,
                        question=etmpl.question,
                        element_ids=(elem.id,),
                        flow_ids=(),
                        boundary_ids=ext_bids,
                        evidence=elem.evidence,
                        obligations=etmpl.obligations,
                        flow_obj=None,
                        interactions=touching_interactions,
                    )
            elif elem.kind is ElementKind.PROCESS:
                pbids = tuple(sorted(elem_boundaries.get(elem.id, set())))
                if not pbids:
                    continue
                for etmpl in reference.element_templates_for(ElementKind.PROCESS, None):
                    identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                    threats[identity] = make_threat(
                        identity=identity,
                        stride=etmpl.stride,
                        template_id=etmpl.template_id,
                        title=etmpl.title,
                        question=etmpl.question,
                        element_ids=(elem.id,),
                        flow_ids=(),
                        boundary_ids=pbids,
                        evidence=elem.evidence,
                        obligations=etmpl.obligations,
                        flow_obj=None,
                        interactions=touching_interactions,
                    )
            elif elem.kind is ElementKind.DATA_STORE:
                sbids = tuple(sorted(elem_boundaries.get(elem.id, set())))
                if not sbids:
                    continue
                for etmpl in reference.element_templates_for(ElementKind.DATA_STORE, None):
                    identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                    threats[identity] = make_threat(
                        identity=identity,
                        stride=etmpl.stride,
                        template_id=etmpl.template_id,
                        title=etmpl.title,
                        question=etmpl.question,
                        element_ids=(elem.id,),
                        flow_ids=(),
                        boundary_ids=sbids,
                        evidence=elem.evidence,
                        obligations=etmpl.obligations,
                        flow_obj=None,
                        interactions=touching_interactions,
                    )
                for ix in sorted(touching_interactions, key=lambda x: x.value):
                    ix_templates = reference.element_templates_for(ElementKind.DATA_STORE, ix)
                    if not ix_templates:
                        continue
                    ix_flows = [f for f in touching if f.interaction is ix]
                    ix_ev = bounded_evidence((ev for f in ix_flows for ev in f.evidence), ref_limit)
                    for etmpl in ix_templates:
                        identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                        threats[identity] = make_threat(
                            identity=identity,
                            stride=etmpl.stride,
                            template_id=etmpl.template_id,
                            title=etmpl.title,
                            question=etmpl.question,
                            element_ids=(elem.id,),
                            flow_ids=(),
                            boundary_ids=sbids,
                            evidence=ix_ev,
                            obligations=etmpl.obligations,
                            flow_obj=None,
                            interactions=frozenset((ix,)),
                        )

    ordered = tuple(threats[identity] for identity in sorted(threats))
    if len(ordered) <= limits.max_threats:
        return _bounded_asset_lists(ordered, limits), ()
    ranked = sorted(ordered, key=lambda threat: tuple(ThreatPriority).index(threat.priority))
    kinds = Counter(threat.priority.value for threat in ranked[limits.max_threats:])
    kept = sorted(ranked[:limits.max_threats], key=lambda threat: threat.id)
    return _bounded_asset_lists(kept, limits), (
        truncated_gap(THREAT_BOUND, limits.max_threats, unit_id=unit_id,
                      dropped=len(ordered) - limits.max_threats, kinds=kinds),)
