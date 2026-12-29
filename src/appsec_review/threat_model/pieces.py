"""Functional system-piece decomposition and self-contained piece projection (T-107, ``assembly.pieces``).

Classifies DFD elements and flows into bounded functional subsystems using ``reference.piece_rules``
(``data/reference/threat-model/functional-pieces.json``), synthesizes ``BoundaryKind.SUBSYSTEM``
trust boundaries, links STRIDE threats per piece, and projects referentially closed per-piece DFD
and threat-model documents.
"""
from __future__ import annotations

from dataclasses import replace
import re
from typing import Any, Iterable, Mapping, Sequence

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model.assemble import (
    BOUNDARY_BOUND, RESOLVE_INTERACTIONS, Assembly, auth_proofs, bounded_evidence,
)
from appsec_review.threat_model.contract import (
    BASIS_PRECEDENCE, EVIDENCE_SCHEMA, RESULT_SCHEMA, AssetKind, AssetSensitivity, AuthProof, Basis, Boundary,
    BoundaryKind, Element, ElementKind, Flow, Limits, NameBasis, PieceKind, SystemPiece, Threat, ThreatPriority, UnknownKind,
    canonical, element_id, strongest, unknown,
)
from appsec_review.threat_model.documents import RESOLVE_ASSET, plain
from appsec_review.threat_model.reference import PieceRule, Reference
from appsec_review.threat_model.view import truncated_gap

PIECE_BOUND = "assembly.max_pieces"
PIECE_THREAT_BOUND = "assembly.max_threats_per_piece"
AUTHENTICATION_PIECE = "assembly.authentication_piece"
NO_AUTHENTICATION_SITE = ("No sign-in check was recognised; this lists only calls the catalog knows, "
                          "so it does not mean there is none.")
NO_IDENTITY_SITE = {
    AuthProof.SHARED_KEY: "The sign-in checks recognised show that the client holds a shared key, not who the user is; "
                          "where a connection is tied to a user account is an open question.",
    AuthProof.PEER_CERTIFICATE: "The sign-in checks recognised concern the other side's certificate, not who the user "
                                "is; where a connection is tied to a user account is an open question.",
}

_PRIORITY_ORDER = tuple(ThreatPriority)
_CAMEL_SPLIT = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

_ASSET_KIND_TO_PIECE: Mapping[AssetKind, PieceKind] = {
    AssetKind.CREDENTIAL_SECRET: PieceKind.AUTHENTICATION,
    AssetKind.SESSION_TOKEN: PieceKind.AUTHENTICATION,
    AssetKind.CRYPTOGRAPHIC_MATERIAL: PieceKind.CRYPTOGRAPHY_SECRETS,
    AssetKind.APPLICATION_DATA: PieceKind.DATA_PERSISTENCE,
    AssetKind.CODE_EXECUTION_INTEGRITY: PieceKind.EXECUTION_PLUGINS,
    AssetKind.CONFIGURATION_POLICY: PieceKind.ADMINISTRATION_OPERATIONS,
    AssetKind.AUDIT_TELEMETRY: PieceKind.ADMINISTRATION_OPERATIONS,
}


def _tokenize(*values: Any) -> tuple[frozenset[str], str]:
    tokens: set[str] = set()
    lowered_parts: list[str] = []
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            continue
        expanded = _CAMEL_SPLIT.sub(r"\1_\2", raw).lower()
        lowered_parts.append(expanded.replace("-", "_"))
        tokens.update(_TOKEN_RE.findall(expanded))
    return frozenset(tokens), " ".join(lowered_parts)


def _matches_keywords(tokens: frozenset[str], joined: str, keywords: Sequence[str]) -> bool:
    for kw in keywords:
        norm = kw.strip().lower().replace("-", "_")
        if not norm:
            continue
        if "_" in norm or "/" in norm or "." in norm:
            if norm in joined:
                return True
        elif norm in tokens:
            return True
    return False


def _locator_path(locator: str | None) -> str | None:
    if not locator:
        return None
    head = locator.split(":", 1)[0]
    if "/" in head or "." in head:
        return head
    return None


def _element_keyword_surface(
    elem: Element,
    ep_symbols: Sequence[str | None],
    touching_flows: Sequence[Flow],
    unweighted_locations: Mapping[str, tuple[str, ...]],
) -> tuple[tuple[frozenset[str], str], tuple[frozenset[str], str]]:
    tag_items: list[Any] = []
    path_items: list[Any] = []
    if elem.name_basis is not NameBasis.DERIVED:
        tag_items.append(elem.name)
    for key in ("package", "store_type", "entity_type"):
        val = elem.attributes.get(key)
        if isinstance(val, str):
            tag_items.append(val)
    if isinstance(pval := elem.attributes.get("path"), str):
        path_items.append(pval)
    for lib in elem.attributes.get("libraries") or ():
        if isinstance(lib, str):
            tag_items.append(lib)
    tag_items.extend(sym for sym in ep_symbols if sym)
    for ev in elem.evidence:
        if (lp := _locator_path(ev.locator)) is not None:
            path_items.append(lp)
    for flow in touching_flows:
        for locator in unweighted_locations.get(flow.id) or [ev.locator for ev in flow.evidence]:
            if (lp := _locator_path(locator)) is not None:
                path_items.append(lp)
    return _tokenize(*tag_items), _tokenize(*path_items)


def _subsystem_boundary_id(piece_slug: str) -> str:
    return element_id("tb", {"subsystem": piece_slug, "kind": BoundaryKind.SUBSYSTEM.value})


def assign_pieces(
    assembly: Assembly,
    reference: Reference,
    limits: Limits,
    *,
    emit_piece_models: bool = True,
    unit_id: str = "assembly.pieces",
) -> Assembly:
    """Decompose ``assembly`` into deterministic ``SystemPiece`` subsystems with ``SUBSYSTEM`` boundaries."""
    if not emit_piece_models or not assembly.elements:
        return assembly

    limit = limits.max_evidence_refs_per_element
    elements_by_id = {e.id: e for e in assembly.elements}
    flows_by_id = {f.id: f for f in assembly.flows}
    boundaries_by_id = {b.id: b for b in assembly.boundaries}
    actor_by_id = {a.id: a for a in assembly.actors}

    flows_by_elem: dict[str, list[Flow]] = {e.id: [] for e in assembly.elements}
    for flow in assembly.flows:
        flows_by_elem.setdefault(flow.source, []).append(flow)
        if flow.target != flow.source:
            flows_by_elem.setdefault(flow.target, []).append(flow)

    eps_by_proc: dict[str, list[Any]] = {}
    for ep in assembly.entry_points:
        eps_by_proc.setdefault(ep.process, []).append(ep)

    assets_by_holder: dict[str, list[Any]] = {}
    for asset in assembly.assets:
        for holder in asset.held_by:
            assets_by_holder.setdefault(holder, []).append(asset)

    direct_b_kinds_by_elem: dict[str, set[BoundaryKind]] = {}
    for b in assembly.boundaries:
        for member in b.inside:
            direct_b_kinds_by_elem.setdefault(member, set()).add(b.kind)

    elem_dep_cats: dict[str, frozenset[str]] = {}
    elem_tokens: dict[str, tuple[tuple[frozenset[str], str], tuple[frozenset[str], str]]] = {}
    for elem in assembly.elements:
        cats: set[str] = set()
        for pkg in (elem.attributes.get("package"), *(elem.attributes.get("libraries") or ())):
            if isinstance(pkg, str) and (cat := reference.dependency_category(pkg)) is not None:
                cats.add(cat)
        elem_dep_cats[elem.id] = frozenset(cats)
        ep_syms = [ep.enclosing_symbol for ep in eps_by_proc.get(elem.id, ())]
        elem_tokens[elem.id] = _element_keyword_surface(
            elem, ep_syms, flows_by_elem.get(elem.id, ()), assembly.unweighted_locations)

    specialized_rules = sorted(
        (r for r in reference.piece_rules if r.kind is not PieceKind.CORE_APPLICATION),
        key=lambda r: (r.priority, r.slug),
    )
    core_rule = next(
        (r for r in reference.piece_rules if r.kind is PieceKind.CORE_APPLICATION),
        PieceRule(
            PieceKind.CORE_APPLICATION, "core-application", "Core Application Logic",
            "Application processes, internal data flows and state transitions not claimed by a specialized piece.",
            11, (), (), (), (), (),
        ),
    )

    candidate_specs: list[tuple[PieceRule, set[str], set[str], bool]] = []
    for rule in specialized_rules:
        rule_interactions = frozenset(rule.interactions)
        rule_bkinds = frozenset(rule.boundary_kinds)
        rule_dep_cats = frozenset(rule.dependency_categories)
        matched_elems: set[str] = set()
        matched_flows: set[str] = set()
        structured = False

        for flow in assembly.flows:
            flow_bkinds = {boundaries_by_id[bid].kind for bid in flow.crosses if bid in boundaries_by_id}
            if flow.interaction in rule_interactions or bool(flow_bkinds & rule_bkinds):
                matched_flows.add(flow.id)
                matched_elems.add(flow.source)
                matched_elems.add(flow.target)
                structured = True

        for elem in assembly.elements:
            eid = elem.id
            ep_match = any(ep.interaction in rule_interactions for ep in eps_by_proc.get(eid, ()))
            b_match = bool(direct_b_kinds_by_elem.get(eid, set()) & rule_bkinds)
            dep_match = bool(elem_dep_cats.get(eid, frozenset()) & rule_dep_cats)
            asset_match = any(
                _ASSET_KIND_TO_PIECE.get(a.asset_kind) is rule.kind
                and (a.sensitivity is not AssetSensitivity.UNCLASSIFIED or elem.name_basis is not NameBasis.DERIVED)
                for a in assets_by_holder.get(eid, ())
            )
            if ep_match or b_match or dep_match or asset_match:
                matched_elems.add(eid)
                structured = True
                for tf in flows_by_elem.get(eid, ()):
                    if not rule_interactions or tf.interaction in rule_interactions:
                        matched_flows.add(tf.id)
                        matched_elems.add(tf.source)
                        matched_elems.add(tf.target)
                continue

            (tag_toks, tag_joined), (path_toks, path_joined) = elem_tokens[eid]
            if _matches_keywords(tag_toks, tag_joined, rule.tag_keywords) or _matches_keywords(
                path_toks, path_joined, rule.path_keywords,
            ):
                matched_elems.add(eid)
                for tf in flows_by_elem.get(eid, ()):
                    if not rule_interactions or tf.interaction in rule_interactions:
                        matched_flows.add(tf.id)
                        matched_elems.add(tf.source)
                        matched_elems.add(tf.target)

        if len(matched_elems) >= limits.min_piece_elements:
            candidate_specs.append((rule, matched_elems, matched_flows, structured))

    claimed_elems = set().union(*(elems for _, elems, _, _ in candidate_specs)) if candidate_specs else set()
    claimed_flows = set().union(*(fls for _, _, fls, _ in candidate_specs)) if candidate_specs else set()
    unclaimed_elems = {e.id for e in assembly.elements if e.id not in claimed_elems}
    unclaimed_flows = {f.id for f in assembly.flows if f.id not in claimed_flows}
    if unclaimed_elems or unclaimed_flows:
        core_elems = set(unclaimed_elems)
        core_flows = set(unclaimed_flows)
        for fid in unclaimed_flows:
            fl = flows_by_id[fid]
            core_elems.add(fl.source)
            core_elems.add(fl.target)
        for eid in list(unclaimed_elems):
            for fl in flows_by_elem.get(eid, ()):
                core_flows.add(fl.id)
                core_elems.add(fl.source)
                core_elems.add(fl.target)
        if len(core_elems) >= limits.min_piece_elements:
            candidate_specs.append((core_rule, core_elems, core_flows, True))

    if not candidate_specs:
        return assembly

    gaps = list(assembly.gaps)
    unknowns = list(assembly.unknowns)
    if len(candidate_specs) > limits.max_pieces:
        if not any(gap.get("scope_id") == PIECE_BOUND for gap in gaps):
            gaps.append(truncated_gap(PIECE_BOUND, limits.max_pieces, unit_id=unit_id))
        candidate_specs = candidate_specs[:limits.max_pieces]

    proofs = auth_proofs(assembly.flows)
    if AuthProof.IDENTITY in proofs:
        unlocated = None
    elif proofs:
        unlocated = " ".join(NO_IDENTITY_SITE[proof] for proof in sorted(proofs))
    else:
        unlocated = NO_AUTHENTICATION_SITE
    if unlocated and any(spec[0].kind is PieceKind.AUTHENTICATION for spec in candidate_specs):
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{unlocated} The authentication part lists only things related to it.",
            unit_id=unit_id, scope_id=AUTHENTICATION_PIECE))

    new_boundaries = list(assembly.boundaries)
    sub_boundary_for_slug: dict[str, Boundary] = {}
    sub_crossings_by_flow: dict[str, list[str]] = {}
    boundary_truncated = False

    for rule, elem_ids, _, _ in candidate_specs:
        inside_ids = tuple(sorted(
            eid for eid in elem_ids
            if elements_by_id[eid].kind in {ElementKind.PROCESS, ElementKind.DATA_STORE}
        )) or tuple(sorted(elem_ids))
        if len(new_boundaries) >= limits.max_boundaries:
            boundary_truncated = True
            continue
        sbid = _subsystem_boundary_id(rule.slug)
        inside_set = frozenset(inside_ids)
        crossing_fls = [
            f for f in assembly.flows if (f.source in inside_set) != (f.target in inside_set)
        ]
        ev_source: Iterable[Any] = (
            (ev for f in crossing_fls for ev in f.evidence)
            if crossing_fls
            else (ev for eid in inside_ids for ev in elements_by_id[eid].evidence)
        )
        sb = Boundary(
            sbid,
            BoundaryKind.SUBSYSTEM,
            inside_ids,
            Basis.DERIVED,
            bounded_evidence(ev_source, limit),
            f"Subsystem boundary enclosing {rule.name}",
        )
        new_boundaries.append(sb)
        sub_boundary_for_slug[rule.slug] = sb
        for fl in crossing_fls:
            sub_crossings_by_flow.setdefault(fl.id, []).append(sbid)

    if boundary_truncated and not any(gap.get("scope_id") == BOUNDARY_BOUND for gap in gaps):
        gaps.append(truncated_gap(BOUNDARY_BOUND, limits.max_boundaries, unit_id=unit_id))

    updated_flows_map: dict[str, Flow] = {}
    for flow in assembly.flows:
        extra_sbids = sub_crossings_by_flow.get(flow.id, ())
        if extra_sbids:
            merged_crosses = tuple(sorted(set(flow.crosses) | set(extra_sbids)))
            updated_flows_map[flow.id] = replace(flow, crosses=merged_crosses)
        else:
            updated_flows_map[flow.id] = flow

    all_boundaries_by_id = {b.id: b for b in new_boundaries}
    all_sub_bids = {sb.id for sb in sub_boundary_for_slug.values()}
    pieces: list[SystemPiece] = []
    elem_piece_links: dict[str, set[str]] = {}
    flow_piece_links: dict[str, set[str]] = {}
    role_piece_links: dict[str, set[str]] = {}
    assump_piece_links: dict[str, set[str]] = {}

    for rule, elem_ids, flow_ids, structured in candidate_specs:
        pid = element_id("piece", rule.slug)
        sb = sub_boundary_for_slug.get(rule.slug)
        other_sub_bids = all_sub_bids - ({sb.id} if sb is not None else set())
        sorted_eids = tuple(sorted(elem_ids))
        eid_set = frozenset(sorted_eids)

        piece_fls = set(flow_ids)
        for fl in updated_flows_map.values():
            if fl.source in eid_set and fl.target in eid_set:
                piece_fls.add(fl.id)
        sorted_fids = tuple(sorted(piece_fls))

        b_ids: set[str] = set()
        if sb is not None:
            b_ids.add(sb.id)
        for fid in sorted_fids:
            b_ids.update(
                bid for bid in updated_flows_map[fid].crosses
                if bid in all_boundaries_by_id and bid not in other_sub_bids
            )
        for bid, b in all_boundaries_by_id.items():
            if b.kind is BoundaryKind.STORAGE and set(b.inside) <= eid_set:
                b_ids.add(bid)
        sorted_bids = tuple(sorted(b_ids))

        flow_interactions = {updated_flows_map[fid].interaction for fid in sorted_fids}
        ep_ids = sorted(
            ep.id for ep in assembly.entry_points
            if ep.process in eid_set
            and (not rule.interactions or ep.interaction in rule.interactions or ep.interaction in flow_interactions)
        )
        if not ep_ids:
            ep_ids = sorted(ep.id for ep in assembly.entry_points if ep.process in eid_set)
        sorted_ep_ids = tuple(ep_ids)

        sorted_asset_ids = tuple(sorted(
            a.id for a in assembly.assets if set(a.held_by) & eid_set
        ))
        ep_set, b_set = frozenset(sorted_ep_ids), frozenset(sorted_bids)
        sorted_role_ids = tuple(sorted(
            r.id for r in assembly.roles
            if (set(r.allowed_entry_point_ids) & ep_set)
            or (set(r.boundary_ids) & b_set)
            or any(
                aid in actor_by_id and actor_by_id[aid].external_entity in eid_set
                for aid in r.actor_ids
            )
        ))
        piece_subjects = eid_set | frozenset(sorted_fids) | b_set | ep_set | frozenset(sorted_asset_ids) | frozenset(sorted_role_ids)
        sorted_assump_ids = tuple(sorted(
            asmp.id for asmp in assembly.assumptions if set(asmp.subject_ids) & piece_subjects
        ))

        member_bases = [elements_by_id[eid].basis for eid in sorted_eids]
        pbasis = Basis.DECLARED if all(b is Basis.DECLARED for b in member_bases) else Basis.DERIVED
        pev = bounded_evidence(
            (ev for eid in sorted_eids for ev in elements_by_id[eid].evidence),
            limit,
        )
        summary = rule.summary
        if rule.kind is PieceKind.AUTHENTICATION and unlocated:
            summary = f"{unlocated} {summary}"
        piece = SystemPiece(
            pid, rule.slug, rule.kind, rule.name, summary,
            sorted_eids, sorted_fids, sorted_bids, sorted_ep_ids,
            sorted_asset_ids, sorted_role_ids, sorted_assump_ids, (),
            pbasis, pev,
        )
        pieces.append(piece)

        for eid in sorted_eids:
            elem_piece_links.setdefault(eid, set()).add(pid)
        for fid in sorted_fids:
            flow_piece_links.setdefault(fid, set()).add(pid)
        for rid in sorted_role_ids:
            role_piece_links.setdefault(rid, set()).add(pid)
        for asid in sorted_assump_ids:
            assump_piece_links.setdefault(asid, set()).add(pid)

        if not structured:
            unknowns.append(unknown(
                UnknownKind.PIECE_ASSIGNMENT_HEURISTIC,
                f"piece {rule.slug} ({rule.name}) was grouped from identifier or path keywords without "
                "corroborating interaction, boundary or dependency evidence",
                subject_ids=(pid,),
                would_resolve=RESOLVE_INTERACTIONS,
            ))

    updated_elements = tuple(sorted(
        (replace(e, piece_ids=tuple(sorted(set(e.piece_ids) | elem_piece_links.get(e.id, set()))))
         for e in assembly.elements),
        key=lambda x: x.id,
    ))
    updated_flows = tuple(sorted(
        (replace(f, piece_ids=tuple(sorted(set(f.piece_ids) | flow_piece_links.get(f.id, set()))))
         for f in updated_flows_map.values()),
        key=lambda x: x.id,
    ))
    updated_roles = tuple(sorted(
        (replace(r, piece_ids=tuple(sorted(set(r.piece_ids) | role_piece_links.get(r.id, set()))))
         for r in assembly.roles),
        key=lambda x: x.id,
    ))
    updated_assumptions = tuple(sorted(
        (replace(a, piece_ids=tuple(sorted(set(a.piece_ids) | assump_piece_links.get(a.id, set()))))
         for a in assembly.assumptions),
        key=lambda x: x.id,
    ))
    sorted_boundaries = tuple(sorted({b.id: b for b in new_boundaries}.values(), key=lambda x: x.id))
    sorted_pieces = tuple(sorted(pieces, key=lambda x: x.id))
    sorted_unknowns = tuple(sorted({u.id: u for u in unknowns}.values(), key=lambda x: x.id))

    return replace(
        assembly,
        elements=updated_elements,
        flows=updated_flows,
        boundaries=sorted_boundaries,
        roles=updated_roles,
        assumptions=updated_assumptions,
        pieces=sorted_pieces,
        unknowns=sorted_unknowns,
        gaps=tuple(gaps),
    )


def link_piece_threats(
    assembly: Assembly,
    threats: Sequence[Threat],
    limits: Limits | None = None,
    *,
    unit_id: str = "assembly.pieces",
) -> tuple[Assembly, tuple[Threat, ...], tuple[Mapping[str, Any], ...]]:
    """Populate bidirectional ``SystemPiece.threat_ids`` and ``Threat.piece_ids``."""
    if not assembly.pieces:
        return assembly, tuple(sorted(threats, key=lambda t: t.id)), ()

    elem_pieces: dict[str, set[str]] = {}
    flow_pieces: dict[str, set[str]] = {}
    boundary_pieces: dict[str, set[str]] = {}
    for piece in assembly.pieces:
        for eid in piece.element_ids:
            elem_pieces.setdefault(eid, set()).add(piece.id)
        for fid in piece.flow_ids:
            flow_pieces.setdefault(fid, set()).add(piece.id)
        for bid in piece.boundary_ids:
            boundary_pieces.setdefault(bid, set()).add(piece.id)

    matched_by_piece: dict[str, list[Threat]] = {piece.id: [] for piece in assembly.pieces}
    for threat in threats:
        pids: set[str] = set(threat.piece_ids)
        for fid in threat.flow_ids:
            pids.update(flow_pieces.get(fid, ()))
        if not pids:
            for eid in threat.element_ids:
                pids.update(elem_pieces.get(eid, ()))
        for pid in pids:
            if pid in matched_by_piece:
                matched_by_piece[pid].append(threat)

    gaps: list[Mapping[str, Any]] = []
    kept_threat_ids_by_piece: dict[str, tuple[str, ...]] = {}
    accepted_pieces_by_threat: dict[str, set[str]] = {}
    for piece in sorted(assembly.pieces, key=lambda p: p.id):
        group = matched_by_piece[piece.id]
        if limits is not None and len(group) > limits.max_threats_per_piece:
            if not any(g.get("scope_id") == PIECE_THREAT_BOUND for g in gaps):
                gaps.append(truncated_gap(PIECE_THREAT_BOUND, limits.max_threats_per_piece, unit_id=unit_id))
            ranked = sorted(group, key=lambda t: (_PRIORITY_ORDER.index(t.priority), t.id))[
                :limits.max_threats_per_piece
            ]
            tids = tuple(sorted(t.id for t in ranked))
        else:
            tids = tuple(sorted({t.id for t in group}))
        kept_threat_ids_by_piece[piece.id] = tids
        for tid in tids:
            accepted_pieces_by_threat.setdefault(tid, set()).add(piece.id)

    updated_pieces = tuple(sorted(
        (replace(piece, threat_ids=kept_threat_ids_by_piece[piece.id]) for piece in assembly.pieces),
        key=lambda p: p.id,
    ))
    updated_threats = tuple(sorted(
        (replace(threat, piece_ids=tuple(sorted(accepted_pieces_by_threat.get(threat.id, set()))))
         for threat in threats),
        key=lambda t: t.id,
    ))
    return replace(assembly, pieces=updated_pieces), updated_threats, tuple(gaps)


def _reading_rank(ref_obj: Mapping[str, Any]) -> tuple[int, str, bytes]:
    basis_val = Basis(ref_obj["basis"])
    return (BASIS_PRECEDENCE.index(basis_val), str(ref_obj["rule"]), canonical(ref_obj))


def _collect_cited_references(
    dfd_doc: Mapping[str, Any], tm_doc: Mapping[str, Any],
) -> list[dict[str, Any]]:
    cited: dict[str, dict[str, Any]] = {}
    for key in ("elements", "flows", "boundaries"):
        for rec in dfd_doc[key]:
            context = [obs["evidence"] for obs in rec.get("attributes", {}).get("boundary_controls", ())
                       if obs.get("state") == "context_only"] if key == "flows" else []
            for item in (*(rec.get("evidence") or ()), *context):
                existing = cited.get(item["ref"])
                if existing is None or _reading_rank(item) < _reading_rank(existing):
                    cited[item["ref"]] = dict(item)
    for key in ("pieces", "roles", "assumptions", "assets", "actors", "entry_points", "threats"):
        for rec in tm_doc[key]:
            groups = [rec.get("evidence") or ()]
            if key == "threats":
                groups.append((rec.get("mitigation") or {}).get("evidence") or ())
            for group in groups:
                for item in group:
                    existing = cited.get(item["ref"])
                    if existing is None or _reading_rank(item) < _reading_rank(existing):
                        cited[item["ref"]] = dict(item)
    return [cited[ref] for ref in sorted(cited)]


def project_piece_documents(
    piece_id: str,
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Project self-contained, referentially closed ``(piece_dfd, piece_threat_model)`` documents."""
    dfd_plain = plain(dfd)
    tm_plain = plain(threat_model)

    pieces_by_id = {p["id"]: p for p in tm_plain["pieces"]}
    if piece_id not in pieces_by_id:
        raise KeyError(f"unknown piece_id: {piece_id}")
    target_piece = dict(pieces_by_id[piece_id])

    elems_by_id = {e["id"]: e for e in dfd_plain["elements"]}
    flows_by_id = {f["id"]: f for f in dfd_plain["flows"]}
    boundaries_by_id = {b["id"]: b for b in dfd_plain["boundaries"]}
    roles_by_id = {r["id"]: r for r in tm_plain["roles"]}
    assumps_by_id = {a["id"]: a for a in tm_plain["assumptions"]}
    assets_by_id = {a["id"]: a for a in tm_plain["assets"]}
    actors_by_id = {a["id"]: a for a in tm_plain["actors"]}
    actors_by_ext = {a["external_entity"]: a for a in tm_plain["actors"]}
    eps_by_id = {ep["id"]: ep for ep in tm_plain["entry_points"]}
    threats_by_id = {t["id"]: t for t in tm_plain["threats"]}

    kept_threat_ids = {tid for tid in target_piece["threat_ids"] if tid in threats_by_id}
    kept_flow_ids = {fid for fid in target_piece["flow_ids"] if fid in flows_by_id}
    for tid in kept_threat_ids:
        kept_flow_ids.update(fid for fid in threats_by_id[tid]["flow_ids"] if fid in flows_by_id)

    explicit_piece_bids = {bid for bid in target_piece["boundary_ids"] if bid in boundaries_by_id}
    other_piece_sub_bids = {
        _subsystem_boundary_id(str(p.get("slug", "")))
        for p in tm_plain["pieces"]
        if p["id"] != piece_id and p.get("slug")
    } - explicit_piece_bids

    candidate_boundary_ids = set(explicit_piece_bids)
    for tid in kept_threat_ids:
        candidate_boundary_ids.update(
            bid for bid in threats_by_id[tid]["boundary_ids"]
            if bid in boundaries_by_id and bid not in other_piece_sub_bids
        )
    for fid in list(kept_flow_ids):
        candidate_boundary_ids.update(
            bid for bid in flows_by_id[fid]["crosses"]
            if bid in boundaries_by_id and bid not in other_piece_sub_bids
        )

    for bid in sorted(candidate_boundary_ids):
        b = boundaries_by_id[bid]
        if b["kind"] not in {BoundaryKind.STORAGE.value, BoundaryKind.SUBSYSTEM.value}:
            if not any(bid in flows_by_id[fid]["crosses"] for fid in kept_flow_ids):
                crossing_candidates = sorted(
                    f["id"] for f in dfd_plain["flows"] if bid in f["crosses"]
                )
                if crossing_candidates:
                    kept_flow_ids.add(crossing_candidates[0])

    crossed_in_kept = {
        bid for fid in kept_flow_ids for bid in flows_by_id[fid]["crosses"] if bid in candidate_boundary_ids
    }
    kept_boundary_ids = {
        bid for bid in candidate_boundary_ids
        if bid in crossed_in_kept
        or (
            boundaries_by_id[bid]["kind"] in {BoundaryKind.STORAGE.value, BoundaryKind.SUBSYSTEM.value}
            and bool(boundaries_by_id[bid]["inside"])
        )
    }

    kept_ep_ids = {epid for epid in target_piece["entry_point_ids"] if epid in eps_by_id}
    kept_asset_ids = {aid for aid in target_piece["asset_ids"] if aid in assets_by_id}
    kept_role_ids = {rid for rid in target_piece["role_ids"] if rid in roles_by_id}
    kept_assump_ids = {asid for asid in target_piece["assumption_ids"] if asid in assumps_by_id}
    for tid in kept_threat_ids:
        t = threats_by_id[tid]
        kept_asset_ids.update(aid for aid in t["asset_ids"] if aid in assets_by_id)
        kept_role_ids.update(rid for rid in t["role_ids"] if rid in roles_by_id)
        kept_assump_ids.update(asid for asid in t["assumption_ids"] if asid in assumps_by_id)

    for rid in list(kept_role_ids):
        r = roles_by_id[rid]
        kept_ep_ids.update(epid for epid in r["allowed_entry_point_ids"] if epid in eps_by_id)

    closed_elem_ids: set[str] = {eid for eid in target_piece["element_ids"] if eid in elems_by_id}
    for fid in kept_flow_ids:
        f = flows_by_id[fid]
        closed_elem_ids.add(f["source"])
        closed_elem_ids.add(f["target"])
    for bid in kept_boundary_ids:
        b_inside = boundaries_by_id[bid]["inside"]
        if not any(m in closed_elem_ids for m in b_inside):
            closed_elem_ids.update(b_inside)
    for tid in kept_threat_ids:
        closed_elem_ids.update(threats_by_id[tid]["element_ids"])
    for epid in kept_ep_ids:
        closed_elem_ids.add(eps_by_id[epid]["process"])
    for aid in kept_asset_ids:
        a_holders = assets_by_id[aid]["held_by"]
        if not any(h in closed_elem_ids for h in a_holders):
            closed_elem_ids.update(a_holders)

    kept_actor_ids: set[str] = set()
    for eid in list(closed_elem_ids):
        if eid in actors_by_ext:
            kept_actor_ids.add(actors_by_ext[eid]["id"])
    for rid in kept_role_ids:
        for act_id in roles_by_id[rid]["actor_ids"]:
            if act_id in actors_by_id:
                kept_actor_ids.add(act_id)
                closed_elem_ids.add(actors_by_id[act_id]["external_entity"])

    projected_elements = [
        {**elems_by_id[eid], "piece_ids": [pid for pid in elems_by_id[eid]["piece_ids"] if pid == piece_id]}
        for eid in sorted(closed_elem_ids)
    ]
    projected_flows = [
        {
            **flows_by_id[fid],
            "crosses": sorted(bid for bid in flows_by_id[fid]["crosses"] if bid in kept_boundary_ids),
            "piece_ids": [pid for pid in flows_by_id[fid]["piece_ids"] if pid == piece_id],
        }
        for fid in sorted(kept_flow_ids)
    ]
    projected_boundaries = [
        {**boundaries_by_id[bid], "inside": sorted(m for m in boundaries_by_id[bid]["inside"] if m in closed_elem_ids)}
        for bid in sorted(kept_boundary_ids)
    ]
    projected_roles = [
        {
            **roles_by_id[rid],
            "actor_ids": sorted(aid for aid in roles_by_id[rid]["actor_ids"] if aid in kept_actor_ids),
            "allowed_entry_point_ids": sorted(
                epid for epid in roles_by_id[rid]["allowed_entry_point_ids"] if epid in kept_ep_ids
            ),
            "boundary_ids": sorted(bid for bid in roles_by_id[rid]["boundary_ids"] if bid in kept_boundary_ids),
            "piece_ids": [piece_id] if piece_id in roles_by_id[rid]["piece_ids"] else [],
        }
        for rid in sorted(kept_role_ids)
    ]
    projected_assets = [
        {**assets_by_id[aid], "held_by": sorted(h for h in assets_by_id[aid]["held_by"] if h in closed_elem_ids)}
        for aid in sorted(kept_asset_ids)
    ]
    projected_actors = [dict(actors_by_id[aid]) for aid in sorted(kept_actor_ids)]
    projected_eps = [dict(eps_by_id[epid]) for epid in sorted(kept_ep_ids)]

    pre_subjects = (
        closed_elem_ids | kept_flow_ids | kept_boundary_ids | {piece_id}
        | kept_role_ids | kept_asset_ids | kept_actor_ids | kept_ep_ids | kept_threat_ids
    )
    projected_assumptions = []
    final_assump_ids: set[str] = set()
    for asid in sorted(kept_assump_ids):
        raw_asmp = assumps_by_id[asid]
        subj = sorted(s for s in raw_asmp["subject_ids"] if s in pre_subjects)
        projected_assumptions.append({
            **raw_asmp,
            "subject_ids": subj,
            "piece_ids": [piece_id] if piece_id in raw_asmp["piece_ids"] else [],
        })
        final_assump_ids.add(asid)

    projected_threats = [
        {
            **threats_by_id[tid],
            "element_ids": sorted(eid for eid in threats_by_id[tid]["element_ids"] if eid in closed_elem_ids),
            "flow_ids": sorted(fid for fid in threats_by_id[tid]["flow_ids"] if fid in kept_flow_ids),
            "boundary_ids": sorted(bid for bid in threats_by_id[tid]["boundary_ids"] if bid in kept_boundary_ids),
            # In order of relevance, not by id.
            "asset_ids": [aid for aid in threats_by_id[tid]["asset_ids"] if aid in kept_asset_ids],
            **({"relevant_asset_count": sum(
                aid in kept_asset_ids
                for aid in threats_by_id[tid]["asset_ids"][:threats_by_id[tid]["relevant_asset_count"]])}
               if "relevant_asset_count" in threats_by_id[tid] else {}),
            "role_ids": sorted(rid for rid in threats_by_id[tid]["role_ids"] if rid in kept_role_ids),
            "assumption_ids": sorted(asid for asid in threats_by_id[tid]["assumption_ids"] if asid in final_assump_ids),
            "piece_ids": [piece_id],
        }
        for tid in sorted(kept_threat_ids)
    ]

    projected_piece = {
        **target_piece,
        "element_ids": sorted(eid for eid in target_piece["element_ids"] if eid in closed_elem_ids),
        "flow_ids": sorted(fid for fid in target_piece["flow_ids"] if fid in kept_flow_ids),
        "boundary_ids": sorted(bid for bid in target_piece["boundary_ids"] if bid in kept_boundary_ids),
        "entry_point_ids": sorted(epid for epid in target_piece["entry_point_ids"] if epid in kept_ep_ids),
        "asset_ids": sorted(aid for aid in target_piece["asset_ids"] if aid in kept_asset_ids),
        "role_ids": sorted(rid for rid in target_piece["role_ids"] if rid in kept_role_ids),
        "assumption_ids": sorted(asid for asid in target_piece["assumption_ids"] if asid in final_assump_ids),
        "threat_ids": sorted(kept_threat_ids),
    }

    all_kept_subjects = pre_subjects | final_assump_ids
    projected_dfd_unknowns = [
        dict(u) for u in dfd_plain["unknowns"]
        if u["subject_ids"] and set(u["subject_ids"]) <= all_kept_subjects
    ]
    projected_tm_unknowns_map = {
        u["id"]: dict(u) for u in tm_plain["unknowns"]
        if u["subject_ids"] and set(u["subject_ids"]) <= all_kept_subjects
    }
    classified_holders = {
        h for a in projected_assets if a["sensitivity"] != AssetSensitivity.UNCLASSIFIED.value for h in a["held_by"]
    }
    for el in projected_elements:
        if el["kind"] == ElementKind.DATA_STORE.value and el["id"] not in classified_holders:
            unk = plain(unknown(
                UnknownKind.ASSET_SENSITIVITY_UNKNOWN,
                f"how sensitive the data held by {el['name']} is, is not established",
                subject_ids=(el["id"],), would_resolve=RESOLVE_ASSET,
            ))
            projected_tm_unknowns_map.setdefault(unk["id"], unk)

    piece_dfd = {
        "schema": dfd_plain["schema"],
        "origin": dict(dfd_plain["origin"]),
        "elements": projected_elements,
        "flows": projected_flows,
        "boundaries": projected_boundaries,
        "unknowns": sorted(projected_dfd_unknowns, key=lambda u: u["id"]),
    }
    piece_threat_model = {
        "schema": tm_plain["schema"],
        "origin": dict(tm_plain["origin"]),
        "pieces": [projected_piece],
        "roles": projected_roles,
        "assumptions": projected_assumptions,
        "assets": projected_assets,
        "actors": projected_actors,
        "entry_points": projected_eps,
        "threats": projected_threats,
        "supplied_documents": list(tm_plain["supplied_documents"]),
        "unknowns": sorted(projected_tm_unknowns_map.values(), key=lambda u: u["id"]),
    }
    return piece_dfd, piece_threat_model


def project_piece_bundle(
    piece_id: str,
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
    *,
    result: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Project all four documents ``(piece_dfd, piece_tm, piece_evidence, piece_result)`` for validation."""
    piece_dfd, piece_tm = project_piece_documents(piece_id, dfd, threat_model)
    refs = _collect_cited_references(piece_dfd, piece_tm)
    origin = dict(piece_dfd["origin"])
    piece_evidence = {"schema": EVIDENCE_SCHEMA, "origin": origin, "references": refs}
    base_result = plain(result) if result is not None else {
        "input_ledger": [], "gaps": [], "artifacts": {},
    }
    kinds = [e["kind"] for e in piece_dfd["elements"]]
    counts = {
        "processes": kinds.count(ElementKind.PROCESS.value),
        "data_stores": kinds.count(ElementKind.DATA_STORE.value),
        "external_entities": kinds.count(ElementKind.EXTERNAL_ENTITY.value),
        "flows": len(piece_dfd["flows"]),
        "boundaries": len(piece_dfd["boundaries"]),
        "pieces": len(piece_tm["pieces"]),
        "roles": len(piece_tm["roles"]),
        "assumptions": len(piece_tm["assumptions"]),
        "entry_points": len(piece_tm["entry_points"]),
        "actors": len(piece_tm["actors"]),
        "assets": len(piece_tm["assets"]),
        "threats": len(piece_tm["threats"]),
        "unknowns": len(piece_dfd["unknowns"]) + len(piece_tm["unknowns"]),
        "gaps": len(base_result["gaps"]),
        "evidence_references": len(refs),
    }
    piece_result = {
        "schema": RESULT_SCHEMA,
        "origin": origin,
        "input_ledger": list(base_result["input_ledger"]),
        "counts": counts,
        "gaps": list(base_result["gaps"]),
        "artifacts": dict(base_result.get("artifacts") or {}),
    }
    return piece_dfd, piece_tm, piece_evidence, piece_result
