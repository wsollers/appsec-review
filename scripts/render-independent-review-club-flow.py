"""Regenerate the Independent Review Club dataflow, sealing, verification and telemetry map."""

from pathlib import Path
from xml.etree import ElementTree as ET

from appsec_review.threat_model.contract import Limits
from appsec_review.threat_model.layout import layout_dfd


ROOT = Path(__file__).resolve().parents[1]
LIMITS = Limits(svg_canvas_max_width=2400, svg_canvas_max_height=1600, max_svg_nodes=32, max_svg_edges=48)

PANELS = (
    (
        "01   Dissection inputs & neutral board (SAST-blind) vs Fixed-question / SAST lanes",
        "SAST alerts, derived nominations and owner questions route only to lead / Bounded Hunt Club; Independent Review Club is SAST-blind.",
        (
            ("dissect_src", "external_entity", "Structural & binary",
             "AST, CFG/CPG/SVF, graph, IR", "clangd, PDB/DWARF, Ghidra"),
            ("meta_inputs", "external_entity", "Build, DFD & metadata",
             "Build receipts, DFD flows", "Behavior & PII metadata tags"),
            ("blind_sel", "process", "Non-SAST IndexSelection",
             "job_independent_review_club", "Strips tool_observation; PII meta"),
            ("board_out", "data_store", "Neutral component board",
             "independent-club-board/1", "Tagged + untagged first-party"),
            ("sast_nom", "external_entity", "SAST & fixed nominations",
             "Scanner alerts, CodeQL SARIF", "Derived & owner questions"),
            ("lead_lane", "process", "Lane A (lead) & triage",
             "First check by a small model,", "then admitted scanner leads"),
            ("bhc_lane", "process", "Bounded Hunt Club",
             "Fixed-question comparison", "Approved register (post-seal)"),
            ("fixed_out", "data_store", "Lead claims & referrals",
             "SAST alert accounting", "Protected human referrals"),
        ),
        (
            ("dissect_src", "blind_sel"),
            ("meta_inputs", "blind_sel"),
            ("blind_sel", "board_out"),
            ("sast_nom", "lead_lane"),
            ("sast_nom", "bhc_lane"),
            ("lead_lane", "fixed_out"),
            ("bhc_lane", "fixed_out"),
        ),
        (
            ("b01_blind", "subsystem", "SAST-blind dissection lane (job_independent_review_club)",
             ("dissect_src", "meta_inputs", "blind_sel", "board_out")),
        ),
        (
            ("Fixed-question & SAST lanes (job_inference_security_review: lead & Bounded Hunt Club)",
             ("sast_nom", "lead_lane", "bhc_lane", "fixed_out")),
        ),
        "#186456",
    ),
    (
        "02   Independent readings, sealing & SQLite coordination",
        "ClubManager claims areas atomically in SQLite; Reviewer A & B seal before exchange; depth-1 follow-up never pauses or loops.",
        (
            ("mgr_board", "external_entity", "ClubManager & SQLite",
             "club_board.sqlite3 atomic claim", "Lead frames orthogonal reads"),
            ("admitted_ix", "external_entity", "Admitted non-SAST index",
             "Frozen IndexSelection anchors", "Zero SAST / zero human pause"),
            ("rev_a", "process", "Reviewer A (outside_in)",
             "Entry-to-sink reading pass", "Sealed (seal_sha256) pre-peer"),
            ("rev_b", "process", "Reviewer B (inside_out)",
             "Sink/invariant-up reading pass", "Sealed (seal_sha256) pre-peer"),
            ("depth1", "process", "Autonomous depth-1 read",
             "Admitted anchor -> 1 read", "Max depth 1; no recursion"),
            ("reconcile", "process", "Lead & SQLite inboxes",
             "Turn-boundary team_inbox", "& cross_team_inbox exchange"),
            ("gap_gate", "process", "Missing-evidence router",
             "Absent artifact or cutoff", "Strict producer-gap/1"),
            ("sealed_pub", "data_store", "Sealed & reconciled",
             "independent-club-observation/1", "Independent vs collaborative"),
            ("followup_pub", "data_store", "Follow-up & gap ledger",
             "unresolved_missing_evidence", "independent-club-followup-ledger/1"),
        ),
        (
            ("mgr_board", "rev_a"),
            ("mgr_board", "rev_b"),
            ("admitted_ix", "depth1"),
            ("rev_a", "reconcile"),
            ("rev_b", "reconcile"),
            ("depth1", "reconcile"),
            ("depth1", "gap_gate"),
            ("reconcile", "sealed_pub"),
            ("gap_gate", "followup_pub"),
        ),
        (
            ("b01_seal", "process", "Independent sealing & turn-boundary SQLite inboxes",
             ("mgr_board", "rev_a", "rev_b", "reconcile", "sealed_pub")),
        ),
        (
            ("Autonomous depth-1 cross-scope follow-up (zero human pause, zero recursion)",
             ("admitted_ix", "depth1", "gap_gate", "followup_pub")),
        ),
        "#285888",
    ),
    (
        "03   Embedded Blue challenge & downstream blind verification",
        "Embedded Blue challenges without veto; blinded predicates route to independent_verifier and deterministic adjudication.",
        (
            ("team_props", "external_entity", "Reconciled propositions",
             "Neutral security predicates", "Zero-prop skips Embedded Blue"),
            ("issue_gate", "process", "Issue gate",
             "Severity, then reachability", "Set aside: kept with its reason"),
            ("emb_blue", "process", "Embedded Blue (no veto)",
             "contradicts / narrows / unresolved", "Lead disagreement preserved"),
            ("handoff_br", "process", "Blind verifier & policy",
             "verifier-handoff/1 (no prose)", "verify_independence + adjudicate"),
            ("blue_rec", "process", "Challenge & dissent audit",
             "Records Blue critique &", "Lead response position"),
            ("pub_gate", "data_store", "Ledger & publication gate",
             "job_inference_security_review", "-> job_final_publication_gate"),
            ("blue_store", "data_store", "Protected Blue challenges",
             "independent-club-challenge/1", "Dispute & skip accounting"),
        ),
        (
            ("team_props", "issue_gate"),
            ("issue_gate", "emb_blue"),
            ("emb_blue", "handoff_br"),
            ("emb_blue", "blue_rec"),
            ("handoff_br", "pub_gate"),
            ("blue_rec", "blue_store"),
        ),
        (
            ("b01_downstream", "subsystem", "Downstream blind verification (job_inference_security_review)",
             ("handoff_br", "pub_gate")),
        ),
        (
            ("Embedded Blue challenge (no veto; dissent preserved)",
             ("team_props", "issue_gate", "emb_blue")),
            ("Protected challenge & dissent audit",
             ("blue_rec", "blue_store")),
        ),
        "#5b3e82",
    ),
    (
        "04   Operator-only records & benchmark telemetry",
        "Sanitized read-only timeline, cohort accounting, CLI inspection and equal-team model comparison.",
        (
            ("ev_start", "external_entity", "Dispatch & request phases",
             "assigned -> evidence_shown ->", "request_allowed / request_denied"),
            ("ev_end", "external_entity", "Return & terminal phases",
             "results_returned -> included_in_", "next_dispatch -> cited_or_finished"),
            ("tl_writer", "process", "Sanitized timeline",
             "independent-club-timeline/1", "IDs & caps; no source bodies"),
            ("acct_writer", "process", "Accounting & metrics",
             "independent-club-accounting/1", "& independent-club-metrics/1"),
            ("cli_insp", "process", "Findings CLI inspector",
             "observability.findings", "independent-club (--timeline)"),
            ("bench_agg", "process", "Scorecard & telemetry",
             "smoke_score, smoke_scorecard", "overview & model_comparison"),
            ("op_view", "data_store", "Operator audit output",
             "Read-only team / area /", "proposition / timeline JSON"),
            ("bench_out", "data_store", "Benchmark & role reports",
             "Cohort recall, SAST-blindness", "& club_* role turn p50/p95"),
        ),
        (
            ("ev_start", "tl_writer"),
            ("ev_end", "tl_writer"),
            ("ev_end", "acct_writer"),
            ("tl_writer", "cli_insp"),
            ("acct_writer", "cli_insp"),
            ("acct_writer", "bench_agg"),
            ("cli_insp", "op_view"),
            ("bench_agg", "bench_out"),
        ),
        (
            ("b01_op", "subsystem", "Operator-only audit & benchmark consumers (never worker grants)",
             ("cli_insp", "bench_agg", "op_view", "bench_out")),
        ),
        (
            ("Attempt-owned sanitized timeline & accounting publications",
             ("ev_start", "ev_end", "tl_writer", "acct_writer")),
        ),
        "#794a21",
    ),
)


def text(parent, x, y, value, size, **attrs):
    ET.SubElement(parent, "text", x=str(x), y=str(y), **{"font-size": str(size), **attrs}).text = value


def _group_box(nodes_by_id, member_ids, label):
    members = [nodes_by_id[mid] for mid in member_ids]
    x0 = min(m.x for m in members) - 14.0
    x1 = max(m.x + m.width for m in members) + 14.0
    y0 = min(m.y for m in members) - 22.0
    y1 = max(m.y + m.height for m in members) + 10.0
    req_w = len(label) * 6.9 + 28.0
    if x1 - x0 < req_w:
        x1 = x0 + req_w
    return (round(x0, 2), round(y0, 2), round(x1 - x0, 2), round(y1 - y0, 2), label)


def render() -> str:
    doc = ET.Element(
        "svg",
        xmlns="http://www.w3.org/2000/svg",
        role="img",
        fill="#162b3a",
        **{"aria-labelledby": "title desc", "font-family": "sans-serif"},
    )
    ET.SubElement(doc, "title", id="title").text = "Independent Review Club dataflow and blind verification"
    ET.SubElement(doc, "desc", id="desc").text = (
        "Four panels contrast SAST-blind dissection inputs against fixed-question SAST lanes, "
        "show sealed outside-in and inside-out readings with SQLite coordination and autonomous "
        "depth-1 follow-ups, trace Embedded Blue challenge into downstream blind verification and "
        "adjudication, and map sanitized operator timeline and benchmark telemetry records. "
        "Supported routes are structural contracts, not evidence that every path ran in a given run."
    )
    arrow = ET.SubElement(
        ET.SubElement(doc, "defs"),
        "marker",
        id="arrow",
        viewBox="0 0 10 10",
        refX="10",
        refY="5",
        markerWidth="5",
        markerHeight="5",
        orient="auto",
    )
    ET.SubElement(arrow, "path", d="M0 0 L10 5 L0 10 z", fill="#334155")
    ET.SubElement(doc, "rect", width="100%", height="100%", fill="white")
    text(doc, 28, 39, "Independent Review Club: SAST-blind dissection & verification", 26, **{"font-weight": "bold"})
    text(
        doc,
        28,
        66,
        "Supported architecture & audit paths  /  arrows show typed handoffs, not proof that a path executed in a run",
        14,
    )

    top, width = 96.0, 960
    for title, caption, nodes, edges, boundaries, extra_groups, color in PANELS:
        dfd = {
            "elements": [{"id": key, "kind": kind, "name": label} for key, kind, label, _, _ in nodes],
            "flows": [{"id": f"{src}:{dst}", "source": src, "target": dst} for src, dst in edges],
            "boundaries": [
                {"id": bid, "kind": bkind, "name": blabel, "inside": list(members)}
                for bid, bkind, blabel, members in boundaries
            ],
        }
        graph = layout_dfd(dfd, limits=LIMITS)
        if graph.truncated_nodes or graph.truncated_edges or len(graph.edges) != len(edges):
            raise ValueError(f"Independent Review Club layout incomplete: {title}")

        nodes_by_id = {n.id: n for n in graph.nodes}
        boxes = [
            (b.x, b.y, b.width, b.height, b.label) for b in graph.boundaries
        ] + [
            _group_box(nodes_by_id, members, glabel) for glabel, members in extra_groups
        ]

        panel = ET.SubElement(doc, "g", transform=f"translate(0 {top:g})")
        text(panel, 28, 22, title, 20, fill=color, **{"font-weight": "bold"})
        text(panel, 28, 45, caption, 13.5)

        min_top = min([n.y for n in graph.nodes] + [bx[1] for bx in boxes])
        max_bot = max([n.y + n.height for n in graph.nodes] + [bx[1] + bx[3] for bx in boxes])
        max_right = max([n.x + n.width for n in graph.nodes] + [bx[0] + bx[2] for bx in boxes])
        shift = 68.0 - min_top
        body = ET.SubElement(panel, "g", transform=f"translate(0 {shift:g})")

        for bx, by, bw, bh, blabel in boxes:
            ET.SubElement(
                body,
                "rect",
                x=f"{bx:g}",
                y=f"{by:g}",
                width=f"{bw:g}",
                height=f"{bh:g}",
                rx="10",
                fill="#f8fafc",
                stroke=color,
                **{"stroke-width": "1.5", "stroke-dasharray": "6 4", "fill-opacity": "0.55"},
            )
            text(
                body,
                round(bx + 12.0, 2),
                round(by + 15.0, 2),
                blabel,
                12,
                fill=color,
                **{"font-weight": "bold"},
            )

        for e in graph.edges:
            ET.SubElement(
                body,
                "polyline",
                points=" ".join(f"{x:g},{y:g}" for x, y in e.points),
                fill="none",
                stroke=color,
                **{"stroke-width": "2", "marker-end": "url(#arrow)"},
            )

        details = {key: (label, line1, line2) for key, _, label, line1, line2 in nodes}
        for n in graph.nodes:
            label, line1, line2 = details[n.id]
            rx = "4" if n.kind == "data_store" else "8"
            fill = "#ffffff" if n.kind == "external_entity" else "#f7fafc"
            ET.SubElement(
                body,
                "rect",
                x=f"{n.x:g}",
                y=f"{n.y:g}",
                width=f"{n.width:g}",
                height=f"{n.height:g}",
                rx=rx,
                fill=fill,
                stroke=color,
                **{"stroke-width": "2"},
            )
            cx = round(n.x + n.width / 2.0, 2)
            cy = n.y + n.height / 2.0
            text(body, cx, round(cy - 15.0, 2), label, 14, **{"text-anchor": "middle", "font-weight": "bold"})
            text(body, cx, round(cy + 4.0, 2), line1, 11.5, **{"text-anchor": "middle"})
            text(body, cx, round(cy + 21.0, 2), line2, 11, fill="#334155", **{"text-anchor": "middle"})

        top += shift + max_bot + 38.0
        width = max(width, int(max_right + 32.0), graph.width)

    doc.set("viewBox", f"0 0 {width} {round(top):g}")
    ET.indent(doc)
    return ET.tostring(doc, encoding="unicode") + "\n"


if __name__ == "__main__":
    (ROOT / "docs/assets/independent-review-club-flow.svg").write_text(render(), encoding="utf-8", newline="\n")
