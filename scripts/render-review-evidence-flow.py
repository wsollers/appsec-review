"""Regenerate the operator's map of review evidence, decisions and fixed-question referrals."""

from pathlib import Path
from xml.etree import ElementTree as ET

from appsec_review.threat_model.contract import Limits
from appsec_review.threat_model.layout import layout_dfd


ROOT = Path(__file__).resolve().parents[1]
LIMITS = Limits(svg_canvas_max_width=2400, svg_canvas_max_height=1600, max_svg_nodes=32, max_svg_edges=48)
PANELS = (
    (
        "01   Evidence and lookup",
        "Reference data describes expectations; accepted evidence describes the target.",
        (
            ("target", "external_entity", "Target inputs", "Source, build, tests"),
            ("cloud", "process", "Evidence index", "Tags, behaviors, PII"),
            ("standards", "external_entity", "Pinned ASVS", "Control reference"),
            ("dfd", "process", "DFD assessment", "Per flow or threat"),
            ("views", "data_store", "Scoped views", "Python / operator MCP"),
        ),
        (("target", "cloud"), ("target", "dfd"), ("standards", "dfd"), ("cloud", "views"), ("dfd", "views")),
        "#186456",
    ),
    (
        "02   Review and verification",
        "Lane and club origins survive deduplication; Lean adds checked proofs, and one blind verdict per finding is recorded.",
        (
            ("leads", "external_entity", "Scanner leads", "Eligible vs admitted"),
            ("first", "process", "First check", "Small model rates leads"),
            ("scope", "external_entity", "Scoped review", "Assigned units"),
            ("dissect", "external_entity", "Dissection board", "SAST-blind components"),
            ("lean_base", "external_entity", "Lean formalization", "job_lean_formalization"),
            ("cells", "process", "Review packages", "Granted evidence only"),
            ("irc", "process", "Independent Club", "job_independent_review_club"),
            ("policy", "process", "Verify and decide", "Blue, verifier, policy"),
            ("ledger", "data_store", "Claim ledger", "Origins and outcomes"),
            ("lean_ver", "process", "Forked Lean check", "job_lean_finding_verification"),
            ("lean_out", "data_store", "Lean witnesses", "PoC, dossiers & gate"),
            ("blind", "process", "Source-only judge", "job_source_only_judgment"),
            ("beside", "data_store", "Second verdict", "Report and metrics only"),
        ),
        (
            ("leads", "first"),
            ("first", "cells"),
            ("scope", "cells"),
            ("dissect", "irc"),
            ("cells", "policy"),
            ("irc", "policy"),
            ("policy", "ledger"),
            ("lean_base", "lean_ver"),
            ("ledger", "lean_ver"),
            ("lean_ver", "lean_out"),
            ("ledger", "blind"),
            ("blind", "beside"),
        ),
        "#285888",
    ),
    (
        "03   Publication extras and operator records",
        "Accepted risks leave the reports but stay listed; fixed questions need an approved register.",
        (
            ("approved", "external_entity", "Approved intake", "Plus sealed ledger"),
            ("compare", "process", "Bounded Club", "Compare shown evidence"),
            ("review", "data_store", "Disposition", "Or human referral"),
            ("turns", "external_entity", "Scoped receipts", "Cell & club timelines"),
            ("audit", "process", "Operator audit", "Decision & club CLI"),
            ("observed", "data_store", "Observed activity", "Returned vs dispatched"),
            ("accepted", "external_entity", "Risk exceptions", "Rules and findings"),
            ("reports", "process", "Report jobs", "Leave them out, list them"),
            ("push", "data_store", "Results repository", "Opt-in push"),
        ),
        (("approved", "compare"), ("compare", "review"), ("turns", "audit"), ("audit", "observed"),
         ("accepted", "reports"), ("reports", "push")),
        "#794a21",
    ),
)


def text(parent, x, y, value, size, **attrs):
    ET.SubElement(parent, "text", x=str(x), y=str(y), **{"font-size": str(size), **attrs}).text = value


def render():
    doc = ET.Element("svg", xmlns="http://www.w3.org/2000/svg", role="img", fill="#162b3a",
                     **{"aria-labelledby": "title desc", "font-family": "sans-serif"})
    ET.SubElement(doc, "title", id="title").text = "Review evidence and publication flow"
    ET.SubElement(doc, "desc", id="desc").text = (
        "Three panels show evidence lookup, a first check of scanner leads, scoped and SAST-blind Independent "
        "Review Club claim verification with forked Lean formalization and finding verification and a blind verdict per "
        "finding from its text and the source alone, and the optional "
        "Bounded Hunt Club referral, operator activity records, risk exceptions and results push. Panels are supported data "
        "paths, not a complete job DAG or live execution receipt.")
    arrow = ET.SubElement(ET.SubElement(doc, "defs"), "marker", id="arrow", viewBox="0 0 10 10",
                          refX="10", refY="5", markerWidth="5", markerHeight="5", orient="auto")
    ET.SubElement(arrow, "path", d="M0 0 L10 5 L0 10 z", fill="#334155")
    ET.SubElement(doc, "rect", width="100%", height="100%", fill="white")
    text(doc, 28, 39, "Review evidence and publication flow", 27, **{"font-weight": "bold"})
    text(doc, 28, 66, "Operator map  /  arrows show data or decision handoffs, not unrestricted access", 15)
    top, width = 94, 740
    for title, caption, nodes, edges, color in PANELS:
        graph = layout_dfd({
            "elements": [{"id": key, "kind": kind, "name": label} for key, kind, label, _ in nodes],
            "flows": [{"id": f"{a}:{b}", "source": a, "target": b} for a, b in edges],
        }, limits=LIMITS)
        if graph.truncated_nodes or graph.truncated_edges or len(graph.edges) != len(edges):
            raise ValueError(f"Documentation layout incomplete: {title}")
        panel = ET.SubElement(doc, "g", transform=f"translate(0 {top})")
        text(panel, 28, 22, title, 21, fill=color, **{"font-weight": "bold"})
        text(panel, 28, 46, caption, 14)
        shift = 66 - min(n.y for n in graph.nodes)
        body = ET.SubElement(panel, "g", transform=f"translate(0 {shift})")
        for e in graph.edges:
            ET.SubElement(body, "polyline", points=" ".join(f"{x},{y}" for x, y in e.points),
                          fill="none", stroke=color, **{"stroke-width": "2", "marker-end": "url(#arrow)"})
        captions = {key: detail for key, _, _, detail in nodes}
        for n in graph.nodes:
            ET.SubElement(body, "rect", x=str(n.x), y=str(n.y), width=str(n.width), height=str(n.height),
                          rx="8", fill="#f7fafc", stroke=color, **{"stroke-width": "2"})
            x, y = n.x + n.width / 2, n.y + n.height / 2
            text(body, x, y - 3, n.label, 15, **{"text-anchor": "middle", "font-weight": "bold"})
            text(body, x, y + 16, captions[n.id], 12, **{"text-anchor": "middle"})
        top += shift + max(n.y + n.height for n in graph.nodes) + 42
        width = max(width, graph.width)
    doc.set("viewBox", f"0 0 {width} {top:g}")
    ET.indent(doc)
    return ET.tostring(doc, encoding="unicode") + "\n"


if __name__ == "__main__":
    (ROOT / "docs/assets/review-evidence-flow.svg").write_text(render(), encoding="utf-8", newline="\n")
