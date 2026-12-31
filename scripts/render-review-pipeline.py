"""Regenerate the six-stage appsec-review pipeline overview SVG via layout_dfd."""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET

from appsec_review.threat_model.contract import Limits
from appsec_review.threat_model.layout import layout_dfd


ROOT = Path(__file__).resolve().parents[1]
LIMITS = Limits(svg_canvas_max_width=2800, svg_canvas_max_height=1600, max_svg_nodes=32, max_svg_edges=48)

PANELS = (
    (
        "01   Six-stage review pipeline (70 registered jobs; 68 in the review graph, 50 on by default)",
        "A pinned checkout or multi-repository system enters Stage 1; every stage seals immutable outputs and named gaps.",
        (
            ("target_in", "external_entity", "Pinned target",
             "Local checkout or composed", "multi-repo system snapshot"),
            ("s1_acquire", "process", "1 Acquire",
             "Model & image-pin gates;", "snapshot & provenance SHA-256"),
            ("s2_build", "process", "2 Understand & Build",
             "Plan, Linux & Windows builds,", "DWARF/PDB & ASan/UBSan"),
            ("s3_analyze", "process", "3 Analyze & Formalize",
             "SAST, CodeQL, CBMC/ESBMC,", "Lean 4, binaries & SPDX SCA"),
            ("s4_index", "process", "4 Index & Posture",
             "Code graph, ASVS -> MITRE,", "DFD/STRIDE & RetrievalCore"),
            ("s5_review", "process", "5 AI Review & Forked Lean Check",
             "First check, Club + Lane A/B,", "R6 verifier, R5 & Lean fork"),
            ("s6_report", "process", "6 Validate & Report",
             "PoC || patches, dossiers, gate,", "reports, VEX, opt-in push"),
            ("run_store", "data_store", "Immutable run store",
             "runs/<run-id>/ current ->", "attempt_<NNNN> + gaps.jsonl"),
        ),
        (
            ("target_in", "s1_acquire"),
            ("s1_acquire", "s2_build"),
            ("s2_build", "s3_analyze"),
            ("s3_analyze", "s4_index"),
            ("s4_index", "s5_review"),
            ("s5_review", "s6_report"),
            ("s6_report", "run_store"),
        ),
        (
            ("b01_pipe", "subsystem", "Deterministic wave1_review graph (typed Artifact PRODUCES / CONSUMES)",
             ("s1_acquire", "s2_build", "s3_analyze", "s4_index", "s5_review", "s6_report")),
        ),
        "#1a2f47",
    ),
    (
        "02   Trust boundaries, response contracts & certification gate",
        "Target text grants no authority; structured LLM calls run 3-retry remediation; truth_audit verifies rendered deliverables.",
        (
            ("untrusted", "external_entity", "Untrusted target data",
             "Source, docs, scanner text", "& model replies stay data"),
            ("resp_contract", "process", "3-retry LLM contract",
             "compile_response_contract +", "enum_meanings + repair loop"),
            ("lean_barrier", "process", "Offline Lean 4 barrier",
             "tool-lean (2 CPU / 4 GiB)", "3-layer COMPLETED_WITH_GAPS"),
            ("cert_gate", "process", "Certification & truth gate",
             "job_final_publication_gate +", "suite truth_audit parity"),
            ("outputs", "data_store", "Auditable deliverables",
             "Workbench HTML, PDFs, 3a/3b/3c,", "dossiers, SARIF & OpenVEX"),
        ),
        (
            ("untrusted", "resp_contract"),
            ("untrusted", "lean_barrier"),
            ("resp_contract", "cert_gate"),
            ("lean_barrier", "cert_gate"),
            ("cert_gate", "outputs"),
        ),
        (
            ("b02_trust", "subsystem", "Enforced runtime & publication invariants",
             ("resp_contract", "lean_barrier", "cert_gate", "outputs")),
        ),
        "#285888",
    ),
)

STAGE_COLORS = {
    "target_in": "#334155",
    "s1_acquire": "#24405f",
    "s2_build": "#2f5a84",
    "s3_analyze": "#186456",
    "s4_index": "#2a7f76",
    "s5_review": "#b07414",
    "s6_report": "#8f3434",
    "run_store": "#1a2f47",
}


def _text(parent: ET.Element, x: float, y: float, value: str, size: float, **attrs: str) -> None:
    ET.SubElement(parent, "text", x=str(x), y=str(y), **{"font-size": str(size), **attrs}).text = value


def render() -> str:
    doc = ET.Element(
        "svg",
        xmlns="http://www.w3.org/2000/svg",
        role="img",
        fill="#162b3a",
        **{"aria-labelledby": "title desc", "font-family": "sans-serif"},
    )
    ET.SubElement(doc, "title", id="title").text = "How an appsec-review run works"
    ET.SubElement(doc, "desc", id="desc").text = (
        "A pinned target enters six deterministic pipeline stages: 1 Acquire, 2 Understand & Build, "
        "3 Analyze & Formalize, 4 Index & Posture, 5 AI Review & Forked Lean Check, and "
        "6 Validate & Report, sealing immutable evidence and named gaps under runs/<run-id>/."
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
    _text(doc, 28, 39, "How an appsec-review run works", 26, **{"font-weight": "bold"})
    _text(
        doc,
        28,
        66,
        "Pinned target in, evidence-linked deliverables & named coverage gaps out  /  layout computed via layout_dfd",
        14,
    )

    top, width = 96.0, 1100
    for title, caption, nodes, edges, boundaries, color in PANELS:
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
            raise ValueError(f"Review pipeline layout incomplete: {title}")

        boxes = [(b.x, b.y, b.width, b.height, b.label) for b in graph.boundaries]
        panel = ET.SubElement(doc, "g", transform=f"translate(0 {top:g})")
        _text(panel, 28, 22, title, 20, fill=color, **{"font-weight": "bold"})
        _text(panel, 28, 45, caption, 13.5)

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
            _text(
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
            node_stroke = STAGE_COLORS.get(n.id, color)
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
                stroke=node_stroke,
                **{"stroke-width": "2.2"},
            )
            cx = round(n.x + n.width / 2.0, 2)
            cy = n.y + n.height / 2.0
            _text(body, cx, round(cy - 15.0, 2), label, 13.5, fill=node_stroke, **{"text-anchor": "middle", "font-weight": "bold"})
            _text(body, cx, round(cy + 4.0, 2), line1, 11.5, **{"text-anchor": "middle"})
            _text(body, cx, round(cy + 21.0, 2), line2, 11, fill="#334155", **{"text-anchor": "middle"})

        top += shift + max_bot + 38.0
        width = max(width, int(max_right + 32.0), graph.width)

    doc.set("viewBox", f"0 0 {width} {round(top):g}")
    ET.indent(doc)
    return ET.tostring(doc, encoding="unicode") + "\n"


if __name__ == "__main__":
    out_path = ROOT / "docs" / "assets" / "review-pipeline.svg"
    out_path.write_text(render(), encoding="utf-8", newline="\n")
