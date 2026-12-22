"""Regenerate the Lean 4 formalization, forked finding verification, and 3-layer fault barrier SVG."""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET

from appsec_review.threat_model.contract import Limits
from appsec_review.threat_model.layout import layout_dfd


ROOT = Path(__file__).resolve().parents[1]
LIMITS = Limits(svg_canvas_max_width=2400, svg_canvas_max_height=1600, max_svg_nodes=32, max_svg_edges=48)

PANELS = (
    (
        "01   Baseline formalization verification (job_lean_formalization)",
        "Python verifies check-sources.sh SHA-256 excerpts without executing shell code; tool-lean replays Lake + leanchecker offline.",
        (
            ("target_pkg", "external_entity", "Target formalization/",
             "Lake package, coverage.md,", "& check-sources.sh digests"),
            ("py_excerpt", "process", "Python SHA-256 check",
             "Parses check-sources.sh;", "never runs target shell"),
            ("cov_parser", "process", "Coverage & law parser",
             "Partial / Excluded / Unsupported", "Whole-Value vs Projection"),
            ("lake_replay", "process", "Offline tool-lean replay",
             "lake build + leanchecker", "+ #print axioms & neg ctrl"),
            ("cache_out", "data_store", "Sealed .olean cache",
             "lean_build_cache (dir) +", "lean-formalization-summary/1"),
            ("cov_out", "data_store", "Coverage & scope map",
             "lean_formalization_coverage", "lean-formalization-coverage/1"),
        ),
        (
            ("target_pkg", "py_excerpt"),
            ("target_pkg", "cov_parser"),
            ("py_excerpt", "lake_replay"),
            ("py_excerpt", "cov_out"),
            ("cov_parser", "cov_out"),
            ("lake_replay", "cache_out"),
        ),
        (
            ("b01_base", "subsystem", "Async baseline formalization (job_lean_formalization, workers = 2)",
             ("py_excerpt", "cov_parser", "lake_replay", "cache_out", "cov_out")),
        ),
        (),
        "#186456",
    ),
    (
        "02   Forked finding verification & epistemic verdicts (job_lean_finding_verification)",
        "Candidate findings fork alongside LLM lanes; only excerpt-verified whole-value theorems earn SOURCE_PROPERTY_PROVEN.",
        (
            ("isr_fork", "external_entity", "Inference review fork",
             "job_inference_security_review", "scores_and_findings + ledger"),
            ("llm_lanes", "process", "Parallel LLM lanes",
             "Adjudicated findings ||", "job_remediation_planning"),
            ("ob_writer", "process", "lean_obligation_writer",
             "3-retry ResponseContract;", "coverage.md scope intersect"),
            ("kern_check", "process", "tool-lean kernel check",
             "Cached .olean + Mathlib;", "-DwarningAsError + leanchecker"),
            ("verdict_cx", "data_store", "Corroborated witness",
             "corroborated_by_counterexample", "COUNTEREXAMPLE_CHECKED"),
            ("verdict_ref", "data_store", "Safety proof verdicts",
             "SOURCE_PROPERTY_PROVEN vs", "MODEL_PROVEN (assumed)"),
            ("verdict_pass", "data_store", "Pass-through scope",
             "unmodeled_scope / inconclusive", "Zero false refutations"),
            ("down_join", "process", "Downstream join & gate",
             "job_poc_generation, dossiers,", "gate, final & detailed report"),
        ),
        (
            ("isr_fork", "llm_lanes"),
            ("isr_fork", "ob_writer"),
            ("ob_writer", "kern_check"),
            ("ob_writer", "verdict_pass"),
            ("kern_check", "verdict_cx"),
            ("kern_check", "verdict_ref"),
            ("kern_check", "verdict_pass"),
            ("llm_lanes", "down_join"),
            ("verdict_cx", "down_join"),
            ("verdict_ref", "down_join"),
            ("verdict_pass", "down_join"),
        ),
        (
            ("b02_fork", "subsystem", "Forked Lean verifier (job_lean_finding_verification, workers = 2)",
             ("ob_writer", "kern_check", "verdict_cx", "verdict_ref", "verdict_pass")),
        ),
        (
            ("Parallel LLM & publication join",
             ("llm_lanes", "down_join")),
        ),
        "#285888",
    ),
    (
        "03   3-layer non-halting fault barrier & hard resource caps",
        "Container caps isolate OOM/CPU; unit/job wrappers convert faults to COMPLETED_WITH_GAPS; optional=True joins never halt.",
        (
            ("lean_cmd", "external_entity", "Offline Lean invocation",
             "tool-lean:4.37.1 (--network none)", "-M 3072 -T 200000 threads=2"),
            ("layer1", "process", "Layer 1: Container caps",
             "docker run --rm --cpus 2", "--memory 4g --memory-swap 4g"),
            ("layer2", "process", "Layer 2: Fault barrier",
             "wrap_non_halting_{unit,job}", "record_gap + fallback JSON"),
            ("sealed_out", "data_store", "Sealed degraded / N/A",
             "COMPLETED_WITH_GAPS or", "NOT_APPLICABLE + gaps.jsonl"),
            ("layer3", "process", "Layer 3: Optional join",
             "All 8 Artifacts optional=True", "Pinned gate/report schemas"),
            ("run_ok", "data_store", "Non-halting review run",
             "Pipeline completes cleanly;", "producer-gap/1 stays visible"),
        ),
        (
            ("lean_cmd", "layer1"),
            ("layer1", "layer2"),
            ("layer2", "sealed_out"),
            ("sealed_out", "layer3"),
            ("layer3", "run_ok"),
        ),
        (
            ("b03_barrier", "subsystem", "3-layer containment (runner.py + fault_barrier.py + consumer.py)",
             ("layer1", "layer2", "sealed_out", "layer3")),
        ),
        (),
        "#5b3e82",
    ),
    (
        "04   Optional declaration history (job_lean_history)",
        "Metadata comparison only. No checkout, proof replay, source verdict, or feedback into finding decisions.",
        (
            ("authored", "external_entity", "Authored contract",
             "Assumptions and owners", "Revisions and prior digests"),
            ("baseline", "data_store", "Accepted baseline",
             "Summary and coverage", "Separate Lean axiom audit"),
            ("history", "process", "Compare declarations",
             "Match law and module", "Propagate dependency changes"),
            ("report", "data_store", "lean-history.json",
             "Current, stale, missing", "or unknown metadata"),
            ("owner", "external_entity", "Owner review",
             "Choose prior digests", "for the next submission"),
        ),
        (("authored", "history"), ("baseline", "history"), ("history", "report"), ("report", "owner")),
        (("b04_history", "subsystem", "job_lean_history (opt-in)", ("history", "report")),),
        (),
        "#215e8d",
    ),
)


def _text(parent: ET.Element, x: float, y: float, value: str, size: float, **attrs: str) -> None:
    ET.SubElement(parent, "text", x=str(x), y=str(y), **{"font-size": str(size), **attrs}).text = value


def _group_box(nodes_by_id: dict, member_ids: tuple[str, ...], label: str) -> tuple[float, float, float, float, str]:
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
    ET.SubElement(doc, "title", id="title").text = (
        "Lean 4 baseline formalization verification, forked finding verification, and 3-layer fault barrier"
    )
    ET.SubElement(doc, "desc", id="desc").text = (
        "Four panels illustrate baseline target formalization verification in job_lean_formalization, "
        "forked candidate finding verification and epistemic verdicts in job_lean_finding_verification, "
        "the 3-layer non-halting fault barrier with 2 CPU / 4 GiB offline tool-lean caps, "
        "and separate opt-in declaration metadata history in job_lean_history."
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
    _text(
        doc,
        28,
        39,
        "Lean 4 Formalization & Forked Finding Verification Architecture",
        24,
        **{"font-weight": "bold"},
    )
    _text(
        doc,
        28,
        66,
        "Operator & epistemic map  /  offline tool-lean (2 CPU, 4 GiB)  /  layout computed via layout_dfd",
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
            raise ValueError(f"Lean verification layout incomplete: {title}")

        nodes_by_id = {n.id: n for n in graph.nodes}
        boxes = [
            (b.x, b.y, b.width, b.height, b.label) for b in graph.boundaries
        ] + [
            _group_box(nodes_by_id, members, glabel) for glabel, members in extra_groups
        ]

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
            _text(body, cx, round(cy - 15.0, 2), label, 14, **{"text-anchor": "middle", "font-weight": "bold"})
            _text(body, cx, round(cy + 4.0, 2), line1, 11.5, **{"text-anchor": "middle"})
            _text(body, cx, round(cy + 21.0, 2), line2, 11, fill="#334155", **{"text-anchor": "middle"})

        top += shift + max_bot + 38.0
        width = max(width, int(max_right + 32.0), graph.width)

    doc.set("viewBox", f"0 0 {width} {round(top):g}")
    ET.indent(doc)
    return ET.tostring(doc, encoding="unicode") + "\n"


if __name__ == "__main__":
    out_path = ROOT / "docs" / "assets" / "lean-verification-flow.svg"
    out_path.write_text(render(), encoding="utf-8", newline="\n")
