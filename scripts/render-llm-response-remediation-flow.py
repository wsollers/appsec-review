"""Regenerate the Global LLM Response Contract, Input Verification & 3-Retry Remediation SVG."""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET

from appsec_review.threat_model.contract import Limits
from appsec_review.threat_model.layout import layout_dfd


ROOT = Path(__file__).resolve().parents[1]
LIMITS = Limits(svg_canvas_max_width=2400, svg_canvas_max_height=1600, max_svg_nodes=32, max_svg_edges=48)

PANELS = (
    (
        "01   Input shape verification & up-front structured response contract",
        "Inputs are normalized before dispatch; every prompt embeds closed JSON shape, enum meanings, and relational invariants.",
        (
            ("job_inputs", "external_entity", "Job & cell inputs",
             "ModelRequest / ReviewModelRequest", "summary, task_input, transcript"),
            ("input_ver", "process", "Input shape verifier",
             "input_verification.py", "UTF-8/JSON, allowlists, enums"),
            ("enum_reg", "data_store", "Enum meanings & schemas",
             "enum_meanings.py + docs/schemas", "Allowed sets + per-token meanings"),
            ("contract_cmp", "process", "ResponseContract compiler",
             "response_contract.py", "Skeletons + closed keys + relations"),
            ("wire_bound", "process", "WireCodec & boundary",
             "wire_codec.py + untrusted_boundary", "R*/O*/E*/L* aliases & HMAC tags"),
            ("provider_tx", "external_entity", "Model transport",
             "copilot-sdk / claude-cli", "/ anthropic-api (tool-free)"),
            ("input_tel", "data_store", "Input remediation log",
             "pipeline.jsonl", "LLM_INPUT_SHAPE_REMEDIATED"),
        ),
        (
            ("job_inputs", "input_ver"),
            ("input_ver", "input_tel"),
            ("input_ver", "contract_cmp"),
            ("enum_reg", "contract_cmp"),
            ("contract_cmp", "wire_bound"),
            ("wire_bound", "provider_tx"),
        ),
        (
            ("b01_prep", "process", "Pre-dispatch verification & contract compilation (appsec_review.inference)",
             ("input_ver", "enum_reg", "contract_cmp", "wire_bound")),
        ),
        (
            ("Caller & transport boundary",
             ("job_inputs", "provider_tx", "input_tel")),
        ),
        "#186456",
    ),
    (
        "02   Tunable N-attempt Response Remediation state machine (default 3 retries)",
        "Any JSON parse, closed-schema, enum, or citation/bijection fault enters bounded remediation preserving retrieved transcripts.",
        (
            ("raw_reply", "external_entity", "Raw model reply",
             "parse_model_payload + WireCodec", "Reconstituted candidate object"),
            ("validators", "process", "Multi-layer validators",
             "JSON syntax, closed schema,", "enum sets, citations & bijections"),
            ("accepted_out", "data_store", "Accepted structured output",
             "Receipt + validated result", "LLM_RESPONSE_REMEDIATION_SUCCEEDED"),
            ("diag_ext", "process", "Fault diagnostic extractor",
             "extract_output_fault_diagnostics", "Cause, JSONPath/line & snippet"),
            ("rem_env", "process", "Remediation envelope",
             "attempt 1..N (default N = 3)", "Prev output + contract + enum docs"),
            ("retry_turn", "external_entity", "In-place turn retry",
             "Preserves prior retrieved turns", "LLM_RESPONSE_REMEDIATION_STARTED"),
            ("exhaust_out", "data_store", "Terminal fault / gap",
             "After N exhausted attempts", "LLM_RESPONSE_REMEDIATION_EXHAUSTED"),
        ),
        (
            ("raw_reply", "validators"),
            ("validators", "accepted_out"),
            ("validators", "diag_ext"),
            ("diag_ext", "rem_env"),
            ("rem_env", "retry_turn"),
            ("retry_turn", "raw_reply"),
            ("diag_ext", "exhaust_out"),
        ),
        (
            ("b02_loop", "subsystem", "Response Remediation loop ([turn_limits].response_remediation_attempts = 3)",
             ("validators", "diag_ext", "rem_env")),
        ),
        (
            ("Turn transport & terminal outcomes",
             ("raw_reply", "retry_turn", "accepted_out", "exhaust_out")),
        ),
        "#285888",
    ),
    (
        "03   Publication & handoff boundary input verification and isolation",
        "Downstream handoffs normalize remediable shape drift and isolate single invalid items as producer-gap/1 instead of crashing.",
        (
            ("raw_cands", "external_entity", "Candidate collections",
             "poc_candidates, finding_packages,", "handoff lists & dossier citations"),
            ("pub_ver", "process", "Boundary shape remediator",
             "verify_and_remediate_poc_candidates", "Dedupe, bound <=240c & re-hash"),
            ("iso_gate", "process", "Single-item isolator",
             "Out-of-contract verdict/relation", "Isolates item; preserves peers"),
            ("sealed_pub", "data_store", "Schema-verified handoff",
             "inference-review-handoff/3", "& finding-dossier artifacts"),
            ("gap_ledger", "data_store", "Explicit gap accounting",
             "gaps.jsonl (producer-gap/1)", "& LLM_INPUT_SHAPE_REMEDIATED"),
        ),
        (
            ("raw_cands", "pub_ver"),
            ("pub_ver", "sealed_pub"),
            ("pub_ver", "iso_gate"),
            ("iso_gate", "gap_ledger"),
            ("pub_ver", "gap_ledger"),
        ),
        (
            ("b03_pub", "subsystem", "Fail-safe publication boundary (stages.py & reporting/dossiers.py)",
             ("pub_ver", "iso_gate", "sealed_pub", "gap_ledger")),
        ),
        (),
        "#5b3e82",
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
        "Global LLM structured response contracts, input verification, and 3-attempt response remediation"
    )
    ET.SubElement(doc, "desc", id="desc").text = (
        "Three panels illustrate pre-dispatch input shape verification and up-front structured "
        "response contracts with enum meanings and relational invariants, the tunable N-attempt "
        "(default 3) response remediation loop across all model-calling jobs, and deterministic "
        "handoff/dossier input remediation with producer-gap/1 isolation."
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
        "Global LLM Response Contracts, Input Verification & 3-Retry Remediation",
        24,
        **{"font-weight": "bold"},
    )
    _text(
        doc,
        28,
        66,
        "Universal structured-output contract across all 11 model-calling jobs  /  layout computed via layout_dfd",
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
            raise ValueError(f"LLM response remediation layout incomplete: {title}")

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
    out_path = ROOT / "docs" / "assets" / "llm-response-remediation-flow.svg"
    out_path.write_text(render(), encoding="utf-8", newline="\n")
