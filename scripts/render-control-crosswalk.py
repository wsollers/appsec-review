"""Render the documentation example from the installed crosswalk, not from a review run."""

from xml.etree import ElementTree as ET

from appsec_review.owasp_workbench.crosswalk import RELEASE, ROOT, load_crosswalk
from appsec_review.threat_model.layout import layout_dfd


def text(parent, x, y, value, **attrs):
    ET.SubElement(parent, "text", x=str(x), y=str(y), **attrs).text = value


def panel(parent, top, title, caption, columns, edges, color):
    # Use a separate three-rank view for each authority. DFD kinds select geometry only;
    # the visible types and labels are crosswalk records, not processes or data stores.
    elements = [{"id": key, "name": label, "kind": kind}
                for (_, nodes), kind in zip(columns, ("external_entity", "process", "data_store"), strict=True)
                for key, label in nodes.items()]
    flows = [{"id": f"{start}:{end}", "source": start, "target": end} for start, end in sorted(edges)]
    graph = layout_dfd({"elements": elements, "flows": flows})
    group = ET.SubElement(parent, "g", transform=f"translate(0 {top})")
    text(group, 32, 29, title, **{"font-size": "24", "font-weight": "bold", "fill": color})
    text(group, 32, 54, caption, **{"font-size": "17"})
    nodes = {n.id: n for n in graph.nodes}
    # Keep the engine's relative positions and routes; replace the DFD banner with column headings.
    shift = 105 - min(n.y for n in graph.nodes)
    body = ET.SubElement(group, "g", transform=f"translate(0 {shift})")
    for edge in graph.edges:
        ET.SubElement(body, "polyline", points=" ".join(f"{x},{y}" for x, y in edge.points),
                      fill="none", stroke=color, **{"stroke-width": "2.5", "marker-end": "url(#arrow)"})
    for heading, entries in columns:
        n = nodes[next(iter(entries))]
        text(group, n.x + n.width / 2, 87, heading, **{"text-anchor": "middle", "font-weight": "bold"})
        for key, label in entries.items():
            n = nodes[key]
            cx, cy = n.x + n.width / 2, n.y + n.height / 2
            ET.SubElement(body, "rect", x=str(n.x), y=str(n.y), width=str(n.width), height=str(n.height),
                          rx="8", fill="#f8fafc", stroke=color, **{"stroke-width": "2"})
            text(body, cx, cy - 4, key, **{"text-anchor": "middle", "font-size": "16", "font-weight": "bold"})
            text(body, cx, cy + 20, label, **{"text-anchor": "middle", "font-size": "15"})
    return graph.width, shift + max(n.y + n.height for n in graph.nodes) + 32


def render():
    book = load_crosswalk(ROOT)
    controls = {"V16.3.2": "Authorization event logging", "V16.4.1": "Log record encoding"}
    weaknesses = {"CWE-778": "Event not recorded", "CWE-532": "Sensitive data in the log",
                  "CWE-117": "Log record injection"}
    modes = {"FM-AUDIT-EVENT": "Missing event", "FM-AUDIT-DISCLOSURE": "Sensitive value recorded",
             "FM-AUDIT-INJECTION": "Input changes record structure"}
    paths = {p for c in controls for p in book.paths[c] if len(p) == 3}
    if {p[1] for p in paths} != set(modes) or {p[2] for p in paths} != set(weaknesses):
        raise ValueError("Audit example no longer matches the selected release")
    onward = {("CWE-532", "CAPEC-215"), ("CWE-117", "CAPEC-268"), ("CAPEC-268", "T1070")}
    if onward - book.witnesses.keys() or any(start == "CWE-778" for start, _ in book.witnesses):
        raise ValueError("Pinned upstream references changed; review diagram and caption")

    svg = ET.Element("svg", xmlns="http://www.w3.org/2000/svg", role="img",
                     **{"aria-labelledby": "title desc", "font-family": "sans-serif", "fill": "#17283c"})
    ET.SubElement(svg, "title", id="title").text = f"Audit logging crosswalk ({RELEASE})"
    ET.SubElement(svg, "desc", id="desc").text = (
        "Top: two ASVS controls link through project-authored failure modes to three weaknesses. "
        "Bottom: selected upstream links continue from CWE-117 via CAPEC-268 to T1070, and from "
        "CWE-532 to CAPEC-215. CWE-778 has no published onward link. Not target evidence.")
    marker = ET.SubElement(ET.SubElement(svg, "defs"), "marker", id="arrow", viewBox="0 0 10 10",
                           refX="10", refY="5", markerWidth="6", markerHeight="6", orient="auto")
    ET.SubElement(marker, "path", d="M0 0 L10 5 L0 10 z", fill="#334155")
    ET.SubElement(svg, "rect", width="100%", height="100%", fill="#ffffff")
    w, h = panel(svg, 0, "1   Project judgments", f"{RELEASE}  |  Each branch is a possible failure, not a finding.",
                 [("ASVS requirement", controls), ("Can fail as", modes), ("Classified as", weaknesses)],
                 {(a, b) for p in paths for a, b in zip(p, p[1:])}, "#225687")
    w2, h2 = panel(svg, h, "2   Upstream catalog references",
                   "Continue from the same CWE. Selected links only; CWE-778 has no supported onward link.",
                   [("CWE", weaknesses), ("Related attack pattern", {"CAPEC-215": "Application mapping via fuzzing",
                                                                     "CAPEC-268": "Audit log manipulation"}),
                    ("Referenced ATT&CK technique", {"T1070": "Indicator removal"})], onward, "#146450")
    svg.set("viewBox", f"0 0 {max(w, w2)} {h + h2:g}")
    ET.indent(svg)
    return ET.tostring(svg, encoding="unicode") + "\n"


if __name__ == "__main__":
    (ROOT / "docs/assets/control-crosswalk.svg").write_text(render(), encoding="utf-8", newline="\n")
