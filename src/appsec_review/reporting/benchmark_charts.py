"""Four operator-owned chart plates from one measured benchmark. No filesystem reads."""
from __future__ import annotations

from functools import lru_cache
from io import BytesIO
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from .smoke_benchmark import RUNS_PER_SHEET, TRIAGE_FIELDS

W, H = 1560, 900
PAPER, WHITE, INK, MUTED = "#f0f5f5", "#ffffff", "#173746", "#526c78"
TEAL, BLUE, PURPLE, LINE = "#00766e", "#326f9d", "#715195", "#d4e0e3"
TITLES = {"run-efficacy": "What did each review deliver?",
          "model-comparison": "How did individual model runs compare?",
          "actual-vs-key": "How did each run compare with its own key?",
          "team-scorecard": "Who proposed the issue, and what did blue stop?"}


@lru_cache(maxsize=32)
def _font(size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.load_default(size=size)


class Plate:
    def __init__(self, title: str, subtitle: str, scope: str):
        self.image = Image.new("RGB", (W, H), PAPER)
        self.pen = ImageDraw.Draw(self.image)
        self.pen.rectangle((0, 0, W, 145), fill=INK)
        self.text(42, 27, scope, 19, "#a7e6df")
        self.text(42, 76, title, 44, WHITE)
        self.text(42, 120, subtitle, 22, "#d4e5e8")
        self.pen.rounded_rectangle((24, 164, W - 24, 766), 16, fill=WHITE, outline=LINE, width=2)

    def text(self, x, y, value, size=22, color=INK, anchor="lm", width=None):
        text = str(value).replace("\n", " ")
        font = _font(size)
        if width and font.getlength(text) > width:
            while text and font.getlength(text + "...") > width:
                text = text[:-1]
            text += "..."
        self.pen.text((x, y), text, font=font, fill=color, anchor=anchor)

    def png(self) -> bytes:
        buf = BytesIO()
        self.image.save(buf, format="PNG")
        return buf.getvalue()

    def footer(self, notes):
        for i, note in enumerate(notes):
            self.text(42, 804 + i * 31, note, 20, MUTED)


def fraction(pair) -> str:
    if pair is None:
        return "Gap"
    return f"{pair[0]}/{pair[1]}" if pair[1] else "No cases"


def _label(p: Plate, row: dict, y: int):
    p.text(47, y - 10, row["run_id"], 21, width=240)
    p.text(47, y + 15, row["model"] or "Unknown model", 18, MUTED, width=245)


def _table(p, rows, columns, values, colors):
    step = (W - 335) / len(columns)
    p.text(47, 215, "RUN / MODEL", 21, MUTED)
    for j, name in enumerate(columns):
        p.text(300 + (j + .5) * step, 215, name, 21, MUTED, "mm", step - 8)
    for i, row in enumerate(rows):
        y = 273 + i * 64
        if i % 2 == 0:
            p.pen.rectangle((35, y - 29, W - 35, y + 29), fill=PAPER)
        _label(p, row, y)
        for j, val in enumerate(values(row)):
            p.text(300 + (j + .5) * step, y, val, 23,
                   MUTED if val in ("Gap", "No cases", "No prior") else colors[j], "mm", step - 7)


def _run(p: Plate, rows, payload):
    p.text(45, 205, "Confirmed findings", 26, TEAL)
    p.text(645, 205, "PoCs", 25, PURPLE)
    p.text(766, 205, "Disposition of admitted scanner leads", 26, BLUE)
    p.text(45, 242, "Run / model", 18, MUTED)
    p.text(348, 242, "Critical / high", 18, MUTED, "mm")
    p.text(653, 242, "Generated", 18, MUTED, "mm")
    cols = ("Confirmed", "Supported", "Refuted", "No claim", "Unresolved", "Admitted")
    for j, name in enumerate(cols):
        p.text(775 + j * 138, 242, name, 19, MUTED, "mm")
    scale = max([1] + [sum(r["confirmed"].values()) for r in rows if r["confirmed"]])
    for i, row in enumerate(rows):
        y = 283 + i * 63
        _label(p, row, y)
        c = row["confirmed"]
        p.text(348, y, f"{c['critical']} / {c['high']}" if c else "Gap", 23, TEAL, "mm")
        if c:
            x = 420
            for value, color in ((c["critical"], TEAL), (c["high"], BLUE)):
                dx = round(155 * value / scale)
                if dx:
                    p.pen.rectangle((x, y - 8, x + dx, y + 8), fill=color)
                    x += dx
        p.text(653, y, row["generated"] if row["generated"] is not None else "Gap", 23, PURPLE, "mm")
        for j, key in enumerate((*TRIAGE_FIELDS, "admitted")):
            p.text(775 + j * 138, y, (row["triage"] or {}).get(key, "Gap"), 23, INK, "mm")
    p.footer(("Only explicit confirmation counts. Generated means a confirmed claim marked artifact_generated, not successful execution.",
              "Scanner dispositions count leads, not claims. No claim, unresolved, and refuted are distinct outcomes."))


def _models(p: Plate, rows, payload):
    def values(row):
        k = row["keyed"] or {}
        pair = row["stability_vs_prior"]
        return (*[fraction(v) for v in (k.get("code"), k.get("precision"), k.get("false_alarms"), row["refuted"])],
                "Gap" if row["revision"] is None or pair and pair["eligible"] is None
                else "No prior" if pair is None else "Eligible" if pair["eligible"] else "Ineligible")
    _table(p, sorted(rows, key=lambda r: (r["model"] or "", r["run_id"])),
           ("Code recall", "Keyed precision", "Planted alarms", "Claims refuted", "Stability vs prior"),
           values, (TEAL, BLUE, PURPLE, INK, INK))
    pairs = payload["stability_pairs"]
    p.footer(("Keyed precision = matched positives / (matched positives + reported planted negatives); unmatched findings are not labeled.",
              f"Controlled stability: {pairs['eligible']} eligible of {pairs['assessed']} assessed pairs ({pairs['possible']} possible). "
              "The table compares each run to its chronological predecessor.",
              "A run is not an independent trial; these comparisons do not establish a model winner."))


def _team(p: Plate, rows, payload):
    fields = ("hunt_code", "hunt_traps", "lead_code", "lead_traps", "false_challenged", "false_refuted", "true_refuted")
    _table(p, rows, ("Hunt: code", "Hunt: traps", "Lead: code", "Lead: traps", "False challenged", "False refuted", "True refuted"),
           lambda r: [fraction(r["team"].get(k)) for k in fields],
           (PURPLE, PURPLE, TEAL, TEAL, BLUE, BLUE, BLUE))
    p.footer(("Hunt and lead: distinct code cases or traps proposed / all such cases. Shared proposals credit both lanes. Hunt need not be scanner-blind.",
              "Blue: distinct exposed claims. Challenge requires an explicit contradiction; refutation requires blue evidence counted on a required predicate.",
              "True refuted is an error. Ambiguous true/trap claims are excluded from blue grades. No cases means no opportunity; Gap means unavailable."))


def _trend(p: Plate, rows, payload):
    fields = (("code", "Code defects", 1), ("dependencies", "Vulnerable dependencies", 1),
              ("traps", "False-positive traps", 0), ("fixed", "Already-fixed controls", 0))
    x0, x1 = 330, W - 50
    xs = [x0 + (i + .5) * (x1 - x0) / len(rows) for i in range(len(rows))]
    for row, x in zip(rows, xs):
        p.text(x, 191, row["run_id"], 18, INK, "mm", (x1-x0)/len(rows)-5)
        p.text(x, 218, row["model"] or "Unknown", 16, MUTED, "mm", (x1-x0)/len(rows)-5)
        marks = [e["key"] for e in payload["events"] if e["first_run_id"] == row["run_id"]]
        if marks:
            for y in range(263, 744, 12):
                p.pen.line((x, y, x, y + 5), fill=PURPLE, width=2)
            p.text(x, 246, ",".join(marks) if len(marks) < 4 else f"{marks[0]}..{marks[-1]}", 17, PURPLE, "mm")
    for j, (field, name, goal) in enumerate(fields):
        low = 357 + j * 125
        p.text(46, low - 39, name, 23, INK)
        p.text(46, low - 8, "Goal: report all" if goal else "Goal: report none", 19, MUTED)
        p.pen.line((x0, low-55*goal, x1, low-55*goal), fill=LINE, width=2)
        prev = None
        for row, x in zip(rows, xs):
            pair = (row["keyed"] or {}).get(field)
            if not pair or not pair[1]:
                p.text(x, low - 26, fraction(pair), 19, MUTED, "mm")
                prev = None
                continue
            y = low - 55 * pair[0] / pair[1]
            ident = (row["key_sha256"], row["revision"], row["model"])
            if prev and all(ident) and prev[2] == ident:
                p.pen.line((prev[0], prev[1], x, y), fill=TEAL, width=3)
            p.pen.ellipse((x - 6, y - 6, x + 6, y + 6), fill=TEAL)
            p.text(x, y - 18, fraction(pair), 21, INK, "mm")
            prev = (x, y, ident)
    p.footer(("Dots show reported / planted cases from each run's own key. Lines stop at missing scores and changes in revision, key, or model.",
              "Purple vertical markers identify the first affected run. See the event key for recorded sources; a marker does not establish cause."))


def chart_pages(payload: dict[str, Any]) -> dict[str, bytes]:
    pages = {}
    rows = payload["rows"]
    for index in range(0, len(rows), RUNS_PER_SHEET):
        chunk = rows[index:index + RUNS_PER_SHEET]
        for slug, fn in (("run-efficacy", _run), ("model-comparison", _models),
                         ("actual-vs-key", _trend), ("team-scorecard", _team)):
            scope = f"APPSEC REVIEW   /   SMOKE BENCHMARK     |     {payload['repository']}"
            p = Plate(TITLES[slug], f"{chunk[0]['run_id']}   to   {chunk[-1]['run_id']}     /     {slug.replace('-', ' ')}", scope)
            fn(p, chunk, payload)
            pages[f"{slug}-{index // RUNS_PER_SHEET + 1}.png"] = p.png()
    return pages
