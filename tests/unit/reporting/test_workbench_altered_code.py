"""The developer workbench offers no patch that its report altered, and says so of altered PoC code."""
from __future__ import annotations

import json
import re

import pytest

from appsec_review.reporting.suite import render_developer_workbench_html

# Just enough of a page to run the workbench's script: elements by id, their click handlers, clipboard and downloads.
PAGE = """
const made = {}, copied = [], saved = [];
function element(id) {
  return made[id] || (made[id] = {id: id, innerHTML: "", textContent: "", value: "", style: {}, dataset: {}, on: {},
    classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
    addEventListener(name, act) { this.on[name] = act; }, setAttribute() {}, removeAttribute() {},
    getAttribute() { return null; }, querySelector() { return null; }, querySelectorAll() { return []; },
    appendChild() {}, removeChild() {}, scrollIntoView() {}, closest() { return null; }, focus() {}, click() {}});
}
const document = {getElementById: element, createElement: () => element("new"), querySelector: () => null,
  querySelectorAll: () => [], addEventListener() {}, body: element("body")};
const window = {setTimeout() {}, clearTimeout() {}, print() {}, addEventListener() {},
  localStorage: {getItem() { return null; }, setItem() {}}};
const navigator = {clipboard: {writeText(text) { copied.push(text); return {then(done) { done(); }}; }}};
const URL = {createObjectURL() { return ""; }, revokeObjectURL() {}};
function Blob(parts) { saved.push(parts.join("")); }
function click(id, act) {
  const button = {getAttribute() { return act; }};
  element(id).on.click({preventDefault() {}, stopPropagation() {},
    target: {closest(query) { return query === "[data-act]" ? button : null; }}});
}
"""


def _finding(number, value):
    code = f'login(user, "{value}");'
    return {
        "claim_id": f"claim-{number}", "ticket_id": f"DEV-{number}", "title": f"finding {number}", "file_path": "src/a.c",
        "line": 3, "triage_status": "real_issue", "has_patch": True, "validation_status": "build_checked",
        "diff": {"files": [{"path": "src/a.c", "hunks": [{"diff_lines": ["@@ -3,1 +3,1 @@", "-start();", "+" + code]}]}]},
        "poc_status": "artifact_generated", "poc_code": code + "\nrun();", "poc_code_filename": "poc.c",
        "poc_standalone_code": "import app\n" + code, "poc_standalone_filename": "repro.py",
        "poc_one_line_command": f"./poc --user {value}",
    }


def _page(*findings):
    return render_developer_workbench_html({"findings": list(findings), "summary": {"run_id": "r"}})


def _rows(page):
    return json.loads(re.search(r'<script id="workbench-data"[^>]*>(.*?)</script>', page, re.S)[1])["findings"]


@pytest.mark.parametrize("value, altered", [
    ("%s", False), ("[redacted]", True), ("[REDACTED]", True), ("<redacted:9 chars>", True),
    ("a ... [line cut: 900 more characters]", True),
])
def test_a_row_says_which_of_its_texts_the_report_altered(value, altered):
    [row] = _rows(_page(_finding(1, value)))
    assert {row[name] for name in ("patch_altered", "poc_altered", "poc_standalone_altered", "poc_command_altered")} == {
        altered}


def test_the_page_offers_no_altered_patch_and_marks_altered_code():
    engine = pytest.importorskip("py_mini_racer", reason="needs a JavaScript engine (pip install mini-racer)")

    def run(*findings):
        page = _page(*findings)
        script = max(re.findall(r"<script>(.*?)</script>", page, re.S), key=len)
        browser = engine.MiniRacer()
        browser.eval(PAGE + f"element('workbench-data').textContent = {json.dumps(json.dumps({'findings': _rows(page)}))};")
        browser.eval(script + ";0")

        def seen(expression):
            return json.loads(browser.eval(f"JSON.stringify({expression})"))

        shown = seen("element('detail-pane').innerHTML")
        for act in ("copy-patch", "dl-patch", "copy-poc", "copy-poc-standalone", "copy-poc-cmd"):
            browser.eval(f"click('detail-pane', '{act}');0")
        texts = seen("[copied, saved]")
        browser.eval("saved.length = 0; element('btn-export-patch-bundle').on.click();0")
        return shown, *texts, seen("saved"), seen("element('wb-toast').textContent")

    shown, copied, saved, bundle, _ = run(_finding(1, "%s"))
    assert "Not usable as a patch" not in shown and "(altered)" not in shown and ">.patch</button>" in shown
    assert len(copied) == 4 and len(saved) == len(bundle) == 1 and '+login(user, "%s");' in saved[0]
    assert not any("NOTE" in text for text in copied)

    shown, copied, saved, bundle, toast = run(_finding(1, "[redacted]"))
    assert "Not usable as a patch" in shown and ">.patch</button>" not in shown
    assert not re.search(r'data-act="(?:copy|dl)-patch"(?![^>]* disabled)', shown)
    assert "Copy PoC (altered)" in shown and "Copy Standalone (altered)" in shown and "NOTE: This report hides" in shown
    assert saved == bundle == [] and "1 left out" in toast
    assert [text.split(" NOTE: ")[0] for text in copied] == ["//", "#", "#"]

    *_, bundle, toast = run(_finding(1, "[redacted]"), _finding(2, "%s"))
    assert "[redacted]" not in bundle[0] and "1 left out" in bundle[0] and "DEV-2" in bundle[0] and "1 left out" in toast
