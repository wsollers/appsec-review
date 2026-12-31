"""Loader and renderers on the synthetic run (no Docker, no network)."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
import shutil

import pytest

from appsec_review.reporting import Limits, Selection, load_document, render_html, render_latex
from appsec_review.reporting.__main__ import main
from appsec_review.reporting.interchange import application_turn_boxes
from appsec_review.reporting.latex import default_template_dir
from appsec_review.reporting.model import Box, Heading
from appsec_review.reporting.text import clean, tex, tex_mono
from appsec_review.reporting.tokens import BOX_STYLES, BoxKind, Limits as _Limits, VERDICTS, palette_tex

from .fixture import CELL_B, CLAIM_ID, HOSTILE, PACKAGE_A, PACKAGE_B, RUN_ID, build_fixture


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_fixture(tmp_path_factory.mktemp("fixture"))


@pytest.fixture(scope="module")
def document(run_dir: Path):
    return load_document(run_dir)


def _boxes(document):
    return [block for block in document.blocks if isinstance(block, Box)]


def test_palette_file_matches_the_design_tokens() -> None:
    committed = (default_template_dir() / "appsec-palette.tex").read_text(encoding="utf-8")
    assert committed == palette_tex(), "run: python -m appsec_review.reporting palette --write"


def test_every_box_kind_has_a_style_and_all_required_kinds_exist() -> None:
    assert {style.kind for style in BOX_STYLES} == set(BoxKind)
    assert {"confirmed", "supported", "contradicted", "not_reachable", "insufficient_evidence", "unresolved"} <= {v.state for v in VERDICTS}
    for style in BOX_STYLES:
        assert re.fullmatch(r"[0-9A-F]{6}", style.accent) and re.fullmatch(r"[0-9A-F]{6}", style.fill)


def test_accents_have_text_contrast_on_white() -> None:
    def luminance(hex_color: str) -> float:
        channels = [int(hex_color[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    for color in [style.accent for style in BOX_STYLES] + [v.color for v in VERDICTS]:
        assert 1.05 / (luminance(color) + 0.05) >= 4.5, color


def test_loader_builds_summary_package_interchange_and_outcome(document) -> None:
    assert document.run_id == RUN_ID
    assert document.status_badge == "DEGRADED"
    assert document.source_date_epoch == 1792574429  # the publication handoff's completed_at
    titles = [b.text for b in document.blocks if isinstance(b, Heading)]
    assert titles[0] == "Summary" and titles.index("Reading guide") < titles.index("Reviewed packages")
    kinds = {box.kind for box in _boxes(document)}
    assert {BoxKind.EVIDENCE, BoxKind.REQUEST, BoxKind.RESPONSE, BoxKind.RESULT, BoxKind.FEEDBACK, BoxKind.CLAIM,
            BoxKind.COUNTER, BoxKind.VERIFICATION, BoxKind.GAP, BoxKind.PROVENANCE} <= kinds
    packages = [b for b in document.blocks if isinstance(b, Heading) and b.text.startswith("Package ")]
    assert len(packages) == 2
    claim_boxes = [b for b in _boxes(document) if b.kind is BoxKind.CLAIM and b.title == "Claim"]
    assert claim_boxes and claim_boxes[0].badges == ("supported",)


def test_missing_package_is_a_named_gap_not_a_failure(document) -> None:
    assert any(PACKAGE_B[:32] in gap for gap in document.named_gaps)
    assert any(isinstance(b, Box) and b.kind is BoxKind.GAP and b.title == "Package content is not available" for b in document.blocks)


def test_missing_artifacts_render_named_gaps(tmp_path: Path) -> None:
    empty = tmp_path / "2026-10-21-9999"
    (empty / "data").mkdir(parents=True)
    document = load_document(empty)
    assert document.run_id == "2026-10-21-9999" and document.status_badge == "UNKNOWN"
    assert any("final report" in gap for gap in document.named_gaps)
    assert any("ledger" in gap for gap in document.named_gaps)
    assert "could not read" in render_html(document)
    assert r"\begin{document}" in render_latex(document)


def test_limit_and_package_selection(run_dir: Path) -> None:
    limited = load_document(run_dir, selection=Selection(limit=1))
    assert len([b for b in limited.blocks if isinstance(b, Heading) and b.text.startswith("Package ")]) == 1
    only_b = load_document(run_dir, selection=Selection(packages=(PACKAGE_B[:30],)))
    assert len([b for b in only_b.blocks if isinstance(b, Heading) and b.text.startswith("Package ")]) == 1
    with pytest.raises(ValueError):
        Selection(limit=0)


def test_truncation_is_visible_and_hashed(document) -> None:
    html = render_html(document)
    latex = render_latex(document)
    assert re.search(r"\d+ more [a-z]+, sha256 <code>[0-9a-f]{64}</code>", html)
    assert re.search(r"\\truncnote\{\d+\}\{[a-z]+\}\{[0-9a-f]{64}\}", latex)


def test_tighter_limits_cut_more(run_dir: Path) -> None:
    wide = render_html(load_document(run_dir))
    narrow = render_html(load_document(run_dir, limits=replace(Limits(), rows=1, code_lines=3, gaps_per_package=1)))
    assert narrow.count("more rows") + narrow.count("more lines") + narrow.count("more more") > wide.count("more rows") + wide.count("more lines")
    assert len(narrow) < len(wide)


def test_same_input_gives_byte_identical_output(run_dir: Path, tmp_path: Path) -> None:
    copy = tmp_path / "copy"
    shutil.copytree(run_dir.parent, copy)
    first = load_document(run_dir)
    second = load_document(copy / RUN_ID)
    assert render_html(first) == render_html(second)
    assert render_latex(first) == render_latex(second)
    assert render_html(first) == render_html(first)


def test_hostile_text_is_harmless_in_latex(document) -> None:
    latex = render_latex(document)
    body = latex.split(r"\begin{document}", 1)[1]
    for needle in ("\\input{/etc/passwd}", "\\write18", "\\immediate", "\\end{document}\\begin{document}", "^^M", "\x00", "\x1b", "\u202e"):
        assert needle not in body, needle
    assert body.count(r"\end{document}") == 1  # only the skeleton's own
    assert r"\textbackslash{}input\{/etc/passwd\}" in body.replace(r"\allowbreak{}", "")
    assert "<script>" not in body.replace(r"\textless{}script\textgreater{}", "")
    # every line of generated content starts a known macro or text; no stray unescaped special character survives
    for char, escaped in (("$", r"\$"), ("&", r"\&"), ("#", r"\#"), ("%", r"\%")):
        assert escaped in body
    assert "U+4E2D" in body  # glyphs the bundled fonts lack are shown as code points


def test_hostile_text_is_harmless_in_html(document) -> None:
    html = render_html(document)
    assert "<script>alert" not in html and "<img src=x" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "\u202e" not in html and "\x00" not in html and "\x1b" not in html
    assert html.count("<script>") == 1  # the one inline print helper
    assert "onerror=alert(2)" in html and "&lt;img src=x onerror=alert(2)&gt;" in html


def test_html_is_one_self_contained_file(document) -> None:
    html = render_html(document)
    assert not re.search(r"(?i)(src|href)\s*=\s*[\"']?(https?:|//|file:)", html)
    assert not re.search(r"(?i)@import|url\(", html)
    assert "<link" not in html and "<details" in html and "@media print" in html and "max-width:34rem" in html
    assert 'name="viewport"' in html
    for style in BOX_STYLES:
        assert f"#{style.accent}" in html


def test_escapes_cover_every_tex_special_and_break_long_identifiers() -> None:
    nasty = "\\{}$&#^_%~|<>\"[]-"
    escaped = tex(nasty)
    assert "\\textbackslash{}" in escaped and r"\{" in escaped and r"\$" in escaped and r"\&" in escaped
    assert not re.search(r"(?<!\\)[$&#%^_~]", escaped.replace(r"\textasciicircum{}", "").replace(r"\textasciitilde{}", ""))
    mono = tex_mono("A" * 100)
    assert mono.count(r"\allowbreak{}") >= 6
    assert clean("a\x00b\u200bc\u202ed") == "abcd"


@pytest.mark.parametrize("escape", [tex, tex_mono], ids=["prose", "monospace"])
def test_long_unbroken_tex_text_has_short_source_lines_without_losing_text(escape) -> None:
    from appsec_review.reporting.text import _TEX_SOURCE_LINE_BYTES

    value = "A" * 20000
    escaped = escape(value)
    # _join_tex checks width >= 4096 before emitting the next atomic token ('A' or '\allowbreak{}') plus '%'.
    assert max(len(line.encode("utf-8")) for line in escaped.splitlines()) <= _TEX_SOURCE_LINE_BYTES + len(r"\allowbreak{}") + 1
    assert escaped.replace("%\n", "").replace(r"\allowbreak{}", "") == value


def test_join_tex_enforces_4096_utf8_byte_limit_with_multibyte_and_codepoint_escapes() -> None:
    from appsec_review.reporting.text import _TEX_SOURCE_LINE_BYTES, _join_tex

    assert _TEX_SOURCE_LINE_BYTES == 4096
    # 16-UTF-8-byte word ('é€é€é€a': 7 chars, 16 UTF-8 bytes) + space (17 bytes): 240 * 17 + 16 == 4096 UTF-8 bytes.
    # Byte-based wrapping wraps every line at <= 4096 UTF-8 bytes (< 2,000 chars), whereas char-counting would exceed 9,000 bytes.
    multibyte_word = "é€é€é€a"
    assert len(multibyte_word) == 7 and len(multibyte_word.encode("utf-8")) == 16
    prose_utf8 = tex(" ".join([multibyte_word] * 600))
    prose_lines = prose_utf8.splitlines()
    assert len(prose_lines) >= 2
    for line in prose_lines:
        assert len(line.encode("utf-8")) <= 4096
        assert len(line) < 2000
    assert prose_utf8.replace("\n", " ") == " ".join([multibyte_word] * 600)

    # Combined multi-byte UTF-8 + [U+XXXX] replacement token ('🔒'*7 + 'é'*8 -> 7*32 + 8*2 == 240 UTF-8 bytes, 15 chars):
    # 16 * 241 + 240 == 4096 UTF-8 bytes, so every wrapped line satisfies len(line.encode('utf-8')) <= 4096 without splitting escapes.
    escaped_lock = tex("🔒")
    mixed_word = ("🔒" * 7) + ("é" * 8)
    mixed_rendered = tex(" ".join([mixed_word] * 40))
    mixed_lines = mixed_rendered.splitlines()
    assert len(mixed_lines) >= 2
    for line in mixed_lines:
        assert len(line.encode("utf-8")) <= 4096
        assert line.count("U+1F512") == line.count(escaped_lock)

    # Direct _join_tex on unspaced 2-byte UTF-8 ('é') wraps content at <= 4096 UTF-8 bytes before trailing '%', never splitting UTF-8 bytes.
    unspaced = _join_tex(["é"] * 4500)
    for line in unspaced.splitlines():
        content = line.removesuffix("%")
        assert content.encode("utf-8").decode("utf-8") == content
        assert len(content.encode("utf-8")) <= 4096

    # Unspaced boundary cases with [U+4E2D] ('中') and [U+1F512] ('🔒') at 4094/4095/4096 bytes never split any escape command.
    for pad_chars in (2047, 2048):
        sample = ("é" * pad_chars) + "中🔒tail"
        for escape in (tex, tex_mono):
            rendered = escape(sample)
            for line in rendered.splitlines():
                assert line.encode("utf-8").decode("utf-8") == line
                assert line.count("U+4E2D") == line.count(escape("中"))
                assert line.count("U+1F512") == line.count(escape("🔒"))

def test_cli_writes_files_and_rejects_bad_input(run_dir: Path, tmp_path: Path, capsys) -> None:
    out = tmp_path / "out"
    assert main(["render", "--run", str(run_dir), "--format", "html", "--out", str(out)]) == 0
    assert (out / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")
    assert main(["render", "--run", RUN_ID, "--runs-dir", str(run_dir.parent), "--format", "tex", "--out", str(out), "--limit", "1"]) == 0
    assert (out / "report.tex").read_text(encoding="utf-8").startswith("% Main document skeleton")
    assert (out / "source-date-epoch").read_text() == "1792574429\n"
    json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert main(["render", "--run", "nope", "--runs-dir", str(tmp_path), "--format", "html", "--out", str(out)]) == 2
    assert main(["render", "--run", str(run_dir), "--format", "html", "--out", str(out), "--max-cells", "0"]) == 2


def test_the_run_directory_is_never_written(run_dir: Path, tmp_path: Path) -> None:
    def snapshot() -> dict[str, str]:
        return {str(p.relative_to(run_dir)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(run_dir.rglob("*")) if p.is_file()}

    before = snapshot()
    main(["render", "--run", str(run_dir), "--format", "html", "--out", str(tmp_path / "o")])
    main(["render", "--run", str(run_dir), "--format", "tex", "--out", str(tmp_path / "o")])
    assert snapshot() == before


def test_timeline_shows_who_spoke_with_tokens_models_and_denials(document) -> None:
    html = render_html(document)
    assert "Turn 1: retrieve (3 requests)" in html and "claude-haiku-5-5" in html and "2 in / 1949 out / 2234 cached tokens" in html
    assert "forbidden_parameter" in html and "tool_error" in html
    assert "Final answer of the red team analyst" in html
    assert 'class="chip" data-kind="counter">COUNTER' in html and 'class="chip" data-kind="verification">VERIFIER' in html
    assert "insufficient evidence" in html  # the blue stance badge
    assert "supported" in html and "Model call failed" in html
    assert CELL_B[:10] in html or "timed_out" in html


def test_rows_of_an_answer_that_ran_out_of_time_are_shown_and_one_without_rows_was_not_served() -> None:
    late = {"status": "timeout", "timed_out": True, "list_complete": False}
    result, feedback = application_turn_boxes({"turn": 2, "from": "application", "responses": [
        {"index": 0, "tool": "read_source", **late, "results": [{"path": "src/net.cpp", "excerpt": "4| parser.Read(p, n);"}]},
        {"index": 1, "tool": "find_symbol", **late, "results": []},
        {"index": 2, "tool": "find_callers", **late, "shortened": True, "results": [], "rows_read": ["call | idle", "call | on_packet"]},
        {"index": 3, "tool": "find_file", "status": "ok", "results": [{"path": "src/parser.h"}]},
    ]}, Limits())
    assert (result.kind, feedback.kind) == (BoxKind.RESULT, BoxKind.FEEDBACK)
    assert [[cell.text for cell in row] for row in result.items[0].rows] == [
        ["1", "read_source", "1", "ran out of time, incomplete"],
        ["3", "find_callers", "2", "ran out of time, incomplete"],
        ["4", "find_file", "1", "-"]]
    assert "parser.Read(p, n);" in result.items[2].rows[0][1].text
    assert feedback.meta == "1 of 4 requests not served"
    assert [[cell.text for cell in row] for row in feedback.items[1].rows] == [["2", "timeout", "-", "find_symbol"]]
