"""A page with links and foldable parts, written once and rendered as Markdown and as HTML.

``reporting.model`` has the blocks that the PDF reports share, and those have no links. All text given
here is treated as untrusted: neither renderer lets it add markup, a link or a script.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from .suite._common import PALETTE, esc

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+")
_CONTROL_LINES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_TARGET = re.compile(r"(?:#[\w-]+|[\w@.+-]+(?:/[\w@.+-]+)*)")


@dataclass(frozen=True, slots=True)
class Code:
    text: str


@dataclass(frozen=True, slots=True)
class Strong:
    text: str


@dataclass(frozen=True, slots=True)
class Link:
    """A link to a place on the page or to a file, relative to the page's own folder."""

    text: str
    target: str

    def __post_init__(self) -> None:
        if not _TARGET.fullmatch(self.target):
            raise ValueError(f"not a link within the run: {self.target!r}")


@dataclass(frozen=True, slots=True)
class Anchor:
    name: str


Span = str | Code | Strong | Link | Anchor
Line = Span | Sequence[Span]


@dataclass(frozen=True, slots=True)
class Heading:
    level: int
    line: Line
    anchor: str | None = None


@dataclass(frozen=True, slots=True)
class Para:
    line: Line


@dataclass(frozen=True, slots=True)
class Notice:
    """Text that must be seen before the rest of the page is used."""

    title: str
    lines: tuple[Line, ...]


@dataclass(frozen=True, slots=True)
class Bullets:
    """A list. A list among its lines belongs to the line before it."""

    lines: tuple[Line | Bullets, ...]


@dataclass(frozen=True, slots=True)
class Table:
    head: tuple[str, ...]
    rows: tuple[tuple[Line, ...], ...]

    def __post_init__(self) -> None:
        if any(len(row) != len(self.head) for row in self.rows):
            raise ValueError("each table row needs one cell per column")


@dataclass(frozen=True, slots=True)
class Listing:
    text: str


@dataclass(frozen=True, slots=True)
class Details:
    """A part that starts folded."""

    summary: str
    blocks: tuple[Block, ...]


Block = Heading | Para | Notice | Bullets | Table | Listing | Details


def _spans(line: Line) -> Sequence[Span]:
    return (line,) if isinstance(line, str | Code | Strong | Link | Anchor) else line


def _flat(text: str) -> str:
    return _CONTROL.sub(" ", text)


# --- Markdown -------------------------------------------------------------------------------------

def _md_text(text: str) -> str:
    escaped = re.sub(r"([\\`*_{}\[\]|~$#])", r"\\\1", _flat(text))
    # A bare address would become a link.
    escaped = re.sub(r"(?i)(?<=www)\.|:(?=//)", lambda found: f"\\{found[0]}", escaped)
    return escaped.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _md_code(text: str) -> str:
    body = _flat(text).strip() or " "
    fence = "`" * (max((len(run) for run in re.findall(r"`+", body)), default=0) + 1)
    pad = " " if body.startswith("`") or body.endswith("`") else ""
    return f"{fence}{pad}{body}{pad}{fence}"


def _md_line(line: Line, *, cell: bool = False) -> str:
    out = []
    for span in _spans(line):
        if isinstance(span, str):
            out.append(_md_text(span))
        elif isinstance(span, Code):
            # A pipe ends a cell, even inside code.
            text = _md_code(span.text)
            out.append(text.replace("|", "\\|") if cell else text)
        elif isinstance(span, Strong):
            # A space inside the stars would keep them from being markup.
            text = _md_text(span.text)
            out.append(f"**{text.rstrip()}**{' ' * (text != text.rstrip())}")
        elif isinstance(span, Link):
            out.append(f"[{_md_text(span.text)}]({span.target})")
        else:
            out.append(f'<a id="{esc(span.name)}"></a>')
    return "".join(out).strip()


def _md_start(line: Line) -> str:
    """A line of text at a place where a dash or a number would begin a list."""
    return re.sub(r"^(\d*)([-+=.)])", r"\1\\\2", _md_line(line))


def _md_items(block: Bullets, indent: str = "") -> Iterator[str]:
    for line in block.lines:
        if isinstance(line, Bullets):
            yield from _md_items(line, indent + "  ")
        else:
            yield f"{indent}- {_md_start(line)}"


def _md_block(block: Block) -> str:
    if isinstance(block, Heading):
        anchor = f'<a id="{esc(block.anchor)}"></a>\n\n' if block.anchor else ""
        return f"{anchor}{'#' * block.level} {_md_line(block.line)}"
    if isinstance(block, Para):
        return _md_start(block.line)
    if isinstance(block, Notice):
        return "\n".join((f"> **{_md_text(block.title)}**", ">",
                          *(f"> - {_md_start(line)}" for line in block.lines)))
    if isinstance(block, Bullets):
        return "\n".join(_md_items(block))
    if isinstance(block, Table):
        rows = [" | ".join(_md_text(name) for name in block.head), " | ".join("---" for _ in block.head),
                *(" | ".join(_md_line(cell, cell=True) or " " for cell in row) for row in block.rows)]
        return "\n".join(f"| {row} |" for row in rows)
    if isinstance(block, Listing):
        text = _CONTROL_LINES.sub(" ", block.text).rstrip("\n")
        fence = "`" * max(3, max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
        return f"{fence}text\n{text}\n{fence}"
    return f"<details>\n<summary>{esc(_flat(block.summary))}</summary>\n\n{_md_blocks(block.blocks)}\n\n</details>"


def _md_blocks(blocks: Iterable[Block]) -> str:
    return "\n\n".join(map(_md_block, blocks))


def render_markdown(blocks: Iterable[Block]) -> str:
    return _md_blocks(blocks) + "\n"


# --- HTML -----------------------------------------------------------------------------------------

def _html_line(line: Line) -> str:
    out = []
    for span in _spans(line):
        if isinstance(span, str):
            out.append(esc(_flat(span)))
        elif isinstance(span, Code):
            out.append(f"<code>{esc(_flat(span.text))}</code>")
        elif isinstance(span, Strong):
            out.append(f"<strong>{esc(_flat(span.text))}</strong>")
        elif isinstance(span, Link):
            out.append(f'<a href="{esc(span.target)}">{esc(_flat(span.text))}</a>')
        else:
            out.append(f'<a id="{esc(span.name)}"></a>')
    return "".join(out)


def _html_items(lines: Iterable[Line | Bullets]) -> str:
    out: list[str] = []
    for line in lines:
        if isinstance(line, Bullets):
            out[-1] += _html_items(line.lines)
        else:
            out.append(_html_line(line))
    return "<ul>" + "".join(f"<li>{item}</li>" for item in out) + "</ul>"


def _html_block(block: Block) -> str:
    if isinstance(block, Heading):
        anchor = f' id="{esc(block.anchor)}"' if block.anchor else ""
        return f"<h{block.level}{anchor}>{_html_line(block.line)}</h{block.level}>"
    if isinstance(block, Para):
        return f"<p>{_html_line(block.line)}</p>"
    if isinstance(block, Notice):
        return f'<div class="notice"><strong>{esc(_flat(block.title))}</strong>{_html_items(block.lines)}</div>'
    if isinstance(block, Bullets):
        return _html_items(block.lines)
    if isinstance(block, Table):
        head = "".join(f'<th scope="col">{esc(name)}</th>' for name in block.head)
        body = "".join("<tr>" + "".join(f"<td>{_html_line(cell)}</td>" for cell in row) + "</tr>" for row in block.rows)
        return f'<div class="wide"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'
    if isinstance(block, Listing):
        return f"<pre>{esc(_CONTROL_LINES.sub(' ', block.text))}</pre>"
    return f"<details><summary>{esc(_flat(block.summary))}</summary>{_html_blocks(block.blocks)}</details>"


def _html_blocks(blocks: Iterable[Block]) -> str:
    return "\n".join(map(_html_block, blocks))


_STYLE = f"""
body {{ font: 15px/1.5 system-ui, sans-serif; color: {PALETTE['ink_body']}; background: {PALETTE['white']};
  max-width: 1100px; margin: 0 auto; padding: 24px; }}
h1, h2, h3, h4 {{ color: {PALETTE['ink']}; line-height: 1.25; margin: 1.6em 0 0.5em; }}
h2 {{ border-bottom: 1px solid {PALETTE['border']}; padding-bottom: 4px; }}
a {{ color: {PALETTE['cobalt']}; }}
code, pre {{ font: 13px/1.45 ui-monospace, monospace; background: {PALETTE['surface_alt']}; }}
code {{ padding: 1px 4px; overflow-wrap: anywhere; }}
pre {{ padding: 12px; overflow-x: auto; }}
.wide {{ overflow-x: auto; }}
table {{ border-collapse: collapse; margin: 8px 0; }}
th, td {{ border: 1px solid {PALETTE['border']}; padding: 5px 9px; text-align: left; vertical-align: top; }}
th {{ background: {PALETTE['canvas']}; }}
.notice {{ background: {PALETTE['amber_tint']}; border: 1px solid {PALETTE['amber']}; padding: 12px 16px; }}
details {{ margin: 8px 0; }}
summary {{ cursor: pointer; color: {PALETTE['slate_mid']}; }}
"""


def render_html(blocks: Iterable[Block], title: str) -> str:
    return (f'<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>{esc(title)}</title>\n'
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
            f"<style>{_STYLE}</style>\n</head>\n<body>\n{_html_blocks(blocks)}\n</body>\n</html>\n")
