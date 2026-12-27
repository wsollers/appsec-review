"""Conditions that an advisory names and that this build may not meet, such as another processor or a feature that isn't built in.

Only reviewed rows of ``preconditions.json`` are used, and only what the binary itself proves: its machine, its format, and
complete symbols without a function that the vulnerable code needs. Anything else leaves the answer open.

``functions`` lists functions of the library part that holds the fault, over all releases, of which at least one must be there for
the fault to exist. A mode that a program has to ask for at run time can't be decided this way and has no row.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from pathlib import Path

from .callgraph import Graph
from .linkage import CONTAINS, Instance
from .names import qualified, short

SCHEMA = "appsec-review/library-preconditions/1"
NEEDS = frozenset(("machine", "endian", "os", "pointer_bits", "functions"))
_BITS = {"x64": 64, "x86": 32}  # both little-endian; other machines aren't judged


def load_conditions(extra: Path | None = None) -> dict[tuple[str, str], list[dict]]:
    """Reviewed conditions by library and CVE."""
    found: dict[tuple[str, str], list[dict]] = {}
    for path in (Path(__file__).with_name("preconditions.json"), extra):
        if path is None:
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != SCHEMA:
            raise ValueError(f"{path.name} is not a table of conditions")
        for row in document["conditions"]:
            if not row.get("source") or not row.get("text") or not row.get("needs") or not NEEDS.issuperset(row["needs"]):
                raise ValueError(f"{path.name}: {row.get('cve_id')} needs a source, a text and known conditions")
            found.setdefault((row["library"], row["cve_id"]), []).append(row)
    return found


def unmet(rows: Sequence[Mapping], instance: Instance, graph: Graph | None) -> dict | None:
    """The first condition that this binary provably doesn't meet, with the evidence. ``None`` says nothing about the others."""
    if graph is None or not instance.binary:
        return None
    for row in rows:
        for need, wanted in sorted(row["needs"].items()):
            if evidence := _CHECKS[need](wanted, instance, graph):
                return {"needs": {need: wanted}, "text": row["text"], "evidence": evidence, "source": row["source"]}
    return None


def _machine(wanted: Sequence[str], _instance: Instance, graph: Graph) -> str:
    machine = graph.meta["machine"]
    return f"the binary's header says it is built for {machine}" if machine in _BITS and machine not in wanted else ""


def _endian(wanted: str, _instance: Instance, graph: Graph) -> str:
    machine = graph.meta["machine"]
    return f"the binary's header says it is built for {machine}, which is little-endian" if machine in _BITS and wanted == "big" else ""


def _pointer_bits(wanted: int, _instance: Instance, graph: Graph) -> str:
    bits = _BITS.get(graph.meta["machine"])
    return f"the binary's header says it is built for {graph.meta['machine']}, which has {bits}-bit pointers" if bits and bits != wanted else ""


def _os(wanted: Sequence[str], _instance: Instance, graph: Graph) -> str:
    """An ELF file runs on Linux and other systems, so only Windows can be told apart."""
    kind = graph.meta["format"]
    if kind == "pe" and "windows" not in wanted:
        return "it is a Windows binary (PE)"
    return "it isn't a Windows binary (ELF)" if kind == "elf" and set(wanted) == {"windows"} else ""


def _functions(wanted: Sequence[str], instance: Instance, graph: Graph) -> str:
    """At least one of these is needed. Only a PDB lists every function, inlined ones included, and only of code built with debug information."""
    if instance.linkage not in CONTAINS or graph.meta["symbols"] != "pdb" or not graph.lists_static(instance.modules):
        return ""
    for name in wanted:
        for written in {name, instance.spelling.format(name) or name}:
            full = [text for _rva, text in graph.names_like(short(written))]
            if any(qualified(text) == written for text in (*full, *graph.inlined(short(written)))):
                return ""
    return f"the binary's PDB has none of the functions that the vulnerable code needs: {', '.join(wanted)}"


_CHECKS = {"machine": _machine, "endian": _endian, "os": _os, "pointer_bits": _pointer_bits, "functions": _functions}
