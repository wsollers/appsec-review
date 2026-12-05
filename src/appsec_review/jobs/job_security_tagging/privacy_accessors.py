"""Bind literal catalog selectors to the value returned by an accepted graph site."""

from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
import re
from typing import Any

from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.identifiable_data import Category, PrivacyCatalog
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from appsec_review.storage import canonical_json

from .behavior import SelectionCards, behavior_evidence
from .taxonomy import Vocabulary, assignment


_ENV_READ = re.compile(rb'(?:std::|::)?(getenv|secure_getenv)\s*\(\s*"([A-Z][A-Z_0-9]{0,63})"\s*\)')
_SERVLET_READ = re.compile(
    rb'(?:[A-Za-z_$][A-Za-z_$0-9]*\s*\.\s*)+(getParameter|getPart)\s*\(\s*"([A-Za-z][A-Za-z_0-9]{0,63})"\s*\)')
_SERVLET = {
    "getParameter": ("field", "servlet-parameter-read",
                     {"javax.servlet.ServletRequest", "jakarta.servlet.ServletRequest"}),
    "getPart": ("upload_field", "servlet-part-read",
                {"javax.servlet.http.HttpServletRequest", "jakarta.servlet.http.HttpServletRequest"}),
}


def servlet_call(result: Mapping[str, Any]) -> bool:
    """Only a single named external declaration, never a local body, overrides list or unresolved call."""
    callee = result.get("callee")
    if not isinstance(callee, Mapping) or not isinstance(api := callee.get("display"), str) or api not in _SERVLET:
        return False
    return (callee.get("dispatch") == "external_undefined" and "symbol" in callee and callee["symbol"] is None
            and type(callee.get("candidate_count")) is int and callee["candidate_count"] == 1
            and type(result.get("argument_count")) is int and result["argument_count"] == 1
            and isinstance(owner := callee.get("declared_in"), str) and owner in _SERVLET[api][2])


@dataclass(frozen=True, slots=True)
class Read:
    category: Category
    rule: str
    function_id: str | None


def _classified_pii_read(family: str, payload: Mapping[str, Any], data: bytes, loc: SourceLocation,
                         catalog: PrivacyCatalog) -> Read | None:
    """A Java entry is only a candidate: the normalizer keeps its API name but not its declaring type."""
    if payload["producer"]["name"] != "codeql-export":
        return None
    result = payload["result"]
    language = LANGUAGE_ALIASES.get(payload["scope"]["language"].strip().lower())
    if family == "entry_point":
        shape = result.get("api_or_parameter")
        if (not isinstance(shape, Mapping) or shape.get("node_kind") != "return_value"
                or type(shape.get("index")) is not int or shape["index"] != -1):
            return None
        api = shape.get("api")
        if language == "cpp" and api in ("getenv", "secure_getenv"):
            if result.get("source_class") != "environment" or result.get("catalog_rule") != "cpp.source.api." + api:
                return None
            pattern, selector, rule = _ENV_READ, "environment_key", "pii-environment-read"
        elif (language == "java" and isinstance(api, str) and api in _SERVLET
              and result.get("source_class") == "remote" and result.get("model") == "RemoteFlowSource"
              and result.get("catalog_rule") == "java.source.model.remote"):
            selector, rule, _ = _SERVLET[api]
            pattern = _SERVLET_READ
        else:
            return None
        enclosing = result.get("enclosing_function")
    elif family == "call_site" and language == "java" and servlet_call(result):
        api = result["callee"]["display"]
        selector, rule, _ = _SERVLET[api]
        pattern, enclosing = _SERVLET_READ, result["caller"]
    else:
        return None
    match = pattern.fullmatch(data, loc.start_byte, loc.end_byte)
    if match is None or match[1].decode("ascii") != api:
        return None
    category = catalog.match(selector, match[2].decode("ascii"))
    if category is None:
        return None
    symbol = enclosing.get("symbol") if isinstance(enclosing, Mapping) else None
    if symbol is not None:
        try:
            LogicalIdentity(EntityKind.SYMBOL, symbol)
        except (TypeError, ValueError):
            return None
    return Read(category, rule, symbol)


@dataclass(slots=True)
class ReadSite:
    read: Read
    evidence: dict[str, Any]
    subjects: list[dict[str, Any]]
    attempt_id: str | None

    def binding_key(self) -> bytes:
        ev = self.evidence
        return canonical_json([self.read.rule, self.read.category.id, self.attempt_id, ev["graph_scope"],
                               ev["graph_producer"], ev["location"]])


def _bound_reads(sites: Iterable[ReadSite]) -> Iterator[tuple[ReadSite, ReadSite | None]]:
    pairs: dict[bytes, dict[str, dict[str, ReadSite]]] = defaultdict(lambda: {"call_site": {}, "entry_point": {}})
    for site in sites:
        if site.read.rule == "pii-environment-read":
            yield site, None
        else:
            ev = site.evidence
            pairs[site.binding_key()][ev["graph_family"]].setdefault(ev["ref"], site)
    for pair in pairs.values():
        if len(pair["call_site"]) != 1:
            continue
        call, = pair["call_site"].values()
        if len(pair["entry_point"]) == 1:
            entry, = pair["entry_point"].values()
            if entry.read.function_id in (None, call.read.function_id):
                yield entry, call
                continue
        # The resolved read still exists; it cannot be the entry point of a payload path.
        yield call, None


def read_assignments(sites: Iterable[ReadSite], vocabulary: Vocabulary, rules_sha: str,
                     cards: SelectionCards) -> Iterator[dict[str, Any]]:
    for site, call in _bound_reads(sites):
        read = site.read
        primary = dict(site.evidence)
        selection, card = cards.get(primary["graph_scope"]["scope_id"], ("unknown", None))
        operation = "field-read" if read.category.kind == "personal_field" else "upload-read"
        primary.update(evidence_origin="scanner_independent", selection_origin=selection,
                       behavior=behavior_evidence(operation, evidence_origin="scanner_independent",
                                                  selection_origin=selection,
                                                  function_id=call.read.function_id if call else read.function_id))
        if card is not None:
            primary["selection_card"] = {k: card[k] for k in ("ref", "index", "shard_id", "index_sha256", "mode")
                                         if k in card}
        if primary["graph_family"] == "entry_point":
            primary["source_class"] = "environment" if read.rule == "pii-environment-read" else "remote"
        evidence = [primary]
        if call:
            evidence.append({k: call.evidence[k] for k in (
                "ref", "index", "shard_id", "index_sha256", "graph_family", "path", "file_sha256", "span", "location")})
        emissions = [(read.category.tag(), evidence)]
        if read.category.kind == "personal_field":
            # Compatibility tag, not a second behavior observation or a separately classified flow source.
            broad = {k: v for k, v in primary.items() if k not in ("behavior", "source_class")}
            emissions.append(("data:pii", [broad, *evidence[1:]]))
        for subject in site.subjects:
            for tag, citations in emissions:
                yield assignment(vocabulary=vocabulary, tag=tag, basis="invoked", subject=subject,
                                 producer={"name": "codeql-export", "rule_id": read.rule, "version": rules_sha},
                                 evidence=citations)
