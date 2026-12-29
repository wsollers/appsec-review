"""The weaknesses a scanner rule stands for, for leads whose scanner states no weakness of its own.

Only the choice of the specialist reads these tags (``guidance.routing.route_persona``). They never become a CWE of
the lead: its severity, its cluster and what a reviewer sees rest on what the scanner itself reported.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from types import MappingProxyType

from appsec_review.retrieval.rule_tags import normalize_cert, normalize_cwe
from appsec_review.review.cert_weaknesses import cwes_for_cert
from appsec_review.review.models import IntegrityError

_ROOT = Path(__file__).resolve().parents[3]
# Pinned here, not in the run configuration, so that a frozen run needs no new setting to use them.
_RULE_CWE = ("data/reference/scoring/rule-cwe.json",
             "5c992199119a7b2a5bde96546416c08e2be8850516e33105dd15c052731218ef")
_CODECHECKER = {
    "clang-tidy": ("rules/cpp-cert/mappings/codechecker/clang-tidy.json",
                   "0a364548e35c6583644c2635561296a352b83e972d22f6a2bf11e27e2da8abb1"),
    "clangsa": ("rules/cpp-cert/mappings/codechecker/clangsa.json",
                "df081a11f8fed5812d299da7c180ab136d19d8fff65707f3d5084bb6c778c325"),
    "cppcheck": ("rules/cpp-cert/mappings/codechecker/cppcheck.json",
                 "a87f1c80ac12ad9cddb8e6b09f5fbae004b26b24df363fc0347919b8226f5aa4"),
}
# The catalogues that describe the rules of a scanner: producers of rule-cwe.json, analyzers of CodeChecker.
_CATALOGUES = {
    "tool-clang-static-analysis": (("clang-static-analyzer", "clang-tidy"), ("clangsa", "clang-tidy")),
    "tool-cppcheck": (("cppcheck",), ("cppcheck",)),
    "infer": (("infer",), ()),
}
# Rules whose own documentation describes a weakness that neither catalogue records. Cppcheck itself files its four
# under CWE-398, a category for poor code quality that says nothing about the kind of defect.
_DOCUMENTED = {
    ("tool-cppcheck", "uninitMemberVar"): ("cwe:457",),
    ("tool-cppcheck", "uninitMemberVarPrivate"): ("cwe:457",),
    ("tool-cppcheck", "uninitMemberVarNoCtor"): ("cwe:457",),
    ("tool-cppcheck", "uninitDerivedMemberVar"): ("cwe:457",),
    ("tool-cppcheck", "dangerousTypeCast"): ("cwe:704",),
    ("tool-clang-static-analysis", "optin.cplusplus.UninitializedObject"): ("cwe:457",),
}


def _document(relative: str, sha256: str) -> dict[str, object]:
    try:
        content = (_ROOT / relative).read_bytes()
    except OSError as exc:
        raise IntegrityError(f"rule reference {relative} is unreadable: {exc}") from exc
    if hashlib.sha256(content).hexdigest() != sha256:
        raise IntegrityError(f"rule reference {relative} does not match its pinned SHA-256")
    return json.loads(content)


@lru_cache(maxsize=1)
def _catalogue() -> Mapping[tuple[str, str], tuple[str, ...]]:
    """``(scanner, rule)`` -> its tags, CWEs before CERT rules, from the hash-checked reference files."""
    producers = _document(*_RULE_CWE)["producers"]
    labels = {name: _document(*source)["labels"] for name, source in _CODECHECKER.items()}
    found: dict[tuple[str, str], list[str]] = {}
    for scanner, (own, checkers) in _CATALOGUES.items():
        for producer in own:
            for rule, row in producers[producer].items():
                found.setdefault((scanner, rule), []).extend(filter(None, map(normalize_cwe, row["cwes"])))
        for checker in checkers:
            for rule, values in labels[checker].items():
                names = [value.split(":", 1) for value in values if ":" in value]
                cwes = [normalize_cwe(name) for kind, name in names if kind == "cwe-vulnerabilities"]
                certs = [normalize_cert(name) for kind, name in names if kind.startswith("sei-cert-")]
                key = (scanner, rule.removeprefix("cppcheck-"))
                found.setdefault(key, []).extend(filter(None, (*cwes, *certs)))
    return MappingProxyType({key: tuple(dict.fromkeys([*(tag for tag in tags if tag.startswith("cwe:")), *tags]))
                             for key, tags in found.items() if tags})


def rule_tags(scanner: str, rule_id: str, cert_rules: Iterable[str] = ()) -> tuple[str, ...]:
    """What the rule stands for, most telling first: the CWEs its documentation or its CERT rule gives, then the CERT
    rules by name. ``cert_rules`` are those the scanner itself named. Empty when nothing is known about the rule."""
    known = _catalogue()
    names = [name.strip() for name in rule_id.split(",") if name.strip()]      # clang-tidy joins the names of an alias
    certs = [*cert_rules, *(tag for name in names if (tag := normalize_cert(name)) is not None)]
    tags = [tag for cwe in cwes_for_cert(certs) if (tag := normalize_cwe(cwe)) is not None]
    for name in names:
        for key in dict.fromkeys(((scanner, name), (scanner, name.removeprefix("clang-analyzer-")))):
            tags.extend((*_DOCUMENTED.get(key, ()), *known.get(key, ())))
    return tuple(dict.fromkeys([*(tag for tag in tags if tag.startswith("cwe:")), *tags, *certs]))
