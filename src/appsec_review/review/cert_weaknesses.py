"""The CWEs of CERT C++ rules, for leads whose scanner names a CERT rule and no CWE.

The reference file holds only what the rule's own page of the SEI CERT C++ standard lists as a MITRE CWE. A rule
without such a row stays without a CWE; nothing is derived from a related rule or from the rule's title.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from types import MappingProxyType

from appsec_review.review.models import IntegrityError

CERT_CWE_PATH = Path(__file__).resolve().parents[3] / "data/reference/taxonomy/cert-cwe.json"
# Pinned here, not in the run configuration, so that a frozen run needs no new setting to use it.
CERT_CWE_SHA256 = "ed79c75cd90b7977bfb67be597454bac9fccdc68df3832039e637bef6005612f"


@lru_cache(maxsize=1)
def cert_cwe_map() -> Mapping[str, tuple[str, ...]]:
    """``cert-cpp:mem50-cpp`` -> its CWEs, from the hash-checked reference file."""
    try:
        content = CERT_CWE_PATH.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"CERT to CWE reference is unreadable: {exc}") from exc
    if hashlib.sha256(content).hexdigest() != CERT_CWE_SHA256:
        raise IntegrityError("CERT to CWE reference does not match its pinned SHA-256")
    return MappingProxyType({row["cert"]: tuple(row["cwe"]) for row in json.loads(content)["mappings"]})


def cwes_for_cert(rules: Iterable[str]) -> tuple[str, ...]:
    """The CWEs the official pages give the CERT ``rules``; empty when no page names one."""
    known = cert_cwe_map()
    return tuple(sorted({cwe for rule in rules for cwe in known.get(rule, ())}, key=lambda item: int(item[4:])))
