"""Closed selectors on structural metadata. The taxonomy rules pin covers this whole catalog."""

from collections.abc import Mapping
from dataclasses import dataclass
import re
from types import MappingProxyType


SCHEMA = "appsec-review/identifiable-data-catalog/1"
INPUT_PREFIXES = ("data:personal-field:", "data:potential-upload:")
FLOW_PREFIXES = ("data:personal-flow:", "data:upload-flow:")
CATEGORY_PREFIXES = (*INPUT_PREFIXES, *FLOW_PREFIXES)


def privacy_tag(tag: object) -> bool:
    return isinstance(tag, str) and (tag in ("data:pii", "data:pii-flow") or tag.startswith(CATEGORY_PREFIXES))


def category_state(tag: str, basis: str) -> str | None:
    if tag.startswith(FLOW_PREFIXES):
        return "category_transit"
    if tag.startswith(INPUT_PREFIXES):
        if basis == "invoked":
            return "observed_read"
        return "potential_content" if tag.startswith("data:potential-upload:") else "declared_category"
    return None


def category_operation(tag: str, basis: str) -> str | None:
    if tag.startswith("data:potential-upload:"):
        return "possible-upload" if basis == "declared" else "upload-read"
    if tag.startswith("data:personal-field:"):
        return "declared-field" if basis == "declared" else "field-read"
    if tag.startswith("data:upload-flow:"):
        return "upload-flow"
    if tag.startswith("data:personal-flow:"):
        return "pii-flow"
    return None


@dataclass(frozen=True, slots=True)
class Category:
    id: str
    kind: str

    def tag(self, *, flow: bool = False) -> str:
        if self.kind == "personal_field":
            prefix = "personal-flow" if flow else "personal-field"
        else:
            prefix = "upload-flow" if flow else "potential-upload"
        return f"data:{prefix}:{self.id}"


@dataclass(frozen=True, slots=True)
class PrivacyCatalog:
    selectors: Mapping[tuple[str, str], Category]
    output_classes: frozenset[str]

    def match(self, selector: str, value: object) -> Category | None:
        return self.selectors.get((selector, value)) if isinstance(value, str) else None


_SELECTORS = {
    "field": r"[A-Za-z][A-Za-z_0-9]{0,63}",
    "object_field": r"[A-Za-z][A-Za-z_0-9]{0,63}",
    "format": r"[a-z][a-z0-9-]{0,63}",
    "upload_field": r"[A-Za-z][A-Za-z_0-9]{0,63}",
    "media_type": r"[a-z]+/[a-z0-9.+-]{1,72}",
    "environment_key": r"[A-Z][A-Z_0-9]{0,63}",
}


def parse_privacy_catalog(value: object) -> PrivacyCatalog:
    """Reject ambiguous, duplicate and unsupported selectors without echoing input values."""
    if (not isinstance(value, Mapping) or set(value) != {"schema", "categories", "output_classes"}
            or value["schema"] != SCHEMA or not isinstance(value["categories"], list) or not value["categories"]):
        raise ValueError("invalid identifiable-data catalog envelope")
    outputs = value["output_classes"]
    if (not isinstance(outputs, list) or not outputs
            or any(c not in ("file_write", "network_output", "log_output") for c in outputs)
            or len(set(outputs)) != len(outputs)):
        raise ValueError("invalid identifiable-data output class")
    seen: set[str] = set()
    selectors: dict[tuple[str, str], Category] = {}
    for row in value["categories"]:
        if (not isinstance(row, Mapping) or set(row) != {"id", "kind", "selectors"}
                or row["kind"] not in ("personal_field", "potential_upload")
                or not isinstance(row["id"], str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,48}", row["id"])
                or row["id"] in seen or not isinstance(row["selectors"], Mapping) or not row["selectors"]):
            raise ValueError("invalid or duplicate identifiable-data category")
        cat = Category(row["id"], row["kind"])
        seen.add(cat.id)
        for selector, entries in row["selectors"].items():
            if (selector not in _SELECTORS or not isinstance(entries, list) or not entries
                    or (selector in {"field", "object_field", "format", "environment_key"}) != (
                        cat.kind == "personal_field")):
                raise ValueError("unsupported identifiable-data selector or category kind")
            for entry in entries:
                if (not isinstance(entry, str) or not re.fullmatch(_SELECTORS[selector], entry)
                        or (selector, entry) in selectors):
                    raise ValueError("invalid or ambiguous identifiable-data selector")
                selectors[selector, entry] = cat
    return PrivacyCatalog(MappingProxyType(selectors), frozenset(outputs))
