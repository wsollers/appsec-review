"""Closed JSON-schema subset validator for the inference-review contract schemas.

The runtime has no ``jsonschema`` dependency, so the job validates worker results and its handoff
against ``docs/schemas/inference-security-review/`` with this small draft 2020-12 subset. An
unsupported keyword is an error, never silently ignored, so a schema change that needs a new
keyword fails loudly. The test suite cross-checks this validator against ``jsonschema``.
"""
from __future__ import annotations

from functools import lru_cache
import json
import math
from pathlib import Path
import re
from typing import Any, Callable, Iterator, Mapping, Sequence

SCHEMA_DIRECTORY = Path("docs") / "schemas" / "inference-security-review"
_ANNOTATIONS = frozenset({"$schema", "$id", "$defs", "title", "description", "format"})
_SUPPORTED = _ANNOTATIONS | frozenset({
    "$ref", "type", "properties", "required", "additionalProperties", "const", "enum", "pattern",
    "minLength", "maxLength", "minimum", "maximum", "items", "minItems", "maxItems", "uniqueItems",
    "oneOf", "allOf", "not", "if", "then", "else"})
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool}


def _listed(values: Sequence[Any], limit: int = 24) -> str:
    """The accepted values a rejection names, so a repair turn can choose one instead of guessing again."""
    shown = [item if isinstance(item, str) else json.dumps(item, sort_keys=True) for item in values[:limit]]
    rest = len(values) - len(shown)
    return ", ".join(shown) + (f", ... {rest} more" if rest > 0 else "")


class SchemaSet:
    """Every ``*.schema.json`` of one directory, addressed by file name."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.documents = {path.name: json.loads(path.read_text(encoding="utf-8"))
                          for path in sorted(self.directory.glob("*.schema.json"))}
        if "common.schema.json" not in self.documents:
            raise ValueError(f"schema set is incomplete: {self.directory}")

    def errors(self, name: str, value: Any, *, limit: int = 20) -> list[str]:
        document = self.documents[f"{name}.schema.json"]
        found: list[str] = []
        if not self._accepting(document, document)(value):
            self._check(value, document, document, "$", found, limit)
        return found

    def validate(self, name: str, value: Any) -> None:
        errors = self.errors(name, value)
        if errors:
            raise ValueError(f"{name} does not satisfy its schema: {'; '.join(errors[:5])}")

    def checked_rows(self, name: str, value: Mapping[str, Any], member: str) -> Iterator[Any]:
        """Validate a document whose array ``member`` stays on disk, and pass on each row it has checked."""
        document = self.documents[f"{name}.schema.json"]
        self.validate(name, {**value, member: []})
        rows = document["properties"][member]
        if len(value[member]) > rows.get("maxItems", len(value[member])):
            raise ValueError(f"{name} does not satisfy its schema: $.{member}: more than {rows['maxItems']} items")
        accepted = self._accepting(rows["items"], document)
        for place, row in enumerate(value[member]):
            if not accepted(row):
                found: list[str] = []
                self._check(row, rows["items"], document, f"$.{member}[{place}]", found, 20)
                raise ValueError(f"{name} does not satisfy its schema: {'; '.join(found[:5])}")
            yield row

    def _accepting(self, schema: Mapping[str, Any], document: Mapping[str, Any]) -> Callable[[Any], bool]:
        """Whether ``_check`` finds nothing, answered from the schema prepared once per set.

        Most values are valid, and a decision audit or a chain check validates several hundred thousand of
        them. ``_check`` still words every rejection, so this only decides whether it has to run.
        """
        prepared: dict[tuple[int, int], Callable[[Any], bool]] = self.__dict__.setdefault("_prepared", {})
        key = (id(schema), id(document))
        if key not in prepared:
            prepared[key] = self._prepare(schema, document)
        return prepared[key]

    def _prepare(self, schema: Mapping[str, Any], document: Mapping[str, Any]) -> Callable[[Any], bool]:
        unknown = set(schema) - _SUPPORTED
        checks: list[Callable[[Any], bool]] = []
        if "$ref" in schema:
            targets: list[Callable[[Any], bool]] = []

            def referenced(value: Any) -> bool:
                if not targets:                     # a definition may refer to itself: resolve on first use
                    targets.append(self._accepting(*self._resolve(schema["$ref"], document)))
                return targets[0](value)
            checks.append(referenced)
        if "type" in schema:
            kinds = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            simple = tuple(_TYPES[kind] for kind in kinds if kind in _TYPES)
            if len(simple) == len(kinds):
                checks.append(lambda value: isinstance(value, simple))
            else:
                checks.append(lambda value: any(_is_type(value, kind) for kind in kinds))
        if "const" in schema:
            constant = schema["const"]
            checks.append(lambda value: _equal(value, constant))
        if "enum" in schema:
            closed = schema["enum"]
            checks.append(lambda value: any(_equal(value, item) for item in closed))
        if {"minLength", "maxLength", "pattern"} & set(schema):
            low, high = schema.get("minLength", 0), schema.get("maxLength", math.inf)
            search = re.compile(schema["pattern"]).search if "pattern" in schema else None
            checks.append(lambda value: not isinstance(value, str) or (
                low <= len(value) <= high and (search is None or search(value) is not None)))
        if {"minimum", "maximum"} & set(schema):
            least, most = schema.get("minimum", -math.inf), schema.get("maximum", math.inf)
            checks.append(lambda value: not _is_type(value, "number") or least <= value <= most)
        if {"minItems", "maxItems", "uniqueItems", "items"} & set(schema):
            fewest, longest = schema.get("minItems", 0), schema.get("maxItems", math.inf)
            unique = bool(schema.get("uniqueItems"))
            each = self._prepare(schema["items"], document) if "items" in schema else None

            def listed(value: Any) -> bool:
                if not isinstance(value, list):
                    return True
                if not fewest <= len(value) <= longest:
                    return False
                if unique and len(value) > 1 and (
                        len({json.dumps(item, sort_keys=True) for item in value}) != len(value)):
                    return False
                return each is None or all(map(each, value))
            checks.append(listed)
        if {"required", "properties", "additionalProperties"} & set(schema):
            required = tuple(schema.get("required", ()))
            named = {key: self._prepare(item, document) for key, item in schema.get("properties", {}).items()}
            extra = schema.get("additionalProperties")
            closed_object = extra is False
            other = self._prepare(extra, document) if isinstance(extra, Mapping) else None

            def membered(value: Any) -> bool:
                if not isinstance(value, dict):
                    return True
                for key in required:
                    if key not in value:
                        return False
                for key, item in value.items():
                    check = named.get(key)
                    if check is not None:
                        if not check(item):
                            return False
                    elif closed_object or (other is not None and not other(item)):
                        return False
                return True
            checks.append(membered)
        if "allOf" in schema:
            checks.extend(self._prepare(branch, document) for branch in schema["allOf"])
        if "oneOf" in schema:
            branches = [self._prepare(branch, document) for branch in schema["oneOf"]]
            checks.append(lambda value: sum(1 for branch in branches if branch(value)) == 1)
        if "not" in schema:
            forbidden = self._prepare(schema["not"], document)
            checks.append(lambda value: not forbidden(value))
        if "if" in schema:
            condition = self._prepare(schema["if"], document)
            chosen = {held: self._prepare(schema[branch], document) if branch in schema else None
                      for held, branch in ((True, "then"), (False, "else"))}

            def conditional(value: Any) -> bool:
                branch = chosen[condition(value)]
                return branch is None or branch(value)
            checks.append(conditional)

        def refuse(value: Any) -> bool:
            raise ValueError(f"schema keyword is not supported by the closed validator: {sorted(unknown)}")

        if unknown:
            return refuse
        if len(checks) == 1:
            return checks[0]
        steps = tuple(checks)

        def accepted(value: Any) -> bool:
            for step in steps:
                if not step(value):
                    return False
            return True
        return accepted

    def _resolve(self, reference: str, document: Mapping[str, Any]) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
        target, _, pointer = reference.partition("#")
        root = self.documents[target] if target else document
        node: Any = root
        for part in [item for item in pointer.split("/") if item]:
            node = node[part]
        return node, root

    def _check(self, value: Any, schema: Mapping[str, Any], document: Mapping[str, Any], where: str,
               found: list[str], limit: int) -> None:
        if len(found) >= limit:
            return
        unknown = set(schema) - _SUPPORTED
        if unknown:
            raise ValueError(f"schema keyword is not supported by the closed validator: {sorted(unknown)}")

        def fail(message: str) -> None:
            found.append(f"{where}: {message}")

        if "$ref" in schema:
            target, root = self._resolve(schema["$ref"], document)
            self._check(value, target, root, where, found, limit)
        if "type" in schema:
            kinds = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_is_type(value, kind) for kind in kinds):
                fail(f"expected {'/'.join(kinds)}")
                return
        if "const" in schema and not _equal(value, schema["const"]):
            fail("does not equal the constant")
        if "enum" in schema and not any(_equal(value, item) for item in schema["enum"]):
            fail(f"is not in the closed set ({_listed(schema['enum'])})")
        if isinstance(value, str):
            low, high = schema.get("minLength", 0), schema.get("maxLength", math.inf)
            if len(value) < low or len(value) > high:
                fail(f"string length out of bounds ({len(value)} characters, allowed "
                     f"{low}..{'any' if high == math.inf else high})")
            if "pattern" in schema and re.search(schema["pattern"], value) is None:
                fail(f"does not match the declared pattern {schema['pattern']}")
        if _is_type(value, "number"):
            if "minimum" in schema and value < schema["minimum"]:
                fail("below minimum")
            if "maximum" in schema and value > schema["maximum"]:
                fail("above maximum")
        if isinstance(value, list):
            if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", math.inf):
                fail("array length out of bounds")
            if schema.get("uniqueItems") and len({json.dumps(item, sort_keys=True) for item in value}) != len(value):
                fail("array items are not unique")
            if "items" in schema:
                for index, item in enumerate(value):
                    self._check(item, schema["items"], document, f"{where}[{index}]", found, limit)
        if isinstance(value, dict):
            for key in schema.get("required", ()):
                if key not in value:
                    fail(f"missing required property {key}")
            properties = schema.get("properties", {})
            for key, item in value.items():
                if key in properties:
                    self._check(item, properties[key], document, f"{where}.{key}", found, limit)
                elif schema.get("additionalProperties") is False:
                    fail(f"unexpected property {str(key)[:64]}; allowed: {_listed(sorted(properties), 16) or 'none'}")
                elif isinstance(schema.get("additionalProperties"), Mapping):
                    self._check(item, schema["additionalProperties"], document, f"{where}.{key}", found, limit)
        if "allOf" in schema:
            for branch in schema["allOf"]:
                self._check(value, branch, document, where, found, limit)
        if "oneOf" in schema:
            matches = sum(1 for branch in schema["oneOf"] if not self._branch_errors(value, branch, document))
            if matches != 1:
                options = self._enum_union(schema["oneOf"], document)
                fail(f"matches {matches} oneOf branches, expected exactly one"
                     + (f" (allowed values: {_listed(options, 32)})" if options else ""))
        if "not" in schema and not self._branch_errors(value, schema["not"], document):
            fail("matches a forbidden schema")
        if "if" in schema:
            branch = "then" if not self._branch_errors(value, schema["if"], document) else "else"
            if branch in schema:
                self._check(value, schema[branch], document, where, found, limit)

    def _enum_union(self, branches: Sequence[Mapping[str, Any]], document: Mapping[str, Any]) -> list[Any] | None:
        """The accepted values when every branch is a closed set (directly or through ``$ref``), else None."""
        union: list[Any] = []
        for branch in branches:
            node, root = branch, document
            while "$ref" in node and "enum" not in node:
                node, root = self._resolve(node["$ref"], root)
            if "enum" not in node:
                return None
            union.extend(item for item in node["enum"] if item not in union)
        return union

    def _branch_errors(self, value: Any, schema: Mapping[str, Any], document: Mapping[str, Any]) -> list[str]:
        found: list[str] = []
        self._check(value, schema, document, "$", found, 1)
        return found


def _is_type(value: Any, kind: str) -> bool:
    if kind == "null":
        return value is None
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    expected = _TYPES.get(kind)
    if expected is None:
        raise ValueError(f"unsupported schema type: {kind}")
    return isinstance(value, expected)


def _equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return left == right


@lru_cache(maxsize=8)
def schema_set(repository_root: str) -> SchemaSet:
    return SchemaSet(Path(repository_root) / SCHEMA_DIRECTORY)
