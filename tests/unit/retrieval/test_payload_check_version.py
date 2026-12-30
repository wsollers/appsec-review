"""A receipt for a shard check counts as long as the check stays the same. Here is what "the check" is."""

from __future__ import annotations

import ast
from collections.abc import Mapping
import hashlib
import importlib
import inspect
import json
import re
import textwrap
from types import FunctionType, ModuleType
from typing import Any, Iterator

from appsec_review.retrieval import index

# Everything that decides whether a shard is accepted and what is kept of it.
CHECK = ("_checked_payload", "_validate_payload_database", "_selected_custody_rows", "_described_custody",
         "_restored_relations", "_restored_custody")

# If this test fails, the code or a constant of the check changed. Ask whether any shard could now be accepted,
# refused or described in another way than before. If it could, raise PAYLOAD_CHECK_VERSION in
# retrieval/index.py: receipts of the earlier check then no longer count. In both cases put the new hash here.
PINNED = (2, "a87782fbc61495a9de527ec2cd354eb9bd07bfb5079a7b145ba019e23ac30f57")


def _plain(value: Any) -> Any:
    """Data by its content; anything else only by its type."""
    if value is None or isinstance(value, (bool, int, float, str, bytes)):
        return repr(value)
    if isinstance(value, re.Pattern):
        return ["pattern", value.pattern, value.flags]
    if isinstance(value, Mapping):
        return ["mapping", sorted([_plain(key), _plain(item)] for key, item in value.items())]
    if isinstance(value, (set, frozenset)):
        return ["set", sorted(map(json.dumps, map(_plain, value)))]
    if isinstance(value, (list, tuple)):
        return ["sequence", [_plain(item) for item in value]]
    return ["object", type(value).__qualname__]


def _used(tree: ast.AST, scope: Mapping[str, Any]) -> Iterator[tuple[str, Any]]:
    """Every name of the module, or of a module of ours, that this code uses. Annotations decide nothing."""
    scope = dict(scope)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("appsec_review"):
            module = importlib.import_module(node.module)
            for name in node.names:
                scope[name.asname or name.name] = getattr(module, name.name)
    pending = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Name) and node.id in scope:
            yield node.id, scope[node.id]
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            owner = scope.get(node.value.id)
            if isinstance(owner, ModuleType) and owner.__name__.startswith("appsec_review"):
                yield f"{owner.__name__}.{node.attr}", getattr(owner, node.attr)
                continue
        for field, child in ast.iter_fields(node):
            if field not in {"annotation", "returns"}:
                pending.extend(item for item in (child if isinstance(child, list) else [child])
                               if isinstance(item, ast.AST))


def check_parts(roots: tuple[str, ...] = CHECK) -> dict[str, Any]:
    """The source of each function and class the check runs, and the value of each constant it reads."""
    parts: dict[str, Any] = {}
    pending = [getattr(index, name) for name in roots]
    while pending:
        code = inspect.unwrap(pending.pop())
        name = f"{code.__module__}.{code.__qualname__}"
        if name in parts:
            continue
        parts[name] = source = textwrap.dedent(inspect.getsource(code))
        for used, value in _used(ast.parse(source), vars(importlib.import_module(code.__module__))):
            value = inspect.unwrap(value) if callable(value) else value
            if not isinstance(value, (FunctionType, type)):
                if not isinstance(value, ModuleType):
                    parts[f"{code.__module__}:{used}"] = _plain(value)
            elif value.__module__.startswith("appsec_review"):
                pending.append(value)
    return parts


def digest(parts: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()


def test_the_payload_check_has_a_new_version_when_it_changes() -> None:
    parts = check_parts()
    # The walk still reaches the rules in other files.
    assert {"appsec_review.swift_policy.reject_swift_derived", "appsec_review.swift_policy:_SWIFT_LANGUAGE_KEYS",
            "appsec_review.retrieval.source_resolution.backing_reference", "appsec_review.retrieval.index:INDEX_SCHEMA",
            "appsec_review.retrieval.index._open_relations"} <= set(parts)
    assert (index.PAYLOAD_CHECK_VERSION, digest(parts)) == PINNED, "read the comment above PINNED"


def test_a_policy_value_or_a_version_makes_another_validator(monkeypatch) -> None:
    from appsec_review import swift_policy

    now = index._payload_validator()
    assert now in index._EARLIER_PAYLOAD_VALIDATORS
    with monkeypatch.context() as patch:
        patch.setattr(swift_policy, "_SWIFT_PATH_KEYS", swift_policy._SWIFT_PATH_KEYS | {"another"})
        assert index._payload_validator() not in {now, *index._EARLIER_PAYLOAD_VALIDATORS}
    monkeypatch.setattr(index, "PAYLOAD_CHECK_VERSION", index.PAYLOAD_CHECK_VERSION + 1)
    assert index._payload_validator() not in {now, *index._EARLIER_PAYLOAD_VALIDATORS}
