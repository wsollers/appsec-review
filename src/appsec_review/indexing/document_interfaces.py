"""Bounded declaration parsing; specifications are data, never implementation proof."""

from __future__ import annotations

from bisect import bisect_right
import json
import math
import re
from typing import Any
from urllib.parse import unquote

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode


class DocumentParseError(ValueError):
    """An unsupported, malformed, or bounded specification leaves an explicit gap."""


def _mapping(node: Node | None) -> dict[str, tuple[ScalarNode, Node]]:
    if node is None:
        return {}
    if not isinstance(node, MappingNode):
        raise DocumentParseError("expected a specification mapping")
    result = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.value in result:
            raise DocumentParseError("non-scalar or duplicate specification key")
        result[key.value] = (key, value)
    return result


def _child(node: Node | None, key: str) -> Node | None:
    value = _mapping(node).get(key)
    return value[1] if value is not None else None


def _scalar(node: Node | None) -> str:
    if node is None:
        return ""
    if not isinstance(node, ScalarNode):
        raise DocumentParseError("expected a specification scalar")
    return node.value


def _compose(text: str, max_depth: int, max_nodes: int) -> Node | None:
    depth = count = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            count += 1
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                raise DocumentParseError("YAML anchors and aliases are not supported")
            if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
            if depth > max_depth or count > max_nodes:
                raise DocumentParseError("specification parsing bound reached")
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        raise DocumentParseError(f"invalid YAML/JSON: {type(exc).__name__}") from exc
    pending = [root]
    while pending:
        node = pending.pop()
        if isinstance(node, MappingNode):
            pending.extend(value for _, value in _mapping(node).values())
        elif isinstance(node, SequenceNode):
            pending.extend(node.value)
        elif node is not None and not isinstance(node, ScalarNode):
            raise DocumentParseError("unsupported specification node")
        if node is not None and node.tag not in {
            "tag:yaml.org,2002:map", "tag:yaml.org,2002:seq", "tag:yaml.org,2002:str",
            "tag:yaml.org,2002:bool", "tag:yaml.org,2002:int", "tag:yaml.org,2002:float",
            "tag:yaml.org,2002:null", "tag:yaml.org,2002:timestamp",
        }:
            raise DocumentParseError("custom YAML tags are not supported")
    return root


def _span(key: Node, value: Node) -> tuple[int, int]:
    start = key.start_mark.line + 1
    mark = value.end_mark
    buffer = mark.buffer or ""
    line_start = buffer.rfind("\n", 0, mark.pointer) + 1
    end = mark.line + bool(buffer[line_start:mark.pointer].strip())
    return start, max(start, end)


def json_document(text: str, *, max_depth: int, max_nodes: int
                  ) -> tuple[Any, dict[tuple[str | int, ...], tuple[int, int]]]:
    """Decode JSON values and member locations together, enforcing budgets before descent."""
    def invalid_constant(value: str) -> None:
        raise DocumentParseError(f"invalid JSON constant: {value}")

    decoder = json.JSONDecoder(parse_constant=invalid_constant)
    line_starts = [0, *(match.end() for match in re.finditer(r"\r\n|\r|\n", text))]
    spans: dict[tuple[str | int, ...], tuple[int, int]] = {}
    count = 0

    def whitespace(offset: int) -> int:
        while offset < len(text) and text[offset] in " \t\r\n":
            offset += 1
        return offset

    def budget(depth: int) -> None:
        nonlocal count
        count += 1
        if depth > max_depth or count > max_nodes:
            raise DocumentParseError("specification parsing bound reached")

    def require(offset: int, token: str) -> None:
        if offset >= len(text) or text[offset] != token:
            raise DocumentParseError(f"invalid JSON: expected {token!r}")

    def scalar(offset: int) -> tuple[Any, int]:
        value, end = decoder.raw_decode(text, offset)
        if isinstance(value, str) and re.search(r"[\ud800-\udfff]", value):
            raise DocumentParseError("invalid JSON Unicode: unpaired surrogate")
        if isinstance(value, float) and not math.isfinite(value):
            raise DocumentParseError("JSON number exceeds finite scalar range")
        return value, end

    def visit(offset: int, path: tuple[str | int, ...], depth: int) -> tuple[Any, int]:
        budget(depth)
        offset = whitespace(offset)
        if offset >= len(text):
            raise DocumentParseError("invalid JSON: missing value")
        opening = text[offset]
        if opening not in "{[":
            return scalar(offset)
        closing = "}" if opening == "{" else "]"
        result = {} if opening == "{" else []
        offset = whitespace(offset + 1)
        if offset < len(text) and text[offset] == closing:
            return result, offset + 1
        while True:
            key_start = offset
            if opening == "{":
                budget(depth)
                require(offset, '"')
                key, offset = scalar(offset)
                member_path = (*path, key)
                if key in result:
                    raise DocumentParseError("duplicate JSON member has ambiguous source location")
                offset = whitespace(offset)
                require(offset, ":")
                offset += 1
            else:
                member_path = (*path, len(result))
            value, end = visit(offset, member_path, depth + 1)
            if opening == "{":
                result[key] = value
                spans[member_path] = (bisect_right(line_starts, key_start),
                                      bisect_right(line_starts, end - 1))
            else:
                result.append(value)
            offset = whitespace(end)
            if offset < len(text) and text[offset] == closing:
                return result, offset + 1
            require(offset, ",")
            offset = whitespace(offset + 1)

    try:
        document, end = visit(0, (), 0)
        if whitespace(end) != len(text):
            raise DocumentParseError("invalid JSON: trailing content")
    except DocumentParseError:
        raise
    except (ValueError, RecursionError) as exc:
        raise DocumentParseError("invalid JSON or scalar/nesting capacity exceeded") from exc
    return document, spans


def json_member_spans(text: str, *, max_depth: int, max_nodes: int
                      ) -> dict[tuple[str | int, ...], tuple[int, int]]:
    """Locate unambiguous JSON members using the same bounded decoder as their values."""
    _, spans = json_document(text, max_depth=max_depth, max_nodes=max_nodes)
    return spans


def _json_node(value: Any) -> Node:
    """Adapt already-bounded JSON values to the shared spec walker, without YAML decoding."""
    prefix = "tag:yaml.org,2002:"
    if isinstance(value, dict):
        return MappingNode(prefix + "map", [(_json_node(key), _json_node(member))
                                           for key, member in value.items()])
    if isinstance(value, list):
        return SequenceNode(prefix + "seq", [_json_node(member) for member in value])
    if isinstance(value, str):
        return ScalarNode(prefix + "str", value)
    kind = "null" if value is None else "bool" if isinstance(value, bool) else "int" if isinstance(value, int) else "float"
    return ScalarNode(prefix + kind, json.dumps(value))


def _operation(protocol: str, method: str, route: str, start: int, end: int,
               **fields: Any) -> dict[str, Any]:
    return {"protocol": protocol, "method": method, "route": route,
            "start_line": start, "end_line": end, **fields}


def _security(node: Node | None) -> tuple[str, list[str]]:
    if node is None:
        return "unspecified", []
    if not isinstance(node, SequenceNode):
        raise DocumentParseError("security requirements must be a sequence")
    alternatives = [_mapping(value) for value in node.value]
    names = sorted({name for value in alternatives for name in value})
    if not alternatives or not names:
        return "none", names
    return ("optional" if any(not value for value in alternatives) else "required"), names


_YAML_BOOL_TRUE = frozenset({"true", "yes", "on", "y"})
_YAML_BOOL_FALSE = frozenset({"false", "no", "off", "n"})
_SAFE_SCALAR_LOADER = yaml.SafeLoader("")


def _step_json_pointer(root: Node | None, ref: str) -> Node | None:
    if root is None:
        return None
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        return None
    current: Node = root
    for raw_token in ref[2:].split("/"):
        token = unquote(raw_token).replace("~1", "/").replace("~0", "~")
        if isinstance(current, MappingNode):
            entry = _mapping(current).get(token)
            if entry is None:
                return None
            current = entry[1]
        elif isinstance(current, SequenceNode):
            if not (token == "0" or (token.isdigit() and not token.startswith("0"))):
                return None
            index = int(token)
            if index >= len(current.value):
                return None
            current = current.value[index]
        else:
            return None
    return current


def _resolve_local_ref(root: Node | None, ref: str) -> Node | None:
    visited: set[str] = set()
    current_ref = ref
    while True:
        if current_ref in visited:
            return None
        visited.add(current_ref)
        target = _step_json_pointer(root, current_ref)
        if target is None:
            return None
        if isinstance(target, MappingNode):
            values = _mapping(target)
            if "$ref" in values:
                current_ref = _scalar(values["$ref"][1])
                continue
        return target


def _scalar_python_value(node: ScalarNode, *, json_format: bool) -> Any:
    tag = node.tag
    raw = node.value
    if tag == "tag:yaml.org,2002:null":
        return None
    if tag == "tag:yaml.org,2002:bool":
        lowered = raw.lower()
        if lowered in _YAML_BOOL_TRUE:
            return True
        if lowered in _YAML_BOOL_FALSE:
            return False
        raise DocumentParseError(f"unsupported boolean scalar: {raw!r}")
    if tag == "tag:yaml.org,2002:int":
        if json_format:
            return int(raw)
        return _SAFE_SCALAR_LOADER.construct_yaml_int(node)
    if tag == "tag:yaml.org,2002:float":
        val = float(raw) if json_format else float(_SAFE_SCALAR_LOADER.construct_yaml_float(node))
        if not math.isfinite(val):
            raise DocumentParseError("specification number exceeds finite scalar range")
        return val
    return raw


def _materialize_node(
    node: Node,
    root: Node | None,
    *,
    json_format: bool,
    max_depth: int,
    max_nodes: int,
    budget: list[int],
    depth: int = 0,
    active_ids: frozenset[int] = frozenset(),
) -> Any:
    budget[0] += 1
    if depth > max_depth or budget[0] > max_nodes:
        raise DocumentParseError("specification parsing bound reached")
    if isinstance(node, ScalarNode):
        return _scalar_python_value(node, json_format=json_format)
    if isinstance(node, SequenceNode):
        return [
            _materialize_node(
                item, root, json_format=json_format, max_depth=max_depth,
                max_nodes=max_nodes, budget=budget, depth=depth + 1, active_ids=active_ids,
            )
            for item in node.value
        ]
    if isinstance(node, MappingNode):
        values = _mapping(node)
        if "$ref" in values:
            ref_str = _scalar(values["$ref"][1])
            target = _resolve_local_ref(root, ref_str)
            if target is not None:
                if id(target) in active_ids:
                    return {"$ref": ref_str}
                resolved = _materialize_node(
                    target, root, json_format=json_format, max_depth=max_depth,
                    max_nodes=max_nodes, budget=budget, depth=depth + 1,
                    active_ids=active_ids | {id(target)},
                )
                if len(values) == 1 or not isinstance(resolved, dict):
                    return resolved
                siblings = {
                    k: _materialize_node(
                        v, root, json_format=json_format, max_depth=max_depth,
                        max_nodes=max_nodes, budget=budget, depth=depth + 1, active_ids=active_ids,
                    )
                    for k, (_, v) in values.items()
                    if k != "$ref"
                }
                return {**resolved, **siblings}
        return {
            k: _materialize_node(
                v, root, json_format=json_format, max_depth=max_depth,
                max_nodes=max_nodes, budget=budget, depth=depth + 1, active_ids=active_ids,
            )
            for k, (_, v) in values.items()
        }
    raise DocumentParseError("unsupported specification node")


def structured_operations(text: str, kind: str, *, max_depth: int, max_nodes: int,
                          json_format: bool = False,
                          ) -> tuple[list[dict[str, Any]], list[str]]:
    document = None
    if json_format:
        document, spans = json_document(text, max_depth=max_depth, max_nodes=max_nodes)
        try:
            root = _json_node(document)
        except RecursionError as exc:
            raise DocumentParseError("JSON nesting capacity exceeded") from exc
    else:
        root = _compose(text, max_depth, max_nodes)

    def span(key: Node, value: Node, *locator: str) -> tuple[int, int]:
        if json_format:
            if locator in spans:
                return spans[locator]
            if locator[:2] in spans:
                return spans[locator[:2]]
            return (1, 1)
        return _span(key, value)

    top = _mapping(root)
    operations = []
    gaps = []
    # External or broken references are recorded explicitly; valid same-document JSON Pointers resolve locally.
    pending = [root]
    while pending:
        node = pending.pop()
        if isinstance(node, MappingNode):
            values = _mapping(node)
            if "$ref" in values:
                ref_target = _scalar(values["$ref"][1])
                if _resolve_local_ref(root, ref_target) is None:
                    gaps.append(f"unresolved specification reference: {ref_target[:200]}")
            pending.extend(value for _, value in values.values())
        elif isinstance(node, SequenceNode):
            pending.extend(node.value)
    if kind == "openapi":
        version = _scalar(_child(root, "openapi") or _child(root, "swagger"))
        if not (version.startswith("3.") or version == "2.0") or "paths" not in top:
            raise DocumentParseError("expected OpenAPI 3 or Swagger 2 paths")
        materialized_budget = [0]

        def extract_parameters(param_node: Node | None, scope_name: str) -> list[dict[str, Any]]:
            if param_node is None:
                return []
            if isinstance(param_node, MappingNode) and "$ref" in _mapping(param_node):
                resolved_seq = _resolve_local_ref(root, _scalar(_mapping(param_node)["$ref"][1]))
                if resolved_seq is not None:
                    param_node = resolved_seq
            if not isinstance(param_node, SequenceNode):
                raise DocumentParseError(f"{scope_name} parameters must be a sequence")
            extracted: list[dict[str, Any]] = []
            for item_node in param_node.value:
                item_val = _materialize_node(
                    item_node, root, json_format=json_format,
                    max_depth=max_depth, max_nodes=max_nodes, budget=materialized_budget,
                )
                if not isinstance(item_val, dict):
                    raise DocumentParseError("OpenAPI parameter must be a mapping")
                extracted.append(item_val)
            return extracted

        for route, (_, path) in _mapping(_child(root, "paths")).items():
            path_entries = _mapping(path)
            if "$ref" in path_entries:
                resolved_path = _resolve_local_ref(root, _scalar(path_entries["$ref"][1]))
                if resolved_path is not None:
                    path_entries = {
                        **_mapping(resolved_path),
                        **{k: v for k, v in path_entries.items() if k != "$ref"},
                    }
            path_parameters = extract_parameters(
                path_entries["parameters"][1] if "parameters" in path_entries else None,
                "path",
            )
            for method, (key, value) in path_entries.items():
                if method.lower() not in {"get", "put", "post", "delete", "options", "head", "patch", "trace"}:
                    continue
                fields = _mapping(value)
                if "$ref" in fields:
                    resolved_op = _resolve_local_ref(root, _scalar(fields["$ref"][1]))
                    if resolved_op is not None:
                        fields = {
                            **_mapping(resolved_op),
                            **{k: v for k, v in fields.items() if k != "$ref"},
                        }
                security = fields["security"][1] if "security" in fields else _child(root, "security")
                state, schemes = _security(security)
                op_parameters = extract_parameters(
                    fields["parameters"][1] if "parameters" in fields else None,
                    "operation",
                )
                op_param_keys = {
                    (param["name"], param["in"])
                    for param in op_parameters
                    if isinstance(param.get("name"), str) and isinstance(param.get("in"), str)
                }
                merged_parameters = [
                    param for param in path_parameters
                    if not (
                        isinstance(param.get("name"), str)
                        and isinstance(param.get("in"), str)
                        and (param["name"], param["in"]) in op_param_keys
                    )
                ] + op_parameters
                responses_node = fields["responses"][1] if "responses" in fields else None
                if isinstance(responses_node, MappingNode) and "$ref" in _mapping(responses_node):
                    resolved_resp = _resolve_local_ref(root, _scalar(_mapping(responses_node)["$ref"][1]))
                    if resolved_resp is not None:
                        responses_node = resolved_resp
                operations.append(_operation(
                    "http", method.upper(), route, *span(key, value, "paths", route, method),
                    operation_id=_scalar(fields["operationId"][1] if "operationId" in fields else None),
                    responses=sorted(_mapping(responses_node)),
                    request_body="requestBody" in fields, security_state=state,
                    security_schemes=schemes,
                    parameters=merged_parameters,
                ))
    else:
        version = _scalar(_child(root, "asyncapi"))
        if not version.startswith(("2.", "3.")):
            raise DocumentParseError("expected AsyncAPI 2 or 3")
        channels = _mapping(_child(root, "channels"))
        if version.startswith("2."):
            for route, (_, channel) in channels.items():
                for action, (key, value) in _mapping(channel).items():
                    if action in {"publish", "subscribe"}:
                        operations.append(_operation(
                            "async", action.upper(), route, *span(key, value, "channels", route, action)))
        else:
            for name, (key, value) in _mapping(_child(root, "operations")).items():
                reference = _scalar(_child(_child(value, "channel"), "$ref"))
                channel_name = reference.removeprefix("#/channels/").replace("~1", "/").replace("~0", "~")
                action = _scalar(_child(value, "action"))
                if not reference.startswith("#/channels/") or channel_name not in channels:
                    gaps.append(f"unresolved AsyncAPI channel for {name}")
                    continue
                if action not in {"send", "receive"}:
                    raise DocumentParseError("invalid AsyncAPI action")
                route = _scalar(_child(channels[channel_name][1], "address"))
                if not route:
                    gaps.append(f"missing AsyncAPI channel address for {name}")
                    continue
                operations.append(_operation("async", action.upper(), route, *span(key, value, "operations", name),
                                             operation_id=name))
    return operations, sorted(set(gaps))


_TOKEN = re.compile(
    r'"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|'
    r"/\*[\s\S]*?\*/|//[^\r\n]*|\#[^\r\n]*|"
    r"[A-Za-z_][A-Za-z_0-9.]*|\s+|.", re.DOTALL,
)


def _tokens(text: str, max_nodes: int) -> list[tuple[str, int]]:
    result = []
    line = 1
    for match in _TOKEN.finditer(text):
        value = match.group()
        if value == '"' or value == "/" and text.startswith("/*", match.start()):
            raise DocumentParseError("unterminated interface string or comment")
        if not (value.isspace() or value.startswith(('"', "/*", "//", "#"))):
            result.append((value, line))
            if len(result) > max_nodes:
                raise DocumentParseError("interface token bound reached")
        line += value.count("\n")
    return result


def _message_type(values: list[str]) -> tuple[bool, str]:
    streaming = bool(values and values[0] == "stream")
    name = values[1:] if streaming else values
    if len(name) == 2 and name[0] == ".":
        name = ["".join(name)]
    if len(name) != 1 or not re.fullmatch(r"\.?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", name[0]):
        raise DocumentParseError("malformed RPC message type")
    return streaming, name[0]


def idl_operations(text: str, kind: str, *, max_depth: int, max_nodes: int
                   ) -> tuple[list[dict[str, Any]], list[str]]:
    tokens = _tokens(text, max_nodes)
    values = [value for value, _ in tokens]
    matching = {}
    stack = []
    for index, value in enumerate(values):
        if value in {"{", "(", "["}:
            stack.append((value, index))
            if len(stack) > max_depth:
                raise DocumentParseError("interface nesting bound reached")
        elif value in {"}", ")", "]"}:
            if not stack or stack[-1][0] != {"}": "{", ")": "(", "]": "["}[value]:
                raise DocumentParseError("unbalanced interface declaration")
            _, start = stack.pop()
            matching[start] = index
    if stack:
        raise DocumentParseError("unterminated interface declaration")
    roots = {"Query": "QUERY", "Mutation": "MUTATION", "Subscription": "SUBSCRIPTION"}
    if kind == "graphql":
        for index in range(len(values) - 2):
            if values[index:index + 2] == ["schema", "@"]:
                raise DocumentParseError("GraphQL schema directives are not supported")
            if values[index:index + 2] == ["schema", "{"]:
                roots = {}
                for cursor in range(index + 2, matching[index + 1] - 2):
                    if values[cursor] in {"query", "mutation", "subscription"} and values[cursor + 1] == ":":
                        roots[values[cursor + 2]] = values[cursor].upper()
    package = ""
    operations = []
    cursor = 0
    while cursor < len(values):
        if values[cursor] in {"{", "(", "["}:
            cursor = matching[cursor] + 1
            continue
        if kind == "protobuf" and values[cursor] == "package" and cursor + 1 < len(values):
            package = values[cursor + 1]
        declaration = "service" if kind == "protobuf" else "type"
        if values[cursor] != declaration or cursor + 2 >= len(values):
            cursor += 1
            continue
        name = values[cursor + 1]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
            raise DocumentParseError("invalid interface name")
        start = cursor + 2
        if kind == "protobuf" and values[start] != "{":
            raise DocumentParseError("missing service body")
        while start < len(values) and values[start] != "{":
            start += 1
        if start == len(values):
            raise DocumentParseError("missing interface body")
        end = matching[start]
        if kind == "graphql" and name not in roots:
            cursor = end + 1
            continue
        position = start + 1
        while position < end:
            first = position
            if kind == "protobuf":
                if values[position] != "rpc":
                    position = matching.get(position, position) + 1
                    continue
                header_end = position + 2
                if header_end not in matching or values[header_end] != "(":
                    raise DocumentParseError("malformed RPC request")
                request_end = matching[header_end]
                response_start = request_end + 2
                if (request_end + 1 >= end or values[request_end + 1] != "returns"
                        or response_start not in matching or values[response_start] != "("):
                    raise DocumentParseError("malformed RPC response")
                response_end = matching[response_start]
                request = values[header_end + 1:request_end]
                response = values[response_start + 1:response_end]
                client_streaming, request_type = _message_type(request)
                server_streaming, response_type = _message_type(response)
                position = response_end + 1
                if position >= end or values[position] not in {"{", ";"}:
                    raise DocumentParseError("unterminated RPC")
                position = matching.get(position, position) + 1
                operations.append(_operation(
                    "grpc", "RPC", f"/{package + '.' if package else ''}{name}/{values[first + 1]}",
                    tokens[first][1], tokens[position - 1][1],
                    request_type=request_type, response_type=response_type,
                    client_streaming=client_streaming, server_streaming=server_streaming,
                ))
            else:
                field = values[position]
                if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", field):
                    raise DocumentParseError("invalid GraphQL field name")
                position += 1
                if position < end and values[position] == "(":
                    position = matching[position] + 1
                if position >= end or values[position] != ":":
                    raise DocumentParseError("malformed GraphQL field")
                position += 1
                if position >= end:
                    raise DocumentParseError("missing GraphQL return type")
                position = matching.get(position, position) + 1
                if position < end and values[position] == "!":
                    position += 1
                while position < end and values[position] == "@":
                    position += 2
                    if position < end and values[position] == "(":
                        position = matching[position] + 1
                operations.append(_operation("graphql", roots[name], f"{name}.{field}",
                                             tokens[first][1], tokens[position - 1][1]))
        cursor = end + 1
    gaps = [] if operations else ["no supported interface operation"]
    return operations, gaps
