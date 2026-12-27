"""The format of the private list of entry points, and what an entry matches."""
from __future__ import annotations

import pytest

from appsec_review.config.declared_entry_points import parse_declared_entry_points

ENTRY = {"function": "Receiver::HandleMessage", "path": "src/Receiver.cpp"}


@pytest.mark.parametrize("change", [
    {"function": "Receiver::HandleMessage(int)"}, {"path": "/src/Receiver.cpp"}, {"path": "src/../Receiver.cpp"},
    {"path": "src\\Receiver.cpp"}, {"parameter": "a b"}, {"note": "x"},
    {"function": "*::*"}, {"function": "Receiver::**Message"}, {"function": "Receiver::(On|Handle).*"},
    {"path": "src/a**b/Receiver.cpp"}, {"path": "*/" * 9 + "Receiver.cpp"},
    {"parameter": -2}, {"parameter": True}, {"parameter": -1.0},
    {"parameter_type": "int, Message&"}, {"parameter_type": "const &"}, {"parameter_type": "std::vector<Message"},
    {"sender": "everyone"}, {"certain": "no"},
], ids=["signature", "absolute", "parent", "backslash", "parameter", "unknown",
        "only-wildcards", "double-wildcard", "regular-expression", "double-wildcard-in-folder", "too-many-wildcards",
        "other-number", "boolean-parameter", "decimal", "two-types", "no-type", "open-bracket", "sender", "certain"])
def test_a_malformed_entry_is_refused(change) -> None:
    with pytest.raises(ValueError, match="declared_entry_points"):
        parse_declared_entry_points({"entries": [{**ENTRY, **change}]})


def test_fields_that_say_nothing_new_leave_the_identity_of_an_entry_alone() -> None:
    plain = parse_declared_entry_points({"entries": [ENTRY]})
    assert plain.view() == {"entries": [ENTRY]}
    assert parse_declared_entry_points({"entries": [{**ENTRY, "sender": "unknown", "certain": True}]}) == plain
    full = {**ENTRY, "parameter": -1, "parameter_type": "const Message&", "sender": "logged_in_user", "certain": False}
    assert parse_declared_entry_points({"entries": [full]}).view() == {"entries": [full]}
    with pytest.raises(ValueError, match="repeats"):
        parse_declared_entry_points({"entries": [ENTRY, {**ENTRY, "sender": "local_user"}]})


@pytest.mark.parametrize(("wanted", "parameters", "matches"), [
    ("const Message&", "int kind, net::Message const & message", True), ("const Message&", "Message& message", False),
    ("Message&", "Message&& message", False), ("Message", "const std::vector<Message>& all", True),
    ("Message", "Message::Kind kind", False), ("Message", "/* Message */ int kind", False),
    ("Map<int, Message>", "Map<int, Message> all = Map<int, Message>()", True), ("Message", "", False),
], ids=["scope", "const", "reference", "inside-a-template", "nested-type", "comment", "comma", "none"])
def test_a_parameter_type_tells_overloads_apart(wanted, parameters, matches) -> None:
    [entry] = parse_declared_entry_points({"entries": [{**ENTRY, "parameter_type": wanted}]}).entries
    assert entry.matches_parameters(parameters) is matches
