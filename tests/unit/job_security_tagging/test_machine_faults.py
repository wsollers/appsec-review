"""A fault of the machine stops the tagging step, so that it runs again. It never becomes a file without tags."""
from collections.abc import Callable
import errno
import json
from typing import Any

import pytest

from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.jobs.job_security_tagging import model_pass, pii, privacy_declarations
from appsec_review.jobs.job_security_tagging.collation import collect_facets
from appsec_review.jobs.job_security_tagging.operations import collect_behavior_facts
from appsec_review.jobs.job_security_tagging.producers import collect_graph_facts, read_project_sources

from . import test_pii_flow, test_privacy_declarations
from .helpers import CannedIndexes, fact, msbuild, product, scope, taxonomy
from .test_collation import CLI_MAIN, LIMIT, MESSAGE_HANDLER, canned, settings
from .test_operations import call

FULL = OSError(errno.EMFILE, "too many open files")
CONTENT = [FileNotFoundError(errno.ENOENT, "no such file"), PermissionError(errno.EACCES, "refused"),
           OSError(errno.ENAMETOOLONG, "name too long")]
RECEIVER = "src/Receiver.cpp"


def raising(error: Exception) -> Callable[..., Any]:
    def fails(*_args: Any, **_options: Any) -> Any:
        raise error
    return fails


def facet_gaps(error: Exception, *declared: DeclaredEntryPoint) -> list[str]:
    """With a declared function the ordinary read is left out, so that only the read for that function fails."""
    vocabulary, rules, _ = taxonomy()
    indexes = canned((RECEIVER, MESSAGE_HANDLER, "C++") if declared else ("c/x.c", CLI_MAIN, "C"))
    indexes.data = error
    bounds = settings(max_source_bytes_per_file=1) if declared else settings()
    return collect_facets(indexes, scope(), vocabulary, rules, bounds, [], LIMIT, declared)[1]


def excerpt_gaps(error: Exception) -> list[str]:
    indexes = canned(("c/x.c", CLI_MAIN, "C"))
    [(identity, [row])] = indexes.groups
    indexes.data, gaps = error, []
    model_pass._excerpts(["c/x.c"], {}, {"c/x.c": (row, identity)}, indexes, settings(), gaps, "component:app")
    return gaps


def behaviour_gaps(error: Exception) -> list[str]:
    vocabulary, rules, _ = taxonomy()
    row, _data = call("free", "stdlib.h", language="C")
    return collect_behavior_facts(CannedIndexes([row], data=error), scope(), vocabulary, rules, 32)[1]


def graph_gaps(error: Exception, **location: Any) -> list[str]:
    vocabulary, rules, _ = taxonomy()
    row = fact()
    row.location.update(location)
    return collect_graph_facts(CannedIndexes([row], data=error), scope(), vocabulary, rules, 20)[1]


def project_gaps(error: Exception) -> list[str]:
    indexes, projects, *_ = product({"app/app.vcxproj": msbuild("main.cpp"), "app/main.cpp": "int main() {}\n"},
                                    {"component:app": "app/app.vcxproj"})
    indexes.data = error
    return read_project_sources(indexes, projects, 20)[1]


PLACES: dict[str, tuple[Callable[[Exception], list[str]], str]] = {
    "file": (facet_gaps, "collation:source_unread:c/x.c"),
    "listed function": (lambda error: facet_gaps(error, DeclaredEntryPoint(RECEIVER, "Receiver::HandleMessage", "message")),
                        "the source could not be read"),
    "listed family": (lambda error: facet_gaps(error, DeclaredEntryPoint("src/*.cpp", "*::HandleMessage")),
                      "collation:declared_entry_point_source_unread"),
    "excerpt for the model": (excerpt_gaps, "collation:model_pass_source_unread"),
    "operation": (behaviour_gaps, "behavior:unresolved_site"),
    "graph fact": (graph_gaps, "source_unresolved"),
    "graph fact with lines only": (lambda error: graph_gaps(error, start_byte=None, end_byte=None), "source_unresolved"),
    "project file": (project_gaps, "app/app.vcxproj"),
}


@pytest.mark.parametrize("place", PLACES)
def test_a_file_that_could_not_be_opened_is_a_fault_and_an_odd_file_a_named_gap(place):
    look, named = PLACES[place]
    with pytest.raises(OSError) as raised:
        look(FULL)
    assert raised.value is FULL
    for error in CONTENT:
        assert any(named in gap for gap in look(error)), look(error)


def test_a_flow_is_not_called_unverified_through_a_fault(monkeypatch):
    rows = test_pii_flow.graph()
    monkeypatch.setattr(pii, "_value_binding", raising(FULL))
    with pytest.raises(OSError, match="too many open files"):
        test_pii_flow.collect(*rows)
    monkeypatch.setattr(pii, "_value_binding", raising(CONTENT[0]))
    assert any("value_source_unavailable" in gap for gap in test_pii_flow.collect(*rows)[2])


def test_a_document_is_not_called_unavailable_through_a_fault(tmp_path, monkeypatch):
    document = {"openapi": "3.0.3", "paths": {"/a": test_privacy_declarations.post({"image/jpeg": {"schema": {"type": "string"}}})}}
    indexes = test_privacy_declarations.indexed(tmp_path, json.dumps(document).encode())
    monkeypatch.setattr(privacy_declarations, "read_source_bytes", raising(FULL))
    with pytest.raises(OSError, match="too many open files"):
        test_privacy_declarations.collect(indexes)
    monkeypatch.setattr(privacy_declarations, "read_source_bytes", raising(CONTENT[0]))
    assert "privacy-declaration:source_unavailable" in test_privacy_declarations.collect(indexes)[1]
