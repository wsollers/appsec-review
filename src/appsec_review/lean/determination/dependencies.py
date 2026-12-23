"""What each derived record depends on, and how recorded dependencies compare with current ones."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Fields
from .claims import Claim
from .component import ComponentContract
from .identity import Dependency, Tool
from .inventory import CallGraph
from .model import FunctionCorrespondence, ModelManifest, assumption_index
from .proposition import FrozenProposition, used_assumptions
from .result import RunUse
from .statement_check import StatementCheck, has_known_caller, input_limits_sha256
from .tracing import functions_at, may_be_generated
from .vocabulary import CheckSubject, DependencyChangeKind, DependencyKind

K = DependencyKind
NO_KNOWN_CALLER = canonical_json_sha256("no known caller")


@dataclass(frozen=True, slots=True)
class DependencyChange:
    kind: DependencyKind
    subject: str
    change: DependencyChangeKind
    previous_sha256: str | None
    current_sha256: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> DependencyChange:
        read = Fields(raw, where)
        result = cls(read.enum("kind", DependencyKind), read.text("subject", 5000),
                     read.enum("change", DependencyChangeKind), read.optional("previous_sha256", read.sha256),
                     read.optional("current_sha256", read.sha256))
        read.done()
        return result


def compare_dependencies(recorded: tuple[Dependency, ...],
                         current: tuple[Dependency, ...]) -> tuple[DependencyChange, ...]:
    """Every difference, treating a digest that could not be measured as a difference."""
    before, after = {row.key: row for row in recorded}, {row.key: row for row in current}
    changes = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        row = new or old
        assert row is not None
        old_sha, new_sha = old.sha256 if old else None, new.sha256 if new else None
        if old is None:
            change = DependencyChangeKind.ADDED
        elif new is None:
            change = DependencyChangeKind.REMOVED
        elif old_sha is None or new_sha is None:
            change = DependencyChangeKind.UNKNOWN
        elif old_sha != new_sha:
            change = DependencyChangeKind.CHANGED
        else:
            continue
        changes.append(DependencyChange(row.kind, row.subject, change, old_sha, new_sha))
    return tuple(changes)


@dataclass(frozen=True, slots=True)
class DecisionState:
    """Everything current in one round that a decision can rest on.

    ``checks`` holds the standing answers from ``index_checks``. A missing one counts as not yes.
    """

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph
    correspondences: Mapping[str, FunctionCorrespondence]
    checker: Tool
    settings_sha256: str
    native_environment_sha256: str
    checks: Mapping[str, StatementCheck] = field(default_factory=dict)

    def check(self, subject: CheckSubject, sha256: str | None) -> StatementCheck | None:
        """The standing answer about exactly this content, if there is one."""
        found = self.checks.get(sha256) if sha256 is not None else None
        return found if found and (found.subject, found.subject_sha256) == (subject, sha256) else None


def _tool(kind: DependencyKind, tool: Tool) -> Dependency:
    return Dependency(kind, tool.name, tool.sha256)


def _sorted(rows: list[Dependency]) -> tuple[Dependency, ...]:
    return tuple(sorted(rows, key=lambda row: row.key))


def model_dependencies(key: str, assumption_ids: tuple[str, ...], contract: ComponentContract, graph: CallGraph,
                       translator: Tool, support_library: Tool) -> tuple[Dependency, ...]:
    """For a generated function. Only contract assumptions appear; generated ones follow the translator."""
    rows = [graph.dependency(K.FUNCTION_CLOSURE, key), _tool(K.TRANSLATOR, translator),
            _tool(K.SUPPORT_LIBRARY, support_library)]
    for item in assumption_ids:
        found = contract.assumption(item)
        if found is not None:
            rows.append(Dependency(K.ASSUMPTION_TEXT, item, found.text_sha256))
    return _sorted(rows)


def correspondence_dependencies(function_id: str, state: DecisionState) -> tuple[Dependency, ...]:
    row = state.manifest.function(function_id)
    if row is None:
        raise ValueError(f"{function_id} is not in the manifest")
    return _sorted([
        state.graph.dependency(K.FUNCTION_CLOSURE, row.key), Dependency(K.MODEL, function_id, row.model_sha256),
        _tool(K.LEAN_TOOLCHAIN, state.manifest.lean_toolchain),
        Dependency(K.ENVIRONMENT, "native-harness", state.native_environment_sha256),
    ])


def _code(function_id: str, manifest: ModelManifest, graph: CallGraph) -> Dependency:
    row = manifest.function(function_id)
    return (Dependency(K.FUNCTION_CLOSURE, function_id, None) if row is None
            else graph.dependency(K.FUNCTION_CLOSURE, row.key))


def proposition_dependencies(claim: Claim, function_id: str, contract: ComponentContract,
                             manifest: ModelManifest, graph: CallGraph) -> tuple[Dependency, ...]:
    scoped, known = contract.function(function_id), assumption_index(contract, manifest)
    rows = [Dependency(K.CLAIM, "claim", claim.content_sha256),
            Dependency(K.CONTRACT_FUNCTION, function_id, scoped.content_sha256 if scoped else None),
            _code(function_id, manifest, graph)]
    rows.extend(Dependency(K.ASSUMPTION_TEXT, item, known[item].text_sha256 if item in known else None)
                for item in used_assumptions(function_id, contract, manifest))
    rows.extend(Dependency(K.MODEL, row.function_id, row.model_sha256) for row in manifest.closure(function_id))
    return _sorted(rows)


def evidence_dependencies(proposition: FrozenProposition, state: DecisionState) -> tuple[Dependency, ...]:
    """For a proof or counterexample. A new claim that freezes to the same statement can reuse it."""
    rows = [Dependency(K.STATEMENT, "statement", proposition.statement_sha256),
            _tool(K.LEAN_TOOLCHAIN, state.manifest.lean_toolchain), _tool(K.CHECKER, state.checker)]
    for item in proposition.model_functions:
        found = state.manifest.function(item)
        rows.append(Dependency(K.MODEL, item, found.model_sha256 if found else None))
    return _sorted(rows)


def _claimed_code(claim: Claim, manifest: ModelManifest, graph: CallGraph) -> Dependency:
    """Which compiled functions are at the claim's places and which of them are modeled, without line numbers."""
    modeled = {row.key for row in manifest.functions if row.modeled}
    return Dependency(K.CLAIMED_CODE, "claim", canonical_json_sha256([
        {"functions": [[key, key in modeled] for key in sorted(functions_at(place, graph))],
         "generated": may_be_generated(place, graph)} for place in claim.locations]))


def _run_dependencies(used: RunUse, function_id: str, state: DecisionState) -> list[Dependency]:
    """What a native run adds: who can reach the function it started at, and with what."""
    manifest, graph = state.manifest, state.graph

    def callers(item: str) -> Dependency:
        row = manifest.function(item)
        return (graph.dependency(K.TRANSITIVE_CALLERS, row.key) if row and row.key in graph.rows
                else Dependency(K.TRANSITIVE_CALLERS, item, None))

    rows = []
    if used.program:
        rows += [graph.dependency(K.PROGRAM, "program"), callers(function_id)]
    if used.entry is not None:
        scoped = state.contract.function(used.entry)
        found = state.check(CheckSubject.INPUT_LIMITS, input_limits_sha256(
            used.entry, state.contract, manifest, graph))
        known = has_known_caller(used.entry, state.contract, manifest, graph)
        rows += [Dependency(K.CONTRACT_FUNCTION, used.entry, scoped.content_sha256 if scoped else None),
                 _code(used.entry, manifest, graph), callers(used.entry),
                 Dependency(K.STATEMENT_CHECK, f"input_limits:{used.entry}",
                            NO_KNOWN_CALLER if not known else found.identity_sha256 if found else None)]
    return rows


def decision_dependencies(claim: Claim, proposition: FrozenProposition, state: DecisionState,
                          used: RunUse = RunUse()) -> tuple[Dependency, ...]:
    """Everything a decision rests on. A carried decision needs all of it unchanged.

    The translator is not listed. What an edit to it can change is here by itself: the models, which
    of the claimed functions have one, and the generated assumptions.
    """
    function_id = proposition.function_id
    modeled = state.manifest.function(function_id)
    rows = {row.key: row for row in (
        *proposition_dependencies(claim, function_id, state.contract, state.manifest, state.graph),
        *evidence_dependencies(proposition, state))} if modeled is not None else {}
    known = assumption_index(state.contract, state.manifest)
    texts = {item: known[item].content_sha256 if item in known and known[item].pinned else None
             for item in (*proposition.assumption_ids, *used.setup)}
    asked = {"statement": state.check(CheckSubject.LEAN_STATEMENT, proposition.reading_sha256),
             **{f"assumption:{item}": state.check(CheckSubject.ASSUMPTION, digest) for item, digest in texts.items()}}
    extra = [Dependency(K.ASSUMPTION, item, digest) for item, digest in texts.items()]
    extra.extend(Dependency(K.STATEMENT_CHECK, name, found.identity_sha256 if found else None)
                 for name, found in asked.items())
    extra.extend(Dependency(K.CORRESPONDENCE, item, record.identity_sha256 if (
        record := state.correspondences.get(item)) else None) for item in proposition.model_functions)
    extra.extend((
        _claimed_code(claim, state.manifest, state.graph),
        _tool(K.SUPPORT_LIBRARY, state.manifest.support_library),
        Dependency(K.SETTINGS, "search", state.settings_sha256), _code(function_id, state.manifest, state.graph),
        *_run_dependencies(used, function_id, state),
    ))
    rows.update({row.key: row for row in extra})
    return _sorted(list(rows.values()))
