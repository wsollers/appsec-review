"""Evidence-qualified chains, independent challenges and deterministic weakest-link policy.

An accepted citation is not automatically continuity proof. Counted facts come from an explicitly
commissioned deterministic index producer satisfying the closed continuity fact contract below, or
from a configured deterministic derivation over accepted build facts (``native_continuity``,
policy ``attack-chain-continuity/2``). Source prose, seed edges and model stances never count.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, replace
from itertools import islice
import json
import re
from typing import Any, Callable, Container, Iterable, Iterator, Mapping, Sequence

from appsec_review.review.identity import sha256_hex
from appsec_review.review.independence import ActorRecord, model_distinct
from appsec_review.review.chain_composition.contracts import (
    AttackChainCompositionSettings, BoundaryCrossing, ChainStepFinding, SEVERITY_RANK, max_severity,
)
from appsec_review.review.models import (
    ChainStatus, ClaimState, ContinuityDimension as Dimension, ContinuityOutcome as Outcome, IntegrityError,
)
from appsec_review.retrieval.model import LogicalIdentity
from appsec_review.review.native_continuity import (
    BASIS as DERIVATION_BASIS, Derivation, REASONS_UNRESOLVED, SAME_NATIVE_EXECUTABLE,
)
from appsec_review.storage import canonical_json

CHAIN_SCHEMA = "appsec-review/attack-chain/1"
FACT_SCHEMA = "appsec-review/chain-continuity-fact/1"
POLICY = "attack-chain-continuity/2"
#: Evidence derived deterministically from accepted build facts carries this index prefix; it is never a
#: retrieval index, a challenger cannot cite or omit it, and both the composer and every challenge see it.
DERIVED_INDEX_PREFIX = "derived:"
_DERIVATION_KEYS = frozenset({"policy", "basis", "build_unit_id", "bound_files", "left", "right", "link"})
#: Predicate pairs that plausibly chain (left outcome feeds the right step): a leak defeats a mitigation of a
#: memory-safety defect; file or command control and authentication/authorization bypass feed anything.
CHAINING_PREDICATES: Mapping[str, frozenset[str] | None] = {
    "info_disclosure": frozenset({"memory_corruption", "use_after_free", "authn_bypass", "authz_bypass",
                                  "command_injection", "code_injection", "sql_injection", "deserialization"}),
    "out_of_bounds_read": frozenset({"memory_corruption", "use_after_free"}),
    "integer_error": frozenset({"memory_corruption", "out_of_bounds_read", "use_after_free"}),
    "path_traversal": None, "command_injection": None, "code_injection": None, "sql_injection": None,
    "ssrf": None, "authn_bypass": None, "authz_bypass": None, "insecure_configuration": None,
}
_SHA = re.compile(r"^[0-9a-f]{64}$")
_REL = re.compile(r"^rel:[0-9a-f]{64}$")
_KINDS = {
    Dimension.IDENTITY: frozenset({"SAME_AS", "FLOWS_TO"}),
    Dimension.PRIVILEGE: frozenset({"SUPPORTS", "FLOWS_TO"}),
    Dimension.TRUST_BOUNDARY: frozenset({"FLOWS_TO"}),
    Dimension.ARTIFACT_DEPLOYMENT: frozenset({"GENERATED_FROM", "COMPILES_TO", "LINKS_INTO", "OBSERVED_AT"}),
    Dimension.TEMPORAL: frozenset({"FLOWS_TO", "OBSERVED_AT"}),
}


def document(record: Any) -> dict[str, Any]:
    return json.loads(canonical_json(asdict(record)))


def _id(kind: str, body: Mapping[str, Any]) -> str:
    return f"{kind}-{sha256_hex({'kind': kind, 'version': 1, 'body': dict(body)})}"


def _texts(values: tuple[str, ...]) -> None:
    if (not isinstance(values, tuple) or len(values) > 256
            or any(not isinstance(value, str) or not 1 <= len(value) <= 2000 for value in values)
            or len(set(values)) != len(values)):
        raise ValueError("chain text lists must be unique, bounded strings")


def _actor_valid(actor: ActorRecord) -> None:
    if (not isinstance(actor, ActorRecord) or any(
            not isinstance(getattr(actor, key), str) or not 1 <= len(getattr(actor, key)) <= 200
            for key in ("actor_id", "provider", "model", "conversation_id"))
            or actor.prior_response_sha256 is not None and not _SHA.fullmatch(actor.prior_response_sha256)
            or actor.cache_key is not None and not isinstance(actor.cache_key, str)):
        raise ValueError("chain actors require bounded, explicit model and conversation identities")


@dataclass(frozen=True, slots=True)
class Artifact:
    path: str
    sha256: str

    def __post_init__(self) -> None:
        from appsec_review.retrieval.model import normalize_relative_path
        if normalize_relative_path(self.path) != self.path or not _SHA.fullmatch(self.sha256):
            raise ValueError("chain artifact must be a canonical run-relative path with a SHA-256")


@dataclass(frozen=True, slots=True)
class Component:
    claim_id: str
    adjudication_id: str
    state: ClaimState
    missing_predicates: tuple[str, ...] = ()
    requires_extra_verifier: bool = False

    def __post_init__(self) -> None:
        if self.state not in {ClaimState.SUPPORTED, ClaimState.CONFIRMED}:
            raise ValueError("chain components must be supported or confirmed")
        if (not re.fullmatch(r"claim-[0-9a-f]{64}", self.claim_id)
                or not re.fullmatch(r"adjudication-[0-9a-f]{64}", self.adjudication_id)):
            raise ValueError("chain component identities are required")
        if type(self.requires_extra_verifier) is not bool:
            raise ValueError("requires_extra_verifier must be a boolean")
        _texts(self.missing_predicates)
        if self.state is ClaimState.SUPPORTED and not self.missing_predicates:
            raise ValueError("supported chain components must name their missing confirmation")


@dataclass(frozen=True, slots=True)
class ContinuityEvidence:
    relation_id: str
    index: str
    shard_id: str
    shard_sha256: str
    content_sha256: str
    outcome: Outcome
    reason: str
    # Present only on evidence derived from accepted build facts: the bound rows the outcome rests on.
    derivation: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if (not _REL.fullmatch(self.relation_id) or not _SHA.fullmatch(self.shard_sha256)
                or not _SHA.fullmatch(self.content_sha256) or not self.index or not self.shard_id
                or not self.reason or len(self.reason) > 256):
            raise ValueError("invalid accepted continuity evidence identity")
        if not isinstance(self.outcome, Outcome):
            raise ValueError("unknown continuity evidence outcome")
        derived = self.index.startswith(DERIVED_INDEX_PREFIX)
        if derived != (self.derivation is not None):
            raise ValueError("derived continuity evidence carries its derivation; index evidence carries none")
        if self.derivation is not None:
            if (not isinstance(self.derivation, Mapping) or set(self.derivation) != _DERIVATION_KEYS
                    or self.derivation["policy"] != SAME_NATIVE_EXECUTABLE
                    or self.derivation["basis"] != DERIVATION_BASIS
                    or self.index != DERIVED_INDEX_PREFIX + SAME_NATIVE_EXECUTABLE
                    or self.outcome is Outcome.CONTRADICTED
                    or len(canonical_json(dict(self.derivation))) > 16384):
                raise ValueError("derived continuity evidence must be a bounded same_native_executable derivation")


@dataclass(frozen=True, slots=True)
class Obligation:
    dimension: Dimension
    evidence: tuple[ContinuityEvidence, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.dimension, Dimension) or not isinstance(self.evidence, tuple) or len(self.evidence) > 32:
            raise ValueError("continuity obligations require a dimension and bounded immutable evidence")

    @property
    def outcome(self) -> Outcome:
        if any(item.outcome is Outcome.CONTRADICTED for item in self.evidence):
            return Outcome.CONTRADICTED
        if any(item.outcome is Outcome.SATISFIED for item in self.evidence):
            return Outcome.SATISFIED
        return Outcome.UNRESOLVED


@dataclass(frozen=True, slots=True)
class Edge:
    from_claim_id: str
    to_claim_id: str
    output_entity: str
    input_entity: str
    obligations: tuple[Obligation, ...]

    def __post_init__(self) -> None:
        LogicalIdentity.parse(self.output_entity)
        LogicalIdentity.parse(self.input_entity)
        if tuple(item.dimension for item in self.obligations) != tuple(Dimension):
            raise ValueError("each chain edge must have all five canonical continuity obligations")
        for item in self.obligations:
            keys = [(ref.index, ref.shard_id, ref.relation_id) for ref in item.evidence]
            if keys != sorted(set(keys)):
                raise ValueError("continuity evidence must be unique and canonically ordered")

    def semantic(self) -> dict[str, Any]:
        return {"from_claim_id": self.from_claim_id, "to_claim_id": self.to_claim_id,
                "output_entity": self.output_entity, "input_entity": self.input_entity}


@dataclass(frozen=True, slots=True)
class DimensionOutcome:
    dimension: Dimension
    outcome: Outcome


@dataclass(frozen=True, slots=True)
class EdgeSummary:
    """An edge as the ledger keeps it: what :func:`decide` needs, and the hash of the whole edge.

    The evidence behind the outcomes is in the artifact the same ledger event or the chain's decision is bound
    to. A ledger that repeated it in every event would hold each edge three times.
    """
    from_claim_id: str
    to_claim_id: str
    output_entity: str
    input_entity: str
    outcomes: tuple[Outcome, ...]        # one for each dimension, in their canonical order
    sha256: str

    def __post_init__(self) -> None:
        LogicalIdentity.parse(self.output_entity)
        LogicalIdentity.parse(self.input_entity)
        if (not isinstance(self.outcomes, tuple) or len(self.outcomes) != len(Dimension)
                or any(not isinstance(item, Outcome) for item in self.outcomes)):
            raise ValueError("each chain edge must have the outcome of all five continuity obligations")
        if not _SHA.fullmatch(self.sha256):
            raise ValueError("a summarized chain edge names the hash of the whole edge")

    @property
    def obligations(self) -> tuple[DimensionOutcome, ...]:
        return tuple(map(DimensionOutcome, Dimension, self.outcomes))

    def semantic(self) -> dict[str, Any]:
        return {"from_claim_id": self.from_claim_id, "to_claim_id": self.to_claim_id,
                "output_entity": self.output_entity, "input_entity": self.input_entity}


@dataclass(frozen=True, slots=True)
class Proposal:
    chain_id: str
    objective: str
    environment: str
    components: tuple[Component, ...]
    edges: tuple[Edge | EdgeSummary, ...]
    prerequisites: tuple[str, ...]
    composer: ActorRecord

    def __post_init__(self) -> None:
        if (not isinstance(self.objective, str) or not 1 <= len(self.objective) <= 1000
                or not isinstance(self.environment, str) or not 1 <= len(self.environment) <= 2000):
            raise ValueError("bounded chain objective and observed environment identity are required")
        _texts(self.prerequisites)
        _actor_valid(self.composer)
        if not isinstance(self.components, tuple) or not isinstance(self.edges, tuple):
            raise ValueError("chain paths must be immutable tuples")
        ids = tuple(item.claim_id for item in self.components)
        if not 2 <= len(ids) <= 8 or len(set(ids)) != len(ids) or len(self.edges) != len(ids) - 1:
            raise ValueError("a chain must be a simple ordered path of 2..8 adjudicated components")
        if tuple((edge.from_claim_id, edge.to_claim_id) for edge in self.edges) != tuple(zip(ids, ids[1:])):
            raise ValueError("chain edges must connect exactly the ordered components")
        if self.chain_id not in (
                chain_identity(self.components, self.edges, self.objective, self.environment),
                _adjudicated_identity(self.components, self.edges, self.objective, self.environment)):
            raise ValueError("chain semantic identity does not match components, edges, objective and environment")

    @property
    def requires_extra_verifier(self) -> bool:
        return any(item.requires_extra_verifier for item in self.components)


def chain_identity(components: Sequence[Component], edges: Sequence[Edge | EdgeSummary], objective: str,
                   environment: str) -> str:
    """The same chain keeps its identity in every attempt, so a model is asked about it in the same words.

    An adjudication identity covers cell receipts and is new in each attempt; the proposal record binds it.
    """
    return _id("chain", {
        "components": [{"claim_id": item.claim_id, "state": item.state.value} for item in components],
        "edges": [edge.semantic() for edge in edges], "objective": objective, "environment": environment})


def request_component(component: Component) -> dict[str, Any]:
    """What a model is shown of a component: all but the adjudication identity, which differs per attempt."""
    return {key: value for key, value in document(component).items() if key != "adjudication_id"}


def _adjudicated_identity(components: Sequence[Component], edges: Sequence[Edge | EdgeSummary], objective: str,
                          environment: str) -> str:
    """The identity in the records of earlier releases, which stay readable."""
    return _id("chain", {
        "components": [{"claim_id": item.claim_id, "adjudication_id": item.adjudication_id} for item in components],
        "edges": [edge.semantic() for edge in edges], "objective": objective, "environment": environment})


@dataclass(frozen=True, slots=True)
class Challenge:
    challenge_id: str
    chain_id: str
    kind: str
    actor: ActorRecord
    status: str
    request_sha256: str
    receipt: Artifact | None
    # One re-resolved evidence set per edge; no composer/refuter rationale is stored here.
    edges: tuple[Edge | EdgeSummary, ...]
    independent: bool
    gaps: tuple[str, ...]

    def __post_init__(self) -> None:
        _actor_valid(self.actor)
        _texts(self.gaps)
        if type(self.independent) is not bool or not isinstance(self.edges, tuple) or not 1 <= len(self.edges) <= 7:
            raise ValueError("chain challenges require bounded edges and explicit boolean independence")
        if self.kind not in {"refuter", "weakest_link_verifier"}:
            raise ValueError("unknown chain challenge kind")
        if self.status not in {"succeeded", "failed", "timed_out", "invalid", "not_launched", "blocked", "canceled"}:
            raise ValueError("unknown chain challenge status")
        if not _SHA.fullmatch(self.request_sha256):
            raise ValueError("challenge request digest is required")
        if self.status == "succeeded" and self.receipt is None:
            raise ValueError("successful challenge requires an immutable cell receipt")
        expected = challenge_identity(self.chain_id, self.kind, self.actor)
        if self.challenge_id != expected:
            raise ValueError("challenge identity mismatch")


@dataclass(frozen=True, slots=True)
class Decision:
    chain_id: str
    status: ChainStatus
    limitations: tuple[str, ...]
    challenge_ids: tuple[str, ...]
    artifact: Artifact
    policy: str = POLICY

    def __post_init__(self) -> None:
        _texts(self.limitations)
        if (not re.fullmatch(r"chain-[0-9a-f]{64}", self.chain_id) or not isinstance(self.status, ChainStatus)
                or not isinstance(self.challenge_ids, tuple)
                or len(self.challenge_ids) > 2 or len(set(self.challenge_ids)) != len(self.challenge_ids)
                or any(not re.fullmatch(r"chain_challenge-[0-9a-f]{64}", value) for value in self.challenge_ids)
                or self.policy != POLICY):
            raise ValueError("chain decision must use canonical identities, a status and the current policy")


def challenge_identity(chain_id: str, kind: str, actor: ActorRecord) -> str:
    return _id("chain_challenge", {"chain_id": chain_id, "kind": kind, "actor": document(actor)})


def summarized(record: Any) -> Any:
    """A proposal or a challenge with its edges as :class:`EdgeSummary`, the form the ledger keeps."""
    return replace(record, edges=tuple(
        edge if isinstance(edge, EdgeSummary) else EdgeSummary(
            **edge.semantic(), outcomes=tuple(item.outcome for item in edge.obligations),
            sha256=sha256_hex(document(edge))) for edge in record.edges))


def is_summarized(record: Any) -> bool:
    return any(isinstance(edge, EdgeSummary) for edge in record.edges)


def same_record(kept: Any, whole: Any) -> bool:
    """Whether the ledger's record is this whole proposal or challenge; older ledgers keep the whole one."""
    return kept == (summarized(whole) if is_summarized(kept) else whole)


Pair = tuple[str, str]


def plausible_pair_count(findings: Iterable[tuple[str, Iterable[str] | None]]) -> int:
    """How many ordered pairs ``PlausiblePairs`` makes of findings given as ``(predicate, executables)``.

    Two findings pair when their predicates can chain and they share an executable; ``None`` shares one with
    everything. Counted by groups of equal findings, so thousands of findings cost a few thousand comparisons.
    """
    groups = Counter((predicate, None if executables is None else frozenset(executables))
                     for predicate, executables in findings)
    return sum(
        count * (groups[right] - (left == right))
        for left, count in groups.items() for right in groups
        if plausible_predicate_pair(left[0], right[0])
        and (left[1] is None or right[1] is None or not left[1].isdisjoint(right[1])))


class PlausiblePairs:
    """Every ordered pair of findings worth composing, once and highest risk first, made while it is read.

    The pairs a seed hint names come first, then the pairs whose predicates can chain; both parts have the highest
    risk first. ``risk`` holds ``(unconfirmed, severity place)`` per finding, lower for a higher risk: pairs of two
    confirmed findings come before pairs of one, those with the higher severities first, equal ones by their ids.
    ``related(left, right)`` tells whether evidence can join the two at all. Only the findings and the named pairs
    are held, never the list, which has close to a million pairs for a few thousand findings.
    """

    def __init__(self, ids: Iterable[str], predicates: Mapping[str, str], hints: Iterable[Sequence[str]],
                 risk: Mapping[str, tuple[int, int]], related: Callable[[str, str], bool] | None = None) -> None:
        self._ids, self._predicates, self._risk, self._related = sorted(ids), predicates, risk, related
        named = dict.fromkeys(pair for hint in hints for pair in zip(hint, hint[1:])
                              if pair[0] != pair[1] and pair[0] in risk and pair[1] in risk and self._joined(pair))
        #: The pairs seed hints name, with their places at the head of the order.
        self.named: dict[Pair, int] = {pair: place for place, pair in enumerate(sorted(named, key=self._pair_risk))}
        by_predicate: dict[str, dict[tuple[int, int], list[str]]] = {}
        for item in self._ids:
            by_predicate.setdefault(predicates[item], {}).setdefault(risk[item], []).append(item)
        self._followers: dict[str, dict[tuple[int, int], list[str]]] = {}
        for left in by_predicate:
            groups: dict[tuple[int, int], list[str]] = {}
            for right, members in by_predicate.items():
                if plausible_predicate_pair(left, right):
                    for place, items in members.items():
                        groups.setdefault(place, []).extend(items)
            self._followers[left] = {place: sorted(items) for place, items in groups.items()}
        self._count: int | None = None

    def _pair_risk(self, pair: Pair) -> tuple[int, int]:
        left, right = self._risk[pair[0]], self._risk[pair[1]]
        return left[0] + right[0], left[1] + right[1]

    def _joined(self, pair: Pair) -> bool:
        return self._related is None or self._related(*pair)

    def __iter__(self) -> Iterator[Pair]:
        yield from self.named
        places = set(self._risk[item] for item in self._ids)
        for unconfirmed, severity in sorted({(a[0] + b[0], a[1] + b[1]) for a in places for b in places}):
            for left in self._ids:
                own = self._risk[left]
                for right in self._followers[self._predicates[left]].get((unconfirmed - own[0], severity - own[1]), ()):
                    if left != right and (left, right) not in self.named and self._joined((left, right)):
                        yield left, right

    def __len__(self) -> int:
        if self._count is None:
            self._count = sum(1 for _pair in self)
        return self._count

    def __contains__(self, pair: object) -> bool:
        if pair in self.named:
            return True
        return (isinstance(pair, tuple) and len(pair) == 2 and pair[0] != pair[1]
                and pair[0] in self._risk and pair[1] in self._risk
                and plausible_predicate_pair(self._predicates[pair[0]], self._predicates[pair[1]])
                and self._joined(pair))

    def _key(self, pair: Pair) -> tuple[Any, ...]:
        return (0, self.named[pair]) if pair in self.named else (1, self._pair_risk(pair), pair)

    def head(self, count: int) -> Container[Pair]:
        """The first ``count`` pairs, to ask whether a pair is among them."""
        if count >= len(self):
            return self
        return _Head(self, self._key(next(islice(self, count - 1, None))))


@dataclass(frozen=True, slots=True)
class _Head:
    pairs: PlausiblePairs
    last: tuple[Any, ...]

    def __contains__(self, pair: object) -> bool:
        return pair in self.pairs and self.pairs._key(pair) <= self.last  # type: ignore[arg-type]


def derived_evidence(edge: Edge, derivation: Derivation) -> dict[Dimension, ContinuityEvidence]:
    """One derived evidence row per dimension for ``same_native_executable`` over ``edge``.

    Identity and privilege are SATISFIED when the derivation established one executable, otherwise
    UNRESOLVED with the derivation's reason; the other three dimensions are always UNRESOLVED with a reason
    naming the facts this source lacks. Nothing here is ever CONTRADICTED.
    """
    body = json.loads(canonical_json(dict(derivation.document)))
    content = sha256_hex(body)
    result: dict[Dimension, ContinuityEvidence] = {}
    for dimension in Dimension:
        if dimension in (Dimension.IDENTITY, Dimension.PRIVILEGE):
            outcome, reason = ((Outcome.SATISFIED, SAME_NATIVE_EXECUTABLE) if derivation.established
                               else (Outcome.UNRESOLVED, derivation.reason))
        else:
            outcome, reason = Outcome.UNRESOLVED, REASONS_UNRESOLVED[dimension.value]
        relation = "rel:" + sha256_hex({"derivation": SAME_NATIVE_EXECUTABLE, "dimension": dimension.value,
                                        "output_entity": edge.output_entity, "input_entity": edge.input_entity,
                                        "build_unit_id": derivation.build_unit_id})
        result[dimension] = ContinuityEvidence(relation, DERIVED_INDEX_PREFIX + SAME_NATIVE_EXECUTABLE,
                                               derivation.build_unit_id, derivation.link_database_sha256, content,
                                               outcome, reason, body)
    return result


def with_derived(edge: Edge, derived: Mapping[Dimension, ContinuityEvidence]) -> Edge:
    """``edge`` with the derived rows merged into each obligation (canonical order, bounded to 32 rows)."""
    obligations = []
    for obligation in edge.obligations:
        items = {(ref.index, ref.shard_id, ref.relation_id): ref for ref in obligation.evidence}
        extra = derived.get(obligation.dimension)
        if extra is not None:
            items[(extra.index, extra.shard_id, extra.relation_id)] = extra
        keys = sorted(items)
        if len(keys) > 32:
            # Derived rows are kept; accepted index rows beyond the record bound are dropped from the end.
            kept = [key for key in keys if items[key].derivation is not None]
            kept += [key for key in keys if items[key].derivation is None][:32 - len(kept)]
            keys = sorted(kept)
        obligations.append(Obligation(obligation.dimension, tuple(items[key] for key in keys)))
    return Edge(edge.from_claim_id, edge.to_claim_id, edge.output_entity, edge.input_entity, tuple(obligations))


def independent(actor: ActorRecord, others: Sequence[ActorRecord], *, distinct_model: bool = False) -> bool:
    return (bool(actor.conversation_id) and actor.prior_response_sha256 is None
            and all(actor.actor_id != other.actor_id and actor.conversation_id != other.conversation_id
                    and (actor.cache_key is None or actor.cache_key != other.cache_key) for other in others)
            and (not distinct_model or model_distinct(actor, others)))


def decide(proposal: Proposal, challenges: Sequence[Challenge]) -> tuple[ChainStatus, tuple[str, ...]]:
    """No successful model stance can manufacture evidence or substitute for a required challenge."""
    by_kind: dict[str, Challenge] = {}
    for challenge in challenges:
        if challenge.chain_id != proposal.chain_id or challenge.kind in by_kind:
            raise IntegrityError("challenge is duplicated or belongs to a different chain")
        if tuple(edge.semantic() for edge in challenge.edges) != tuple(edge.semantic() for edge in proposal.edges):
            raise IntegrityError("challenge changed chain endpoints")
        by_kind[challenge.kind] = challenge
    all_edges = [*proposal.edges, *(edge for challenge in challenges for edge in challenge.edges)]
    defeated = [f"{edge.from_claim_id}->{edge.to_claim_id}:{item.dimension.value}:contradicted"
                for edge in all_edges for item in edge.obligations if item.outcome is Outcome.CONTRADICTED]
    if defeated:
        return ChainStatus.REFUTED, tuple(sorted(set(defeated)))
    required = ("refuter", "weakest_link_verifier") if proposal.requires_extra_verifier else ("refuter",)
    failures: list[str] = []
    caveats: list[str] = []
    for kind in required:
        challenge = by_kind.get(kind)
        others = [proposal.composer]
        if kind == "weakest_link_verifier" and "refuter" in by_kind:
            others.append(by_kind["refuter"].actor)
        if challenge is None:
            failures.append(f"{kind}:missing")
        elif challenge.status != "succeeded":
            failures.append(f"{kind}:{challenge.status}")
        elif not challenge.independent or not independent(
                challenge.actor, others, distinct_model=kind == "weakest_link_verifier"):
            failures.append(f"{kind}:independence_not_established")
        elif challenge.gaps:
            # Run 2026-11-16-0007: both challengers succeeded independently and their gaps were their own caveats
            # ("prerequisites outside the five dimensions", "no deployment facts"); such statements qualify the
            # chain, they do not make the challenge missing. Continuity itself is decided by the obligations below,
            # never by the challenger's prose, so a caveat can only lower the outcome to qualified_supported.
            caveats.extend(f"{kind}:{gap}" for gap in challenge.gaps)
    if failures:
        return ChainStatus.INSUFFICIENT_EVIDENCE, tuple(sorted(set(failures)))
    limitations = [f"component:{item.claim_id}:supported:{','.join(item.missing_predicates)}"
                   for item in proposal.components if item.state is ClaimState.SUPPORTED]
    limitations.extend(caveats)
    meaningful = False
    for index, edge in enumerate(proposal.edges):
        for item in edge.obligations:
            supports = item.outcome is Outcome.SATISFIED
            meaningful |= supports
            if not supports:
                limitations.append(f"edge:{index}:{item.dimension.value}:unresolved")
            for kind in required:
                checked = by_kind[kind].edges[index].obligations[list(Dimension).index(item.dimension)]
                if checked.outcome is not Outcome.SATISFIED:
                    limitations.append(f"edge:{index}:{item.dimension.value}:{kind}_lacks_counted_support")
    if not meaningful:
        return ChainStatus.INSUFFICIENT_EVIDENCE, tuple(sorted(set(
            [*limitations, "no_meaningful_accepted_continuity_evidence"])))
    if limitations:
        return ChainStatus.QUALIFIED_SUPPORTED, tuple(sorted(set(limitations)))
    return ChainStatus.CONFIRMED, ()


def _fact_outcome(dimension: Dimension, values: Mapping[str, Any]) -> tuple[Outcome, str]:
    """Evaluate native observed values, never a producer/model's asserted success flag."""
    fields = {
        Dimension.IDENTITY: {"output_identity", "input_identity"},
        Dimension.PRIVILEGE: {"principal_out", "principal_in", "provided", "required"},
        Dimension.TRUST_BOUNDARY: {"destination_zone", "source_zone", "transport_out", "transport_in",
                                   "enforcement_point_out", "enforcement_point_in"},
        Dimension.ARTIFACT_DEPLOYMENT: {"artifact_out", "artifact_in", "deployment_out", "deployment_in",
                                        "configuration_out", "configuration_in"},
        Dimension.TEMPORAL: {"a_start", "a_end", "b_start", "b_end", "output_at", "input_at",
                            "version_out", "version_in", "configuration_out", "configuration_in"},
    }[dimension]
    if set(values) != fields:
        return Outcome.UNRESOLVED, "native_fact_fields_missing_or_unknown"
    if dimension is Dimension.PRIVILEGE:
        provided, required = values["provided"], values["required"]
        if (not isinstance(provided, list) or not isinstance(required, list) or not required
                or len(provided) > 64 or len(required) > 64
                or any(not isinstance(value, str) or not 1 <= len(value) <= 2000 for value in [*provided, *required])
                or len(set(provided)) != len(provided) or len(set(required)) != len(required)
                or not all(isinstance(values[name], str) and 1 <= len(values[name]) <= 2000
                           for name in ("principal_out", "principal_in"))):
            return Outcome.UNRESOLVED, "native_privilege_values_invalid"
        holds = values["principal_out"] == values["principal_in"] and set(required) <= set(provided)
    elif dimension is Dimension.TEMPORAL:
        times = ("a_start", "a_end", "b_start", "b_end", "output_at", "input_at")
        if any(type(values[name]) is not int for name in times):
            return Outcome.UNRESOLVED, "native_temporal_values_invalid"
        if not all(isinstance(values[name], str) and 1 <= len(values[name]) <= 2000 for name in fields - set(times)):
            return Outcome.UNRESOLVED, "native_temporal_identity_missing"
        holds = (values["a_start"] <= values["output_at"] <= values["input_at"] <= values["a_end"]
                 and values["b_start"] <= values["output_at"] <= values["input_at"] <= values["b_end"]
                 and values["version_out"] == values["version_in"]
                 and values["configuration_out"] == values["configuration_in"])
    else:
        if any(not isinstance(value, str) or not 1 <= len(value) <= 2000 for value in values.values()):
            return Outcome.UNRESOLVED, "native_identity_values_missing"
        pairs = {
            Dimension.IDENTITY: (("output_identity", "input_identity"),),
            Dimension.TRUST_BOUNDARY: (("destination_zone", "source_zone"), ("transport_out", "transport_in"),
                                      ("enforcement_point_out", "enforcement_point_in")),
            Dimension.ARTIFACT_DEPLOYMENT: (("artifact_out", "artifact_in"), ("deployment_out", "deployment_in"),
                                           ("configuration_out", "configuration_in")),
        }[dimension]
        holds = all(values[left] == values[right] for left, right in pairs)
    return (Outcome.SATISFIED, "native_values_establish_continuity") if holds else (
        Outcome.CONTRADICTED, "native_values_contradict_continuity")


def _artifact_resolution(core: Any, edge: Edge, values: Mapping[str, Any]) -> bool:
    """Source, build/configuration, artifact and deployment must resolve as one accepted graph."""
    from appsec_review.retrieval.model import EntityKind
    expected = {"artifact_out": {EntityKind.OBJECT_FILE, EntityKind.LIBRARY, EntityKind.EXECUTABLE,
                                 EntityKind.BUILD_ARTIFACT, EntityKind.PACKAGE, EntityKind.MANAGED_ASSEMBLY,
                                 EntityKind.BYTECODE_MODULE, EntityKind.WASM_MODULE},
                "artifact_in": {EntityKind.OBJECT_FILE, EntityKind.LIBRARY, EntityKind.EXECUTABLE,
                                EntityKind.BUILD_ARTIFACT, EntityKind.PACKAGE, EntityKind.MANAGED_ASSEMBLY,
                                EntityKind.BYTECODE_MODULE, EntityKind.WASM_MODULE},
                "deployment_out": {EntityKind.DEPLOYMENT_EVENT}, "deployment_in": {EntityKind.DEPLOYMENT_EVENT},
                "configuration_out": {EntityKind.BUILD_ACTION, EntityKind.COMPILE_UNIT},
                "configuration_in": {EntityKind.BUILD_ACTION, EntityKind.COMPILE_UNIT}}
    for key, kinds in expected.items():
        try:
            identity = LogicalIdentity.parse(values[key])
        except ValueError:
            return False
        if identity.kind not in kinds:
            return False
        found = core.find(identity=identity.value, limit=1)
        if not found["results"] or found.get("truncated") or found.get("coverage_gaps"):
            return False
    for side, source in (("out", edge.output_entity), ("in", edge.input_entity)):
        artifact = values[f"artifact_{side}"]
        response = core.trace(identity=artifact, relations=("GENERATED_FROM", "COMPILES_TO", "LINKS_INTO", "OBSERVED_AT"),
                              depth=min(3, core.limits.max_depth), limit=min(100, core.limits.max_results))
        if response.get("truncated") or response.get("coverage_gaps"):
            return False
        adjacency: dict[str, set[str]] = {}
        deployed = False
        for row in response["results"]:
            if not row.get("exact") or row.get("ambiguity"):
                continue
            left, right = row["source_id"], row["target_id"]
            if row["kind"] == "OBSERVED_AT":
                deployed |= (left, right) == (artifact, values[f"deployment_{side}"])
                continue
            if row["kind"] == "GENERATED_FROM":
                left, right = right, left
            adjacency.setdefault(left, set()).add(right)

        def reaches(start: str) -> bool:
            visited, frontier = {start}, {start}
            for _ in range(3):
                if artifact in frontier:
                    return True
                frontier = {value for current in frontier for value in adjacency.get(current, ())} - visited
                visited.update(frontier)
            return artifact in frontier

        if not deployed or not reaches(source) or not reaches(values[f"configuration_{side}"]):
            return False
    return True


def resolve_edge(core: Any, edge: Edge, environment: str, *, producers: Sequence[str], limit: int,
                 evidence_limit: int, cited_relations: Iterable[str] | None = None) -> tuple[Edge, tuple[str, ...]]:
    """Resolve only bounded accepted index facts, retaining exact shard and native-content hashes.

    The producer allowlist is empty by default: currently indexed source/build facts alone do not
    prove deployed privileges, boundaries or time. Commissioning a native continuity exporter is
    explicit configuration, not something a composer or target document can do.
    """
    response = core.trace(identity=edge.output_entity, relations=tuple(sorted(set.union(*map(set, _KINDS.values())))),
                          depth=1, limit=limit)
    gaps = list(response.get("coverage_gaps", ()))
    if response.get("truncated"):
        gaps.append("continuity_query_truncated")
    shards = {(item["name"], str(item.get("shard_id", "default"))): item for item in core.manifest["indexes"]}
    selected = set(cited_relations) if cited_relations is not None else None
    evidence: dict[Dimension, dict[tuple[str, str, str], ContinuityEvidence]] = {item: {} for item in Dimension}
    configurations: dict[Dimension, list[tuple[tuple[str, str, str], Mapping[str, Any]]]] = {
        Dimension.ARTIFACT_DEPLOYMENT: [], Dimension.TEMPORAL: []}
    for row in response["results"]:
        if selected is not None and row.get("relation_id") not in selected:
            continue
        if (row.get("source_id"), row.get("target_id")) != (edge.output_entity, edge.input_entity):
            continue
        shard = shards.get((row.get("index"), str(row.get("shard_id", "default"))))
        if shard is None:
            raise IntegrityError("continuity query returned a relation outside the accepted manifest")
        provenance = shard.get("producer", {})
        producer = f"{provenance.get('job_id', '')}/{provenance.get('rule_id', '')}"
        payload = row.get("payload")
        if producer not in producers or not isinstance(payload, Mapping) or payload.get("schema") != FACT_SCHEMA:
            continue
        try:
            dimension = Dimension(payload.get("dimension"))
        except ValueError:
            continue
        if (set(payload) != {"schema", "dimension", "observed_scope", "values"}
                or payload["observed_scope"] != environment or row.get("kind") not in _KINDS[dimension]
                or row.get("exact") not in (True, 1) or row.get("ambiguity")
                or not isinstance(payload["values"], Mapping)):
            continue
        outcome, reason = _fact_outcome(dimension, payload["values"])
        if (dimension is Dimension.ARTIFACT_DEPLOYMENT and outcome is not Outcome.UNRESOLVED
                and not _artifact_resolution(core, edge, payload["values"])):
            outcome, reason = Outcome.UNRESOLVED, "source_build_artifact_configuration_deployment_not_connected"
        if response.get("truncated") or gaps:
            outcome, reason = Outcome.UNRESOLVED, "continuity_lookup_incomplete"
        item = ContinuityEvidence(
            row["relation_id"], row["index"], str(row.get("shard_id", "default")),
            shard["sha256"], sha256_hex({key: row.get(key) for key in (
                "relation_id", "kind", "source_id", "target_id", "exact", "ambiguity", "payload")}), outcome, reason)
        key = (item.index, item.shard_id, item.relation_id)
        evidence[dimension][key] = item
        if dimension in configurations and outcome is not Outcome.UNRESOLVED:
            configurations[dimension].append((key, payload["values"]))
    for artifact_key, artifact in configurations[Dimension.ARTIFACT_DEPLOYMENT]:
        for temporal_key, temporal in configurations[Dimension.TEMPORAL]:
            if any(artifact[name] != temporal[name] for name in ("configuration_out", "configuration_in")):
                for dimension, key in ((Dimension.ARTIFACT_DEPLOYMENT, artifact_key), (Dimension.TEMPORAL, temporal_key)):
                    evidence[dimension][key] = replace(evidence[dimension][key], outcome=Outcome.CONTRADICTED,
                                                        reason="artifact_and_temporal_configurations_disagree")
    obligations = []
    for dimension, items in evidence.items():
        if len(items) > evidence_limit:
            gaps.append(f"{dimension.value}:evidence_cap")
            # A bounded prefix cannot prove that omitted accepted evidence agrees.
            items = {key: replace(item, outcome=Outcome.UNRESOLVED, reason="continuity_evidence_cap")
                     for key, item in items.items()}
        obligations.append(Obligation(dimension, tuple(items[key] for key in sorted(items)[:evidence_limit])))
    return Edge(edge.from_claim_id, edge.to_claim_id, edge.output_entity, edge.input_entity, tuple(obligations)), tuple(
        sorted(set(gaps)))


def edge_from_json(value: Mapping[str, Any]) -> Edge | EdgeSummary:
    result = EdgeSummary(**{**value, "outcomes": tuple(map(Outcome, value["outcomes"]))}) if "outcomes" in value else Edge(value["from_claim_id"], value["to_claim_id"], value["output_entity"], value["input_entity"],
                  tuple(Obligation(Dimension(item["dimension"]), tuple(ContinuityEvidence(
                      **{"derivation": None, **ref, "outcome": Outcome(ref["outcome"])}) for ref in item["evidence"]))
                        for item in value["obligations"]))
    if canonical_json(document(result)) != canonical_json(value):
        raise ValueError("noncanonical or unknown edge fields")
    return result


def proposal_from_json(value: Mapping[str, Any]) -> Proposal:
    result = Proposal(
        value["chain_id"], value["objective"], value["environment"],
        tuple(Component(item["claim_id"], item["adjudication_id"], ClaimState(item["state"]),
                        tuple(item["missing_predicates"]), item["requires_extra_verifier"]) for item in value["components"]),
        tuple(edge_from_json(item) for item in value["edges"]), tuple(value["prerequisites"]),
        ActorRecord(**value["composer"]))
    if canonical_json(document(result)) != canonical_json(value):
        raise ValueError("noncanonical or unknown proposal fields")
    return result


def challenge_from_json(value: Mapping[str, Any]) -> Challenge:
    result = Challenge(
        value["challenge_id"], value["chain_id"], value["kind"], ActorRecord(**value["actor"]), value["status"],
        value["request_sha256"], Artifact(**value["receipt"]) if value["receipt"] is not None else None,
        tuple(edge_from_json(item) for item in value["edges"]), value["independent"], tuple(value["gaps"]))
    if canonical_json(document(result)) != canonical_json(value):
        raise ValueError("noncanonical or unknown challenge fields")
    return result


def decision_from_json(value: Mapping[str, Any]) -> Decision:
    result = Decision(value["chain_id"], ChainStatus(value["status"]), tuple(value["limitations"]),
                      tuple(value["challenge_ids"]), Artifact(**value["artifact"]), value["policy"])
    if canonical_json(document(result)) != canonical_json(value) or result.policy != POLICY:
        raise ValueError("noncanonical or unknown chain decision fields")
    return result
_PIVOT_PREDICATES = frozenset({
    "ssrf", "info_disclosure", "information_disclosure", "sensitive_data_exposure", "out_of_bounds_read",
    "authn_bypass", "authentication_bypass", "authz_bypass", "authorization_bypass",
    "broken_access_control", "missing_authentication", "missing_authorization",
    "insecure_configuration", "spec_drift", "csrf", "open_redirect", "path_traversal", "idor",
})
_CRITICAL_SINK_TOKENS = (
    "command_injection", "os_command_injection", "code_injection", "remote_code_execution",
    "sql_injection", "deserialization", "unsafe_deserialization", "memory_corruption",
    "buffer_overflow", "heap_overflow", "stack_overflow", "use_after_free",
    "arbitrary_file_write", "xxe",
)
_CRITICAL_SINK_CWES = frozenset({
    "CWE-77", "CWE-78", "CWE-89", "CWE-94", "CWE-119", "CWE-120",
    "CWE-121", "CWE-122", "CWE-416", "CWE-502", "CWE-611", "CWE-787",
})
_HIGH_IMPACT_SINK_TOKENS = _CRITICAL_SINK_TOKENS + (
    "privilege_escalation", "authz_bypass", "authorization_bypass",
    "authn_bypass", "authentication_bypass", "path_traversal", "arbitrary_file_read",
    "ssrf", "secret_exposure", "credential_exposure", "token_forgery", "account_takeover",
)
_HIGH_IMPACT_CWES = _CRITICAL_SINK_CWES | frozenset({
    "CWE-22", "CWE-269", "CWE-284", "CWE-285", "CWE-287", "CWE-306",
    "CWE-862", "CWE-863", "CWE-918",
})


def plausible_predicate_pair(left_predicate: str, right_predicate: str) -> bool:
    """Whether ``left_predicate`` plausibly feeds ``right_predicate`` under ``CHAINING_PREDICATES``."""
    if left_predicate not in CHAINING_PREDICATES:
        return False
    successors = CHAINING_PREDICATES[left_predicate]
    return successors is None or right_predicate in successors


def _norm_pred(text: str | None) -> str:
    return (text or "").strip().lower().replace("-", "_").replace(" ", "_")


def _is_pivot_step(step: ChainStepFinding) -> bool:
    pred = _norm_pred(step.security_predicate)
    if step.has_spec_drift or "drift" in pred or "spec" in pred:
        return True
    return pred in _PIVOT_PREDICATES or any(token in pred for token in (
        "ssrf", "bypass", "disclosure", "leak", "exposure", "redirect", "config", "idor", "traversal",
    ))


def _is_critical_sink_step(step: ChainStepFinding) -> bool:
    pred = _norm_pred(step.security_predicate)
    if (step.weakness_cwe or "").upper() in _CRITICAL_SINK_CWES:
        return True
    return any(token in pred for token in _CRITICAL_SINK_TOKENS)


def _is_high_impact_sink_step(step: ChainStepFinding) -> bool:
    pred = _norm_pred(step.security_predicate)
    if _is_critical_sink_step(step) or (step.weakness_cwe or "").upper() in _HIGH_IMPACT_CWES:
        return True
    return any(token in pred for token in _HIGH_IMPACT_SINK_TOKENS)


def _edge_crossings(
    edge_index: int,
    left: ChainStepFinding,
    right: ChainStepFinding,
    edge_meta: Mapping[str, Any] | None,
) -> list[BoundaryCrossing]:
    crossings: list[BoundaryCrossing] = []
    meta = edge_meta or {}
    satisfied_dims = set(meta.get("satisfied_dimensions", ()))

    left_tb = left.trust_boundary.strip()
    right_tb = right.trust_boundary.strip()
    if (left_tb and right_tb and left_tb != right_tb) or "trust_boundary" in satisfied_dims:
        crossings.append(BoundaryCrossing(
            edge_index=edge_index, from_claim_id=left.claim_id, to_claim_id=right.claim_id,
            crossing_kind="trust_boundary",
            from_scope=left_tb or left.unit_key or "external_entry",
            to_scope=right_tb or right.unit_key or "internal_sink",
        ))

    if left.has_spec_drift or "drift" in _norm_pred(left.security_predicate):
        crossings.append(BoundaryCrossing(
            edge_index=edge_index, from_claim_id=left.claim_id, to_claim_id=right.claim_id,
            crossing_kind="spec_drift_pivot",
            from_scope=left.unit_key or left.security_predicate or "documented_contract",
            to_scope=right.unit_key or right.security_predicate or "handler_behavior",
        ))

    if "privilege" in satisfied_dims or (
        _is_pivot_step(left) and ("privilege" in _norm_pred(right.security_predicate) or _is_high_impact_sink_step(right))
        and not crossings
    ):
        crossings.append(BoundaryCrossing(
            edge_index=edge_index, from_claim_id=left.claim_id, to_claim_id=right.claim_id,
            crossing_kind="privilege_boundary",
            from_scope=left.trust_boundary or left.unit_key or left.security_predicate or "caller_context",
            to_scope=right.trust_boundary or right.unit_key or right.security_predicate or "elevated_sink",
        ))

    if left.unit_key and right.unit_key and left.unit_key != right.unit_key:
        crossings.append(BoundaryCrossing(
            edge_index=edge_index, from_claim_id=left.claim_id, to_claim_id=right.claim_id,
            crossing_kind="cross_unit", from_scope=left.unit_key, to_scope=right.unit_key,
        ))
    return crossings


def evaluate(
    steps: Sequence[ChainStepFinding],
    *,
    edge_metadata: Sequence[Mapping[str, Any]] = (),
    settings: AttackChainCompositionSettings | None = None,
    status: ChainStatus | None = None,
) -> tuple[str | None, tuple[BoundaryCrossing, ...]]:
    """Compute ``(composed_severity, chain_boundary_crossings)`` for an ordered chain of steps."""
    if status is not None and status not in {ChainStatus.CONFIRMED, ChainStatus.QUALIFIED_SUPPORTED}:
        return None, ()
    cfg = settings or AttackChainCompositionSettings()
    if len(steps) < 2 or len(steps) > cfg.max_steps:
        return None, ()

    all_crossings: list[BoundaryCrossing] = []
    for idx, (left, right) in enumerate(zip(steps, steps[1:])):
        meta = edge_metadata[idx] if idx < len(edge_metadata) else None
        all_crossings.extend(_edge_crossings(idx, left, right, meta))

    deduped: list[BoundaryCrossing] = []
    seen_keys: set[tuple[int, str]] = set()
    for item in all_crossings:
        key = (item.edge_index, item.crossing_kind)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(item)

    if any(step.standalone_severity not in SEVERITY_RANK for step in steps):
        return None, tuple(deduped[:16])
    baseline = max_severity(*(step.standalone_severity for step in steps))
    if baseline == "critical":
        return "critical", tuple(deduped[:16])

    crossing_kinds = {item.crossing_kind for item in deduped}
    has_boundary = bool(
        (cfg.admit_medium_cross_boundary and crossing_kinds & {"trust_boundary", "privilege_boundary", "spec_drift_pivot"})
        or (cfg.admit_medium_cross_unit and "cross_unit" in crossing_kinds)
    )
    medium_or_higher_count = sum(
        SEVERITY_RANK.get(step.standalone_severity or "", 0) >= SEVERITY_RANK["medium"] for step in steps
    )
    reaches_critical_sink = any(_is_critical_sink_step(step) for step in steps[1:])
    reaches_high_sink = any(_is_high_impact_sink_step(step) for step in steps[1:])
    starts_with_pivot = any(_is_pivot_step(step) for step in steps[:-1])

    composed = baseline
    if medium_or_higher_count >= 2 and has_boundary:
        if reaches_critical_sink and (starts_with_pivot or baseline == "high" or len(steps) >= 3):
            composed = "critical"
        elif len(steps) >= 3 and len(deduped) >= 2 and reaches_high_sink:
            composed = "critical"
        elif baseline == "high" and reaches_high_sink:
            composed = "critical"
        elif starts_with_pivot or reaches_high_sink or len(steps) >= 3:
            composed = max_severity(baseline, "high") or "high"

    return composed, tuple(deduped[:16])


evaluate_chain_elevation = evaluate
