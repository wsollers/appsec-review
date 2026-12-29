"""Shared contract of the generated DFD and threat model (T-107).

Closed vocabularies, immutable records, stable identities and canonical bytes. Every chunk imports
this module and none edits it; see docs/architecture/dfd-and-threat-model-generation.md. A record
here is a claim about the *generated model*, never the target owner's statement: ``Origin`` cannot
be built as target-supplied, and an element, flow, boundary or threat cannot exist without at least
one evidence reference.
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from enum import StrEnum
import hashlib
import json
import math
import re
from types import MappingProxyType
from typing import Any, Mapping

JOB_ID = "job_threat_model_generation"
DFD_SCHEMA = "appsec-review/generated-dfd/1"
THREAT_MODEL_SCHEMA = "appsec-review/generated-threat-model/2"
EVIDENCE_SCHEMA = "appsec-review/generated-model-evidence/1"
RESULT_SCHEMA = "appsec-review/threat-model-generation/1"
INTERACTION_CATALOG_SCHEMA = "appsec-review/interaction-catalog/1"
THREAT_TEMPLATES_SCHEMA = "appsec-review/threat-templates/1"
CROSSWALK_SCHEMA = "appsec-review/threat-crosswalk/1"
FUNCTIONAL_PIECES_SCHEMA = "appsec-review/functional-pieces/1"
AUTHORITY = "routing_context"

_SHA256 = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[a-z]+:[0-9a-f]{16}")
_SLUG = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")


class ElementKind(StrEnum):
    PROCESS = "process"
    DATA_STORE = "data_store"
    EXTERNAL_ENTITY = "external_entity"


class Interaction(StrEnum):
    NETWORK_LISTEN = "network_listen"
    NETWORK_RECEIVE = "network_receive"
    NETWORK_CONNECT = "network_connect"
    NETWORK_SEND = "network_send"
    HTTP_REQUEST_HANDLE = "http_request_handle"
    RPC_HANDLE = "rpc_handle"
    AUTH_VERIFY = "auth_verify"
    SECRET_READ = "secret_read"
    DESERIALIZE = "deserialize"
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    DATASTORE_QUERY = "datastore_query"
    CODE_LOAD = "code_load"
    PROCESS_SPAWN = "process_spawn"
    ENVIRONMENT_READ = "environment_read"
    ARGUMENT_READ = "argument_read"
    LOCAL_IPC = "local_ipc"
    PRIVILEGE_CHANGE = "privilege_change"


class Basis(StrEnum):
    """How an element is known. The order is the precedence when two facts describe one thing."""
    VERIFIED_SEMANTIC = "verified_semantic"
    DECLARED = "declared"
    OBSERVED_SYNTAX = "observed_syntax"
    DERIVED = "derived"


BASIS_PRECEDENCE = tuple(Basis)


class BoundaryKind(StrEnum):
    NETWORK = "network"
    FILE_CONTENT = "file_content"
    LOCAL_USER = "local_user"
    LAUNCH_ENVIRONMENT = "launch_environment"
    PROCESS = "process"
    DEPLOYMENT_EXPOSURE = "deployment_exposure"
    PRIVILEGE = "privilege"
    LOADED_CODE = "loaded_code"
    STORAGE = "storage"
    SUBSYSTEM = "subsystem"
    SUPPLY_CHAIN = "supply_chain"


class Stride(StrEnum):
    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"


class ThreatState(StrEnum):
    CANDIDATE = "candidate"
    ELABORATED = "elaborated"


class MitigationState(StrEnum):
    EVIDENCE_FOUND = "evidence_found"
    PARTIALLY_MITIGATED = "partially_mitigated"
    GAP_IDENTIFIED = "gap_identified"
    NOT_FOUND_IN_EVIDENCE = "not_found_in_evidence"
    NOT_EXAMINED = "not_examined"


class ControlAssessmentState(StrEnum):
    CANNOT_VERIFY = "cannot_verify"
    PARTIALLY_SUPPORTED = "partially_supported"


class ThreatPriority(StrEnum):
    PRIORITY_1_IMMEDIATE = "priority_1_immediate"
    PRIORITY_2_ELEVATED = "priority_2_elevated"
    PRIORITY_3_STANDARD = "priority_3_standard"
    PRIORITY_4_BACKGROUND = "priority_4_background"


class PriorityFactorKind(StrEnum):
    """What a threat's priority depends on."""
    INPUT_ORIGIN = "input_origin"
    ASSET = "asset"
    INTERACTION = "interaction"
    MITIGATION = "mitigation"
    REVIEWED_BUILDS = "reviewed_builds"


class PieceKind(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    API_INGRESS = "api_ingress"
    DATA_PERSISTENCE = "data_persistence"
    CRYPTOGRAPHY_SECRETS = "cryptography_secrets"
    EXTERNAL_INTEGRATION = "external_integration"
    EXECUTION_PLUGINS = "execution_plugins"
    ADMINISTRATION_OPERATIONS = "administration_operations"
    BACKGROUND_PROCESSING = "background_processing"
    SUPPLY_CHAIN_BUILD = "supply_chain_build"
    CORE_APPLICATION = "core_application"


class RoleKind(StrEnum):
    UNAUTHENTICATED_EXTERNAL = "unauthenticated_external"
    AUTHENTICATED_USER = "authenticated_user"
    PRIVILEGED_ADMINISTRATOR = "privileged_administrator"
    SERVICE_IDENTITY = "service_identity"
    LOCAL_OPERATOR = "local_operator"
    BUILD_AUTOMATION = "build_automation"
    THIRD_PARTY_SYSTEM = "third_party_system"


class TrustLevel(StrEnum):
    UNTRUSTED = "untrusted"
    AUTHENTICATED = "authenticated"
    PRIVILEGED = "privileged"
    SYSTEM_INTERNAL = "system_internal"


class AssumptionCategory(StrEnum):
    TRUST_BOUNDARY = "trust_boundary"
    DEPLOYMENT_ENVIRONMENT = "deployment_environment"
    CRYPTOGRAPHY_KEY_MANAGEMENT = "cryptography_key_management"
    IDENTITY_AUTHENTICATION = "identity_authentication"
    DATA_PROTECTION = "data_protection"
    EXTERNAL_DEPENDENCY = "external_dependency"
    OBSERVABILITY_AUDIT = "observability_audit"


class AssumptionState(StrEnum):
    EVIDENCE_SUPPORTED = "evidence_supported"
    UNVERIFIED_STATIC_SCOPE = "unverified_static_scope"
    CONTRADICTED_BY_EVIDENCE = "contradicted_by_evidence"


class AssetKind(StrEnum):
    CREDENTIAL_SECRET = "credential_secret"
    CRYPTOGRAPHIC_MATERIAL = "cryptographic_material"
    SESSION_TOKEN = "session_token"
    APPLICATION_DATA = "application_data"
    CONFIGURATION_POLICY = "configuration_policy"
    CODE_EXECUTION_INTEGRITY = "code_execution_integrity"
    AUDIT_TELEMETRY = "audit_telemetry"


class AssetSensitivity(StrEnum):
    RESTRICTED_SECRET = "restricted_secret"
    CONFIDENTIAL = "confidential"
    INTERNAL = "internal"
    UNCLASSIFIED = "unclassified"


class HoldersIncomplete(StrEnum):
    """Why another program may hold an asset too, besides the holders that are shown."""
    BUILD_RECORDS_UNSETTLED = "build_records_unsettled"
    PROJECT_FILE_LIST_OPEN = "project_file_list_open"


class AuthProof(StrEnum):
    """What a place that checks the other side shows about it. Only ``IDENTITY`` says who the user is."""
    IDENTITY = "identity"
    SHARED_KEY = "shared_key"
    PEER_CERTIFICATE = "peer_certificate"


class SecurityProperty(StrEnum):
    CONFIDENTIALITY = "confidentiality"
    INTEGRITY = "integrity"
    AVAILABILITY = "availability"


class UnknownKind(StrEnum):
    RUNTIME_ROLE_UNKNOWN = "runtime_role_unknown"
    PEER_UNIDENTIFIED = "peer_unidentified"
    FLOW_ENDPOINT_UNRESOLVED = "flow_endpoint_unresolved"
    PROTOCOL_UNKNOWN = "protocol_unknown"
    DATASTORE_UNIDENTIFIED = "datastore_unidentified"
    BOUNDARY_NOT_ESTABLISHED = "boundary_not_established"
    DEPLOYMENT_NOT_DESCRIBED = "deployment_not_described"
    AUTHENTICATION_NOT_LOCATED = "authentication_not_located"
    ASSET_SENSITIVITY_UNKNOWN = "asset_sensitivity_unknown"
    UNCITED_MODEL_INFERENCE = "uncited_model_inference"
    EVIDENCE_REQUEST_UNSERVED = "evidence_request_unserved"
    NO_ELEMENT_ESTABLISHED = "no_element_established"
    CITATION_UNRESOLVED = "citation_unresolved"
    ASSUMPTION_UNVERIFIED = "assumption_unverified"
    ROLE_PRIVILEGE_AMBIGUOUS = "role_privilege_ambiguous"
    PIECE_ASSIGNMENT_HEURISTIC = "piece_assignment_heuristic"


class InputState(StrEnum):
    READ = "read"
    ABSENT = "absent"
    DISABLED = "disabled"
    NOT_REGISTERED = "not_registered"
    PARTIAL = "partial"
    EMPTY = "empty"


class FactKind(StrEnum):
    """What a lane reports. Attribute keys per kind are fixed (see ``Fact``)."""
    PROCESS = "process"
    LIBRARY = "library"
    LINK = "link"
    INTERACTION = "interaction"
    DATA_STORE = "data_store"
    EXTERNAL_ENTITY = "external_entity"
    BOUNDARY_HINT = "boundary_hint"
    ASSET_HINT = "asset_hint"
    ROLE_HINT = "role_hint"
    ASSUMPTION_HINT = "assumption_hint"
    MITIGATION_HINT = "mitigation_hint"


class NameBasis(StrEnum):
    ARTIFACT_NAME = "artifact_name"
    DECLARED_NAME = "declared_name"
    DERIVED = "derived"
    MODEL_LABEL = "model_label"


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(item) for key, item in sorted(value.items())})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        # Producer payloads carry confidences; they are read, never used in an identity.
        return value
    raise ValueError(f"unsupported contract value: {type(value).__name__}")


def _plain(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def canonical(document: Any) -> bytes:
    """The one serialization of every published document: sorted keys, no insignificant space."""
    return (json.dumps(_plain(document), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n").encode("utf-8")


def canonical_sha256(document: Any) -> str:
    return hashlib.sha256(canonical(document)).hexdigest()


def element_id(prefix: str, native_identity: Any) -> str:
    """``<prefix>:<16 hex>`` over the canonical native identity, never over content hashes or order.

    Prefixes: ``proc``, ``store``, ``ext``, ``flow``, ``tb``, ``ep``, ``actor``, ``asset``,
    ``threat``, ``unk``, ``ev``.
    """
    if not re.fullmatch(r"[a-z]+", prefix):
        raise ValueError("invalid identity prefix")
    return f"{prefix}:{canonical_sha256({'prefix': prefix, 'identity': native_identity})[:16]}"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _text(value: Any, label: str) -> None:
    _require(isinstance(value, str) and bool(value.strip()) and "\x00" not in value, f"{label} must be nonempty text")


def _each_id(values: tuple[Any, ...], label: str) -> None:
    _require(all(isinstance(item, str) and _ID.fullmatch(item) for item in values), f"{label} must be identities")


def _ids(values: Any, label: str) -> None:
    _require(isinstance(values, tuple) and all(isinstance(item, str) and _ID.fullmatch(item) for item in values),
             f"{label} must be a tuple of identities")
    _require(len(values) == len(set(values)), f"{label} repeats an identity")


@dataclass(frozen=True, slots=True)
class Publication:
    """The accepted shard or artifact a record was read from."""
    job: str
    output_kind: str
    index: str | None
    shard_id: str | None
    sha256: str

    def __post_init__(self) -> None:
        _text(self.job, "publication job")
        _text(self.output_kind, "publication output kind")
        _require(bool(_SHA256.fullmatch(self.sha256)), "publication digest must be a SHA-256")


@dataclass(frozen=True, slots=True)
class SourceSpan:
    path: str
    file_sha256: str
    start_line: int
    end_line: int
    start_byte: int | None = None
    end_byte: int | None = None

    def __post_init__(self) -> None:
        _text(self.path, "span path")
        _require(not self.path.startswith("/") and ".." not in self.path.split("/"), "span path must be target-relative")
        _require(bool(_SHA256.fullmatch(self.file_sha256)), "span file digest must be a SHA-256")
        _require(1 <= self.start_line <= self.end_line, "span lines must be ordered and 1-based")

    @property
    def locator(self) -> str:
        """The review's locator form: ``path:start-end#bstart-end@file_sha256``."""
        byte_part = f"#b{self.start_byte}-{self.end_byte}" if self.start_byte is not None and self.end_byte is not None else ""
        return f"{self.path}:{self.start_line}-{self.end_line}{byte_part}@{self.file_sha256}"


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    """One record an ``EvidenceView`` returns: an index entity with its producer payload."""
    entity_id: str
    entity_kind: str
    name: str
    payload: Mapping[str, Any]
    publication: Publication
    span: SourceSpan | None = None
    content_sha256: str | None = None
    artifact_pointer: str | None = None

    def __post_init__(self) -> None:
        _text(self.entity_id, "entity identity")
        _text(self.entity_kind, "entity kind")
        object.__setattr__(self, "payload", _freeze(self.payload))


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """A citation. ``ref`` is derived, so equal citations are equal everywhere."""
    ref: str
    kind: str  # index_entity | run_artifact
    entity_id: str
    entity_kind: str
    publication: Publication
    locator: str | None
    content_sha256: str | None
    basis: Basis
    rule: str

    def __post_init__(self) -> None:
        _require(self.kind in {"index_entity", "run_artifact"}, "unknown evidence kind")
        _require(isinstance(self.basis, Basis), "unknown evidence basis")
        _text(self.rule, "evidence rule")
        _require(self.ref == element_id("ev", [self.entity_id, self.publication.sha256, self.locator]),
                 "evidence reference identity does not match its content")


def cite(record: EvidenceRecord, basis: Basis, rule: str) -> EvidenceRef:
    locator = record.span.locator if record.span is not None else None
    return EvidenceRef(element_id("ev", [record.entity_id, record.publication.sha256, locator]), "index_entity",
                       record.entity_id, record.entity_kind, record.publication, locator, record.content_sha256,
                       basis, rule)


def cite_artifact(record: EvidenceRecord, basis: Basis, rule: str, *, locator: str | None = None) -> EvidenceRef:
    effective_locator = locator if locator is not None else (record.span.locator if record.span is not None else None)
    return EvidenceRef(element_id("ev", [record.entity_id, record.publication.sha256, effective_locator]),
                       "run_artifact", record.entity_id, record.entity_kind, record.publication, effective_locator,
                       record.content_sha256, basis, rule)


def _evidence(values: Any, label: str) -> None:
    _require(isinstance(values, tuple) and values and all(isinstance(item, EvidenceRef) for item in values),
             f"{label} requires at least one evidence reference")


# The values of a program's ``capture_match``.
CAPTURE_ABSENT = "absent"
CAPTURE_OTHER_LANGUAGE = "other_language"
CAPTURE_UNCONFIRMED = "unconfirmed"


@dataclass(frozen=True, slots=True)
class Fact:
    """One lane observation.

    ``native_identity`` is the stable identity of the thing (JSON-compatible). ``attributes`` keys:

    - process, library: ``build_unit_id`` (``None`` when only a compiled-graph project identifies the
      artifact), ``artifact_path``, ``test_only`` (present and ``True`` only when the producer says
      so), ``component_ids`` (tuple),
      ``source_paths`` (tuple, target-relative, may be empty), ``source_roots`` (tuple of directory
      prefixes ending in ``/`` or ``""`` for the target root), ``built`` (bool). Present only for a
      program of a build CodeQL captured: ``codeql_scope_ids`` (tuple) and, when nothing else lists
      its sources, ``unit_source_paths`` (tuple, every target file its whole build compiled: files it
      may contain). ``symbol_source_paths`` (tuple, part of ``source_paths``) are the files only the
      debug symbols of the built binary show it to hold. ``aliases`` (tuple of names) lists other files of the build that are the same
      program. ``capture_match`` is present on a program that is only declared when a capture of its
      build unit does not show it: ``absent``, ``other_language`` or ``unconfirmed``.
      ``sources_unknown`` (present and ``True`` only then) says that nothing ties the thing
      to source files, not even its build. ``project_list_open`` (likewise) says that only its project
      shows its files, and that this project has entries that could not be followed: it may have more.
    - link: ``input`` and ``output`` (native identities of a library and of the process or library
      it links into); the link's own ``native_identity`` is ``{"input": ..., "output": ...}``.
      ``link_basis`` is present when neither the build nor a project declares the link:
      ``import_table``, or the weaker ``named_at_run_time``.
    - interaction: ``interaction`` (an ``Interaction`` value), ``path``, ``source_class``,
      ``sink_class``, ``callee``, ``enclosing_symbol``, ``build_unit_id``, ``component_id`` (each
      ``None`` when the evidence does not say). ``build_presence`` is present when a captured build
      compiled the file: the CodeQL scope ids of the builds whose code has these lines
      (``contained``), does not have them (``excluded``) or may have them (``unknown``, scope id to
      reason). ``proven`` is the part of ``contained`` a CodeQL fact shows.
      ``proves`` (an ``AuthProof``) is present on an ``auth_verify`` that does not check who the user is.
    - asset hint: ``build_presence`` is a tuple of the same records, one per distinct answer for
      every place the asset was seen at, cited or not, each with its ``path``. ``uncited_paths``
      (tuple, present only then) are the files it was seen in that its evidence has no room to cite.
      ``component_sources`` (tuple, present only then) are the files to compile that only the project
      file of the asset's component names: a program that has one of them has code of the component.
      ``open_paths`` (tuple, present only then) are those of the asset's files, these included, that a
      project may have through an entry that could not be followed. A project that names the file has
      it; that no other has it is not known. Program source that no project names, such as a header, counts too.
    """
    kind: FactKind
    native_identity: Any
    name: str
    basis: Basis
    evidence: tuple[EvidenceRef, ...]
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require(isinstance(self.kind, FactKind) and isinstance(self.basis, Basis), "unknown fact kind or basis")
        _text(self.name, "fact name")
        _evidence(self.evidence, "fact")
        object.__setattr__(self, "native_identity", _freeze(self.native_identity))
        object.__setattr__(self, "attributes", _freeze(self.attributes))
        if self.kind is FactKind.INTERACTION:
            Interaction(self.attributes.get("interaction"))


@dataclass(frozen=True, slots=True)
class Unknown:
    id: str
    kind: UnknownKind
    subject_ids: tuple[str, ...]
    statement: str
    would_resolve: tuple[str, ...]

    def __post_init__(self) -> None:
        _require(isinstance(self.kind, UnknownKind), "unknown kind is not in the closed vocabulary")
        _text(self.statement, "unknown statement")
        _require(isinstance(self.subject_ids, tuple) and isinstance(self.would_resolve, tuple), "invalid unknown lists")
        _require(self.id == element_id("unk", [self.kind.value, list(self.subject_ids), self.statement]),
                 "unknown identity does not match its content")


def unknown(kind: UnknownKind, statement: str, *, subject_ids: tuple[str, ...] = (),
            would_resolve: tuple[str, ...] = ()) -> Unknown:
    subjects, resolve = tuple(sorted(set(subject_ids))), tuple(sorted(set(would_resolve)))
    return Unknown(element_id("unk", [kind.value, list(subjects), statement]), kind, subjects, statement, resolve)


@dataclass(frozen=True, slots=True)
class Element:
    id: str
    kind: ElementKind
    name: str
    name_basis: NameBasis
    basis: Basis
    evidence: tuple[EvidenceRef, ...]
    attributes: Mapping[str, Any] = field(default_factory=dict)
    component_ids: tuple[str, ...] = ()
    piece_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(isinstance(self.kind, ElementKind) and isinstance(self.basis, Basis)
                 and isinstance(self.name_basis, NameBasis), "unknown element vocabulary value")
        _require(bool(_ID.fullmatch(self.id)), "invalid element identity")
        _text(self.name, "element name")
        _ids(self.piece_ids, "element pieces")
        _evidence(self.evidence, "element")
        object.__setattr__(self, "attributes", _freeze(self.attributes))


@dataclass(frozen=True, slots=True)
class Flow:
    id: str
    source: str
    target: str
    interaction: Interaction
    basis: Basis
    evidence: tuple[EvidenceRef, ...]
    crosses: tuple[str, ...] = ()
    data: str | None = None
    attributes: Mapping[str, Any] = field(default_factory=dict)
    piece_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(isinstance(self.interaction, Interaction) and isinstance(self.basis, Basis), "unknown flow vocabulary value")
        _each_id((self.id, self.source, self.target), "flow identities")
        _ids(self.crosses, "flow crossings")
        _ids(self.piece_ids, "flow pieces")
        _evidence(self.evidence, "flow")
        object.__setattr__(self, "attributes", _freeze(self.attributes))


@dataclass(frozen=True, slots=True)
class Boundary:
    id: str
    kind: BoundaryKind
    inside: tuple[str, ...]
    basis: Basis
    evidence: tuple[EvidenceRef, ...]
    name: str | None = None

    def __post_init__(self) -> None:
        _require(isinstance(self.kind, BoundaryKind) and isinstance(self.basis, Basis), "unknown boundary vocabulary value")
        _each_id((self.id,), "boundary identity")
        _ids(self.inside, "boundary members")
        if self.name is not None:
            _text(self.name, "boundary name")
        _evidence(self.evidence, "boundary")


@dataclass(frozen=True, slots=True)
class EntryPoint:
    id: str
    process: str
    interaction: Interaction
    source_class: str | None
    enclosing_symbol: str | None
    basis: Basis
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        _require(isinstance(self.interaction, Interaction) and isinstance(self.basis, Basis), "unknown entry-point vocabulary value")
        _each_id((self.id, self.process), "entry-point identities")
        _evidence(self.evidence, "entry point")


@dataclass(frozen=True, slots=True)
class Actor:
    id: str
    external_entity: str
    attacker_position_candidates: tuple[str, ...]
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        _each_id((self.id, self.external_entity), "actor identities")
        _evidence(self.evidence, "actor")


# Every new document has it; the first documents of this schema version do not.
OPTIONAL_ASSET_FIELDS = frozenset({"holders_incomplete"})


@dataclass(frozen=True, slots=True)
class Asset:
    """``holders_incomplete`` is ``None`` when nothing shows that further programs may hold the asset."""
    id: str
    name: str
    held_by: tuple[str, ...]
    basis: Basis
    evidence: tuple[EvidenceRef, ...]
    asset_kind: AssetKind = AssetKind.APPLICATION_DATA
    sensitivity: AssetSensitivity = AssetSensitivity.UNCLASSIFIED
    cia_concerns: tuple[SecurityProperty, ...] = (
        SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY, SecurityProperty.AVAILABILITY,
    )
    holders_incomplete: HoldersIncomplete | None = None

    def __post_init__(self) -> None:
        _require(self.holders_incomplete is None
                 or isinstance(self.holders_incomplete, HoldersIncomplete) and bool(self.held_by),
                 "only an asset with holders can have an incomplete list of them")
        _require(isinstance(self.basis, Basis) and isinstance(self.asset_kind, AssetKind)
                 and isinstance(self.sensitivity, AssetSensitivity), "unknown asset vocabulary value")
        _require(isinstance(self.cia_concerns, tuple) and bool(self.cia_concerns)
                 and all(isinstance(item, SecurityProperty) for item in self.cia_concerns)
                 and len(self.cia_concerns) == len(set(self.cia_concerns)),
                 "asset CIA concerns must be distinct SecurityProperty values")
        _each_id((self.id,), "asset identity")
        _ids(self.held_by, "asset holders")
        _text(self.name, "asset name")
        _evidence(self.evidence, "asset")


@dataclass(frozen=True, slots=True)
class Role:
    id: str
    name: str
    kind: RoleKind
    trust_level: TrustLevel
    description: str
    actor_ids: tuple[str, ...]
    allowed_entry_point_ids: tuple[str, ...]
    boundary_ids: tuple[str, ...]
    piece_ids: tuple[str, ...]
    basis: Basis
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        _require(isinstance(self.kind, RoleKind) and isinstance(self.trust_level, TrustLevel)
                 and isinstance(self.basis, Basis), "unknown role vocabulary value")
        _each_id((self.id,), "role identity")
        for values, label in ((self.actor_ids, "role actors"), (self.allowed_entry_point_ids, "role entry points"),
                              (self.boundary_ids, "role boundaries"), (self.piece_ids, "role pieces")):
            _ids(values, label)
        _text(self.name, "role name")
        _text(self.description, "role description")
        _evidence(self.evidence, "role")


@dataclass(frozen=True, slots=True)
class Assumption:
    id: str
    category: AssumptionCategory
    state: AssumptionState
    statement: str
    rationale: str
    impact_if_false: str
    validation_guidance: str
    subject_ids: tuple[str, ...]
    piece_ids: tuple[str, ...]
    basis: Basis
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        _require(isinstance(self.category, AssumptionCategory) and isinstance(self.state, AssumptionState)
                 and isinstance(self.basis, Basis), "unknown assumption vocabulary value")
        _each_id((self.id,), "assumption identity")
        _ids(self.subject_ids, "assumption subjects")
        _ids(self.piece_ids, "assumption pieces")
        for value, label in ((self.statement, "assumption statement"), (self.rationale, "assumption rationale"),
                             (self.impact_if_false, "assumption impact"),
                             (self.validation_guidance, "assumption validation guidance")):
            _text(value, label)
        _evidence(self.evidence, "assumption")


@dataclass(frozen=True, slots=True)
class SystemPiece:
    id: str
    slug: str
    kind: PieceKind
    name: str
    summary: str
    element_ids: tuple[str, ...]
    flow_ids: tuple[str, ...]
    boundary_ids: tuple[str, ...]
    entry_point_ids: tuple[str, ...]
    asset_ids: tuple[str, ...]
    role_ids: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    threat_ids: tuple[str, ...]
    basis: Basis
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        _require(isinstance(self.kind, PieceKind) and isinstance(self.basis, Basis),
                 "unknown system-piece vocabulary value")
        _each_id((self.id,), "piece identity")
        _require(isinstance(self.slug, str) and bool(_SLUG.fullmatch(self.slug)), "invalid piece slug")
        _text(self.name, "piece name")
        _text(self.summary, "piece summary")
        for values, label in ((self.element_ids, "piece elements"), (self.flow_ids, "piece flows"),
                              (self.boundary_ids, "piece boundaries"), (self.entry_point_ids, "piece entry points"),
                              (self.asset_ids, "piece assets"), (self.role_ids, "piece roles"),
                              (self.assumption_ids, "piece assumptions"), (self.threat_ids, "piece threats")):
            _ids(values, label)
        _require(bool(self.element_ids), "a system piece must include at least one element")
        _evidence(self.evidence, "system piece")


_EVIDENCED_MITIGATION_STATES = frozenset({
    MitigationState.EVIDENCE_FOUND, MitigationState.PARTIALLY_MITIGATED, MitigationState.GAP_IDENTIFIED,
})


@dataclass(frozen=True, slots=True)
class Mitigation:
    state: MitigationState
    evidence: tuple[EvidenceRef, ...] = ()

    def __post_init__(self) -> None:
        _require(isinstance(self.state, MitigationState), "unknown mitigation state")
        _require((self.state in _EVIDENCED_MITIGATION_STATES) == bool(self.evidence),
                 "mitigation evidence is required exactly when evidence was found")
        _require(isinstance(self.evidence, tuple) and all(isinstance(item, EvidenceRef) for item in self.evidence),
                 "invalid mitigation evidence references")


@dataclass(frozen=True, slots=True)
class ExpectedControl:
    release: str
    release_sha256: str
    requirement_id: str
    failure_mode: str

    def __post_init__(self) -> None:
        _text(self.release, "crosswalk release")
        _require(bool(_SHA256.fullmatch(self.release_sha256)), "invalid control crosswalk release pin")
        _require(bool(re.fullmatch(r"V[1-9]\d*\.[1-9]\d*\.[1-9]\d*", self.requirement_id)),
                 "expected an exact ASVS requirement")
        _require(bool(re.fullmatch(r"FM-[A-Z0-9]+(?:-[A-Z0-9]+)*", self.failure_mode)), "invalid failure mode")


@dataclass(frozen=True, slots=True)
class ControlAssessment:
    expected: ExpectedControl | None
    state: ControlAssessmentState
    established: str | None
    evidence_refs: tuple[str, ...]
    missing_fact: str
    supplier_role: str
    unmapped_reason: str | None = None

    def __post_init__(self) -> None:
        _require(isinstance(self.state, ControlAssessmentState), "invalid control assessment")
        if self.expected is None:
            _text(self.unmapped_reason, "unmapped control reason")
            _require(self.state is ControlAssessmentState.CANNOT_VERIFY, "an unmapped control cannot receive credit")
        else:
            _require(isinstance(self.expected, ExpectedControl) and self.unmapped_reason is None,
                     "invalid expected control")
        _ids(self.evidence_refs, "control assessment evidence")
        _require(all(item.startswith("ev:") for item in self.evidence_refs), "invalid control evidence identity")
        supported = self.state is ControlAssessmentState.PARTIALLY_SUPPORTED
        _require(supported == bool(self.evidence_refs) and supported == (self.established is not None),
                 "partial support requires an established fact and its citations")
        if supported:
            _text(self.established, "established control fact")
        _text(self.missing_fact, "missing control fact")
        _text(self.supplier_role, "control evidence supplier")


ASSETS_SHOWN = 10
# Every new document has them; the first documents of this schema version do not.
OPTIONAL_THREAT_FIELDS = frozenset({"priority_factors", "relevant_asset_count"})


def priority_reasons(threat: Mapping[str, Any]) -> str:
    """Why a published threat has its priority, for a reader: each factor's reason with its points."""
    return ", ".join(f"{row['reason']} ({row['points']})" for row in threat.get("priority_factors") or ())


def shown_assets(threat: Mapping[str, Any]) -> list[str]:
    """What a rendered view shows of a plain threat's assets: the most relevant ones and the total."""
    listed = [item for item in threat.get("asset_ids") or () if isinstance(item, str) and item]
    more = len(listed) - ASSETS_SHOWN
    return listed if more <= 0 else [*listed[:ASSETS_SHOWN], f"{more} more of {len(listed)}"]


@dataclass(frozen=True, slots=True)
class PriorityFactor:
    """One reason for a threat's priority; the points of all its factors add up to the score."""
    factor: PriorityFactorKind
    points: int
    reason: str

    def __post_init__(self) -> None:
        _require(isinstance(self.factor, PriorityFactorKind), "unknown priority factor")
        _require(isinstance(self.points, int) and not isinstance(self.points, bool), "priority points must be an integer")
        _text(self.reason, "priority reason")


@dataclass(frozen=True, slots=True)
class Threat:
    """One question about the model.

    ``asset_ids`` starts with the ``relevant_asset_count`` assets that belong to this threat's own
    flow, store or files, the most sensitive first; the other assets its elements hold follow.
    Older documents have neither that count nor ``priority_factors`` (``OPTIONAL_THREAT_FIELDS``).
    """
    id: str
    state: ThreatState
    stride: Stride
    template_id: str | None
    title: str
    question: str
    element_ids: tuple[str, ...]
    flow_ids: tuple[str, ...]
    boundary_ids: tuple[str, ...]
    evidence: tuple[EvidenceRef, ...]
    obligations: tuple[str, ...]
    mitigation: Mitigation
    related_controls: tuple[Mapping[str, Any], ...] = ()
    crosswalk: Mapping[str, Any] = field(default_factory=dict)
    asset_ids: tuple[str, ...] = ()
    role_ids: tuple[str, ...] = ()
    assumption_ids: tuple[str, ...] = ()
    piece_ids: tuple[str, ...] = ()
    priority: ThreatPriority = ThreatPriority.PRIORITY_3_STANDARD
    precondition: str | None = None
    impact_summary: str | None = None
    control_assessments: tuple[ControlAssessment, ...] = ()
    priority_factors: tuple[PriorityFactor, ...] = ()
    relevant_asset_count: int = 0

    def __post_init__(self) -> None:
        _require(isinstance(self.state, ThreatState) and isinstance(self.stride, Stride)
                 and isinstance(self.mitigation, Mitigation) and isinstance(self.priority, ThreatPriority),
                 "unknown threat vocabulary value")
        _require(self.state is not ThreatState.CANDIDATE or bool(self.template_id), "a candidate threat names its template")
        _each_id((self.id,), "threat identity")
        for values, label in ((self.element_ids, "threat elements"), (self.flow_ids, "threat flows"),
                              (self.boundary_ids, "threat boundaries"), (self.asset_ids, "threat assets"),
                              (self.role_ids, "threat roles"), (self.assumption_ids, "threat assumptions"),
                              (self.piece_ids, "threat pieces")):
            _ids(values, label)
        _require(isinstance(self.priority_factors, tuple)
                 and all(isinstance(item, PriorityFactor) for item in self.priority_factors)
                 and len({item.factor for item in self.priority_factors}) == len(self.priority_factors),
                 "a threat states each priority factor once")
        _require(isinstance(self.relevant_asset_count, int) and not isinstance(self.relevant_asset_count, bool)
                 and 0 <= self.relevant_asset_count <= len(self.asset_ids),
                 "a threat's relevant assets are the first of its assets")
        _text(self.title, "threat title")
        _text(self.question, "threat question")
        if self.precondition is not None:
            _text(self.precondition, "threat precondition")
        if self.impact_summary is not None:
            _text(self.impact_summary, "threat impact summary")
        _evidence(self.evidence, "threat")
        if self.control_assessments:
            credited = {key for row in self.control_assessments for key in row.evidence_refs}
            cited = {ev.ref for ev in self.mitigation.evidence}
            if self.mitigation.state is MitigationState.GAP_IDENTIFIED:
                _require(credited < cited and bool(self.flow_ids), "a found failure needs its own citation and a flow")
                allowed = {MitigationState.GAP_IDENTIFIED}
            else:
                _require(credited == cited, "control evidence must match mitigation")
                allowed = ({MitigationState.PARTIALLY_MITIGATED} if credited else
                           {MitigationState.NOT_EXAMINED, MitigationState.NOT_FOUND_IN_EVIDENCE})
            _require(self.mitigation.state in allowed and not self.related_controls, "invalid scoped mitigation state")
            _require(len({row.expected for row in self.control_assessments}) == len(self.control_assessments),
                     "duplicate expected control")
        object.__setattr__(self, "related_controls", _freeze(self.related_controls))
        object.__setattr__(self, "crosswalk", _freeze(self.crosswalk))


@dataclass(frozen=True, slots=True)
class InputLedgerRow:
    producer: str
    output_kind: str
    state: InputState
    handoff_sha256: str | None = None
    coverage_disposition: str | None = None
    upstream_gap_count: int = 0
    records_read: int = 0

    def __post_init__(self) -> None:
        _require(isinstance(self.state, InputState), "unknown input state")
        _text(self.producer, "ledger producer")
        _text(self.output_kind, "ledger output kind")


@dataclass(frozen=True, slots=True)
class Origin:
    """The provenance block every published document starts with. It cannot say "supplied"."""
    run_id: str
    attempt_id: str
    target_snapshot: str
    reference_data: Mapping[str, str]
    model: Mapping[str, str] | None = None
    kind: str = "generated"
    target_supplied: bool = False
    producer: str = JOB_ID
    authority: str = AUTHORITY
    settings_sha256: str | None = None

    def __post_init__(self) -> None:
        _require(self.kind == "generated" and self.target_supplied is False and self.producer == JOB_ID
                 and self.authority == AUTHORITY, "a generated model is never target-supplied or authoritative")
        if self.settings_sha256 is not None:
            _require(isinstance(self.settings_sha256, str) and bool(_SHA256.fullmatch(self.settings_sha256)),
                     "origin settings digest must be a SHA-256")
        object.__setattr__(self, "reference_data", _freeze(self.reference_data))
        if self.model is not None:
            object.__setattr__(self, "model", _freeze(self.model))


LIMIT_RANGES: Mapping[str, tuple[int, int]] = MappingProxyType({
    "max_processes": (1, 100_000),
    "max_entry_points": (1, 100_000),
    "max_flows": (1, 100_000),
    "max_threats": (1, 100_000),
    "max_query_rows": (1, 1_000_000),
    "max_evidence_refs_per_element": (1, 100_000),
    "max_render_nodes": (1, 100_000),
    "max_data_stores": (1, 100_000),
    "max_external_entities": (1, 100_000),
    "max_boundaries": (1, 100_000),
    "max_assets": (1, 100_000),
    "max_roles": (1, 100_000),
    "max_assumptions": (1, 100_000),
    "max_pieces": (1, 256),
    "min_piece_elements": (1, 100),
    "max_threats_per_piece": (1, 100_000),
    "max_evidence_refs_per_threat": (1, 64),
    "max_mitigation_refs_per_threat": (1, 64),
    "max_link_depth": (1, 256),
    "max_callee_queries": (1, 10_000),
    "max_owasp_records": (1, 1_000_000),
    "max_declaration_records": (1, 1_000_000),
    "max_svg_nodes": (1, 2_000),
    "max_svg_edges": (1, 10_000),
    "svg_canvas_max_width": (400, 16_000),
    "svg_canvas_max_height": (300, 16_000),
    "max_tm7_threats": (1, 100_000),
    "max_core_bundle_kb": (64, 1_048_576),
})


@dataclass(frozen=True, slots=True)
class Limits:
    max_processes: int = 400
    max_entry_points: int = 16000
    max_flows: int = 32000
    max_threats: int = 16000
    max_query_rows: int = 50000
    max_evidence_refs_per_element: int = 16
    max_render_nodes: int = 240
    max_data_stores: int = 400
    max_external_entities: int = 400
    max_boundaries: int = 400
    max_assets: int = 5000
    max_roles: int = 200
    max_assumptions: int = 600
    max_pieces: int = 64
    min_piece_elements: int = 1
    max_threats_per_piece: int = 2000
    max_evidence_refs_per_threat: int = 12
    max_mitigation_refs_per_threat: int = 12
    max_link_depth: int = 32
    max_callee_queries: int = 1024
    max_owasp_records: int = 16000
    max_declaration_records: int = 20000
    max_svg_nodes: int = 240
    max_svg_edges: int = 600
    svg_canvas_max_width: int = 6400
    svg_canvas_max_height: int = 4800
    max_tm7_threats: int = 16000
    max_core_bundle_kb: int = 32768

    def __post_init__(self) -> None:
        for item in fields(self):
            low, high = LIMIT_RANGES[item.name]
            value = getattr(self, item.name)
            _require(type(value) is int and low <= value <= high,
                     f"{item.name} must be an integer from {low} to {high}")


@dataclass(frozen=True, slots=True)
class LaneResult:
    """What a lane returns. ``gaps`` are ``producer-gap/1`` records (``interchange.producer_gap``)."""
    facts: tuple[Fact, ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    ledger: tuple[InputLedgerRow, ...] = ()
    unknowns: tuple[Unknown, ...] = ()


def merge_evidence(*groups: tuple[EvidenceRef, ...], limit: int) -> tuple[EvidenceRef, ...]:
    """Deduplicate citations, strongest basis first, then by reference id, bounded by ``limit``."""
    unique: dict[str, EvidenceRef] = {}
    for item in sorted((item for group in groups for item in group),
                       key=lambda item: (BASIS_PRECEDENCE.index(item.basis), item.rule), reverse=True):
        unique[item.ref] = item  # the strongest reading of one reference wins, whatever the arrival order
    ordered = sorted(unique.values(), key=lambda item: (BASIS_PRECEDENCE.index(item.basis), item.ref))
    return tuple(ordered[:limit])


def strongest(*bases: Basis) -> Basis:
    return min(bases, key=BASIS_PRECEDENCE.index)


def sorted_records(records: Any) -> list[Any]:
    """Published arrays are sorted by ``id`` (or ``ref`` for evidence), never by arrival order."""
    return sorted(records, key=lambda item: getattr(item, "id", None) or getattr(item, "ref"))
