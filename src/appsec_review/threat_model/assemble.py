"""DFD assembly of the generated threat model (T-107, step ``assembly.dfd``).

Joins lane facts into elements, flows, trust boundaries, entry points and actors; everything that
does not join becomes an ``Unknown``. Design: docs/architecture/dfd-and-threat-model-generation.md
sections 6.2, 6.3, 6.4 and 7.1. ``assemble`` is a pure function: no file, no shard, no model. Names
that come from the target (artifact, library and path names) are carried as values only; every id is
derived from native identities.

Rules, in the order they are applied:

- Process facts of one native identity are one process element. Libraries fold into the processes
  they link into, transitively; a library that reaches no process is not an element but a
  ``runtime_role_unknown``. A link's ``output`` identity names every process or library of that
  identity other than the linking library itself (a process and a library may share an identity).
- Where the captured builds' own records say which of them compiled the lines of an interaction
  (``build_presence``), that decides: every program of a build that has the lines owns the site, in
  the subsystem that lists the file or its kind of module, and a program whose build left the lines
  out never does. Lines every build left out have no program. A condition the records do not settle
  gives the site away only when a single program is possible and no build is known to leave it out.
  Each of these groups is counted in a gap of its own, and ``shared_entry_point_count`` says how many
  entry points of a process are the same code in another program.
- Any other interaction fact is owned through the first of four rules that matches any process or library:
  equal ``build_unit_id``, equal CodeQL scope (the capture of the program's own build), its ``path``
  among the ``source_paths`` or, for a program whose build only recorded its files as a whole, the
  ``unit_source_paths``, the longest ``source_roots`` prefix of its ``path``. Every process or
  library matching at that rule owns it, and a library stands for the processes it folds into. A
  build unit often holds several artifacts, so a build-unit or scope match is narrowed to the
  matched candidates that list the ``path`` among their ``source_paths`` when any does. Each flow
  records the weakest rule among its sites in ``attributes["ownership"]`` (``build_presence``, then
  ``source_path``, ``build_unit`` and ``source_root``), so a reader sees when a flow rests on unit-wide
  attribution. Unit, scope, ``unit_source_paths`` and root only say where a file may be, so they give
  a site away only when every match leads to the same programs. When several programs could be
  meant the site is undecided: it belongs to none of them, has no flow, and is counted once in a gap
  of its own. A thing with ``sources_unknown`` matches by none of these. A fact that reaches no
  process this way is unowned; unowned facts are counted per interaction and first path segment in
  ``flow_endpoint_unresolved`` unknowns, and all together in one ``location_unresolved`` gap.
- An owned interaction with a boundary rule yields an external entity per process and external key,
  one flow per process, entity and interaction, and one boundary per process and boundary kind. A
  boundary is built only from the flows that cross it, after the flow bound was applied, so it never
  exists without one. An interaction without a boundary rule yields a data store, a flow without a
  crossing and a ``datastore_unidentified`` unknown.
- A named peer that comes from a package stands only for code in the language of its ecosystem, below
  the directory of a manifest that lists it. Everything else gets the generic peer of the interaction.
- Entry points are the owned inbound interaction sites, one per site and owning process. A handler
  declared for a logged-in user is described from the server's side. In a program that alone contains
  handlers fed by a server, while another alone contains handlers for users, the declared sender is
  kept and marked as more likely that server, and an unknown says why.
- An actor is offered per external entity with the attacker positions the crosswalk lists for the
  templates of its flows. They are candidates for a reader; nothing here asserts a position.
- An asset is held by what the evidence ties it to (``_resolve_holder_elements``), or by nothing. The
  builds' records decide for the places it cites as they do for interactions, so each program whose
  build has one of them holds it. An assumption that is about nothing known has no subject. Both are
  counted in a gap; neither is given to an element picked by its id.
- At a limit the most important records stay (assets: what a program holds and secrets before
  application data; flows and entry points: those outsiders reach first), and the gap counts the
  kinds left out.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Container, Iterable, Mapping, Sequence

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model.contract import (
    CAPTURE_OTHER_LANGUAGE, CAPTURE_UNCONFIRMED,
    BASIS_PRECEDENCE, Actor, Asset, AssetKind, AssetSensitivity, Assumption, AssumptionCategory, AssumptionState,
    AuthProof, Basis, Boundary, BoundaryKind, Element, ElementKind, EntryPoint, EvidenceRef, Fact, FactKind, Flow,
    HoldersIncomplete, Interaction, LaneResult, Limits, NameBasis, Role, RoleKind, SecurityProperty, SystemPiece, TrustLevel, Unknown, UnknownKind,
    canonical, element_id, merge_evidence, strongest, unknown,
)
from appsec_review.threat_model.control_places import PlacesByFile, cited_operation, concerning, judged_places
from appsec_review.threat_model.languages import module_stem, runtime_family
from appsec_review.threat_model.reference import Reference
from appsec_review.threat_model.view import truncated_gap

PROCESS_BOUND = "assembly.max_processes"
DATA_STORE_BOUND = "assembly.max_data_stores"
EXTERNAL_ENTITY_BOUND = "assembly.max_external_entities"
FLOW_BOUND = "assembly.max_flows"
BOUNDARY_BOUND = "assembly.max_boundaries"
ENTRY_POINT_BOUND = "assembly.max_entry_points"
ASSET_BOUND = "assembly.max_assets"
UNPLACED_ASSETS_SCOPE = "assembly.assets_without_holder"
PARTLY_HELD_SCOPE = "assembly.assets_with_partly_settled_holders"
OPEN_LIST_HELD_SCOPE = "assembly.assets_with_open_project_lists"
UNTIED_ASSUMPTIONS_SCOPE = "assembly.assumptions_without_subject"
ROLE_BOUND = "assembly.max_roles"
ASSUMPTION_BOUND = "assembly.max_assumptions"
UNOWNED_SCOPE = "assembly.unowned_interactions"
SHARED_BUILD_SCOPE = "assembly.build_wide_interactions"
UNSETTLED_SCOPE = "assembly.interactions_with_unsettled_build"
PARTLY_SETTLED_SCOPE = "assembly.interactions_with_partly_settled_build"
NOT_COMPILED_SCOPE = "assembly.interactions_no_build_compiled"
BUILD_STATE_SCOPE = "assembly.programs_with_unknown_build_state"
OLDER_ASSEMBLY_SCOPE = "assembly.older_working_file"
MAX_GAP_FILES = 50  # files one of these gaps names
SOURCE_FILES_BOUND = "assembly.source_files"
FILES_WITHOUT_PROGRAM_SCOPE = "assembly.files_without_program"
SOURCE_FILES_SHARE = 4  # the programs' file lists take at most this part of ``max_core_bundle_kb``
INBOUND, OUTBOUND = "inbound", "outbound"
# How an interaction site was attributed to its processes, strongest first. A flow records the
# weakest rule among its sites in ``attributes["ownership"]``.
BUILD_PRESENCE, SOURCE_PATH, BUILD_UNIT, SOURCE_ROOT = "build_presence", "source_path", "build_unit", "source_root"
OWNERSHIP = (BUILD_PRESENCE, SOURCE_PATH, BUILD_UNIT, SOURCE_ROOT)
# Why a site has no owner although programs could contain it.
UNDECIDED = "undecided"  # several programs could contain the site and nothing says which
UNSETTLED = "unsettled"  # the records of the builds that read the file do not say whether they have the lines
NOT_COMPILED = "not_compiled"  # every captured build left the lines out
WITHOUT_OWNER = frozenset({UNDECIDED, UNSETTLED, NOT_COMPILED})
OPEN_LIST = "open_list"  # a project that does not name the file may have it through an entry nobody could follow
_INCOMPLETE = {UNSETTLED: HoldersIncomplete.BUILD_RECORDS_UNSETTLED, OPEN_LIST: HoldersIncomplete.PROJECT_FILE_LIST_OPEN}
OF_COMPONENT, WITHOUT_FILE, NOT_SOURCE, IN_NO_PROGRAM = "of_component", "without_file", "not_source", "in_no_program"
_WHY_UNPLACED = (
    (NOT_COMPILED, "For {count} of them no captured build compiled their places."),
    (UNSETTLED, "For {count} of them the builds' records do not say which program has their places."),
    (OF_COMPONENT, "For {count} of them only a component is known, and no captured build is shown to compile a file "
                   "of that component alone."),
    (WITHOUT_FILE, "For {count} of them the evidence names no file."),
    (NOT_SOURCE, "For {count} of them it names only files that are not program source."),
    (IN_NO_PROGRAM, "For {count} of them no program is shown to have their source files."),
)

LOGGED_IN_USER = "logged_in_user"
FROM_A_SERVER = frozenset({"server_only", "other_user_through_server"})
LIKELY_SERVER = "{declared} (declared); in this program more likely the server it connects to"

RESOLVE_LINKS = ("job_artifact_indexing/artifact_relationships", "job_cpp_compiled_analysis/cpp_build_graph")
RESOLVE_FIRST_ELEMENT = ("job_target_catalog/build_units", "job_artifact_indexing/artifact_catalog")
RESOLVE_OWNER = ("job_target_catalog/build_units", "job_artifact_indexing/artifact_catalog",
                 "job_cpp_compiled_analysis/cpp_build_graph", "job_codeql_analysis/codeql_database")
RESOLVE_SENDER = ("job_code_graph_index/code_graph_facts", "job_deployment_inventory/deployment_inventory")
RESOLVE_STORE = ("job_dependency_intelligence/dependency_context", "job_deployment_inventory/deployment_inventory")
RESOLVE_DEPLOYMENT = ("job_deployment_inventory/deployment_inventory",)
RESOLVE_INTERACTIONS = ("job_code_graph_index/code_graph_facts", "job_tree_sitter_ast/tree_sitter_ast")
RESOLVE_CONTROLS = ("job_owasp_control_assessment/owasp_workbench", "job_code_graph_index/code_graph_facts")
STORE_NAMES = {
    Interaction.DATASTORE_QUERY: "Data store queried by {name}",
    Interaction.FILE_WRITE: "Files written by {name}",
    Interaction.SECRET_READ: "Secret store read by {name}",
}
BOUNDARY_LABELS = {
    BoundaryKind.NETWORK: "Network boundary around {name}",
    BoundaryKind.FILE_CONTENT: "Untrusted file boundary around {name}",
    BoundaryKind.LOCAL_USER: "Local user boundary around {name}",
    BoundaryKind.LAUNCH_ENVIRONMENT: "Launch environment boundary around {name}",
    BoundaryKind.PROCESS: "Process isolation boundary around {name}",
    BoundaryKind.DEPLOYMENT_EXPOSURE: "Deployment exposure boundary around {name}",
    BoundaryKind.PRIVILEGE: "Privilege boundary around {name}",
    BoundaryKind.LOADED_CODE: "Dynamic code boundary around {name}",
    BoundaryKind.STORAGE: "Storage boundary enclosing {name}",
    BoundaryKind.SUBSYSTEM: "Subsystem boundary enclosing {name}",
    BoundaryKind.SUPPLY_CHAIN: "Supply-chain boundary around {name}",
}
_BOUNDARY_ALIASES: Mapping[str, BoundaryKind] = {
    **{item.value: item for item in BoundaryKind},
    "ipc": BoundaryKind.PROCESS,
    "container": BoundaryKind.DEPLOYMENT_EXPOSURE,
    "host": BoundaryKind.DEPLOYMENT_EXPOSURE,
    "build_vs_runtime": BoundaryKind.SUPPLY_CHAIN,
    "ci": BoundaryKind.SUPPLY_CHAIN,
    "document_untrusted": BoundaryKind.FILE_CONTENT,
}
_ASSET_KIND_ALIASES: Mapping[str, AssetKind] = {
    **{item.value: item for item in AssetKind},
    "credential": AssetKind.CREDENTIAL_SECRET,
    "credentials": AssetKind.CREDENTIAL_SECRET,
    "secret": AssetKind.CREDENTIAL_SECRET,
    "secrets": AssetKind.CREDENTIAL_SECRET,
    "credentials_and_secrets": AssetKind.CREDENTIAL_SECRET,
    "crypto": AssetKind.CRYPTOGRAPHIC_MATERIAL,
    "key": AssetKind.CRYPTOGRAPHIC_MATERIAL,
    "keys": AssetKind.CRYPTOGRAPHIC_MATERIAL,
    "session": AssetKind.SESSION_TOKEN,
    "token": AssetKind.SESSION_TOKEN,
    "session_and_tokens": AssetKind.SESSION_TOKEN,
    "data": AssetKind.APPLICATION_DATA,
    "persistent_data": AssetKind.APPLICATION_DATA,
    "configuration": AssetKind.CONFIGURATION_POLICY,
    "config": AssetKind.CONFIGURATION_POLICY,
    "policy": AssetKind.CONFIGURATION_POLICY,
    "execution": AssetKind.CODE_EXECUTION_INTEGRITY,
    "binary": AssetKind.CODE_EXECUTION_INTEGRITY,
    "application_binary": AssetKind.CODE_EXECUTION_INTEGRITY,
    "code": AssetKind.CODE_EXECUTION_INTEGRITY,
    "audit": AssetKind.AUDIT_TELEMETRY,
    "log": AssetKind.AUDIT_TELEMETRY,
    "logs": AssetKind.AUDIT_TELEMETRY,
    "telemetry": AssetKind.AUDIT_TELEMETRY,
    "audit_and_logs": AssetKind.AUDIT_TELEMETRY,
}
_SENSITIVITY_ALIASES: Mapping[str, AssetSensitivity] = {
    **{item.value: item for item in AssetSensitivity},
    "restricted": AssetSensitivity.RESTRICTED_SECRET,
    "secret": AssetSensitivity.RESTRICTED_SECRET,
    "critical": AssetSensitivity.RESTRICTED_SECRET,
    "high": AssetSensitivity.RESTRICTED_SECRET,
    "medium": AssetSensitivity.CONFIDENTIAL,
    "low": AssetSensitivity.INTERNAL,
    "public": AssetSensitivity.UNCLASSIFIED,
    "unknown": AssetSensitivity.UNCLASSIFIED,
}
_PROPERTY_ALIASES: Mapping[str, SecurityProperty] = {
    **{item.value: item for item in SecurityProperty},
    "c": SecurityProperty.CONFIDENTIALITY,
    "i": SecurityProperty.INTEGRITY,
    "a": SecurityProperty.AVAILABILITY,
}
_ROLE_KIND_ALIASES: Mapping[str, RoleKind] = {
    **{item.value: item for item in RoleKind},
    "external_user": RoleKind.UNAUTHENTICATED_EXTERNAL,
    "external_unauthenticated": RoleKind.UNAUTHENTICATED_EXTERNAL,
    "anonymous": RoleKind.UNAUTHENTICATED_EXTERNAL,
    "public": RoleKind.UNAUTHENTICATED_EXTERNAL,
    "user": RoleKind.AUTHENTICATED_USER,
    "external_authenticated": RoleKind.AUTHENTICATED_USER,
    "administrator": RoleKind.PRIVILEGED_ADMINISTRATOR,
    "admin": RoleKind.PRIVILEGED_ADMINISTRATOR,
    "service_account": RoleKind.SERVICE_IDENTITY,
    "internal_service": RoleKind.SERVICE_IDENTITY,
    "service": RoleKind.SERVICE_IDENTITY,
    "operator": RoleKind.LOCAL_OPERATOR,
    "cli_user": RoleKind.LOCAL_OPERATOR,
    "ci_runner": RoleKind.BUILD_AUTOMATION,
    "operator_ci": RoleKind.BUILD_AUTOMATION,
    "ci": RoleKind.BUILD_AUTOMATION,
    "build": RoleKind.BUILD_AUTOMATION,
    "external_service": RoleKind.THIRD_PARTY_SYSTEM,
    "idp": RoleKind.THIRD_PARTY_SYSTEM,
    "partner": RoleKind.THIRD_PARTY_SYSTEM,
}
_TRUST_ALIASES: Mapping[str, TrustLevel] = {
    **{item.value: item for item in TrustLevel},
    "semi_trusted": TrustLevel.AUTHENTICATED,
    "partially_trusted": TrustLevel.AUTHENTICATED,
    "elevated": TrustLevel.PRIVILEGED,
    "admin": TrustLevel.PRIVILEGED,
    "internal": TrustLevel.SYSTEM_INTERNAL,
    "trusted": TrustLevel.SYSTEM_INTERNAL,
    "external": TrustLevel.UNTRUSTED,
    "anonymous": TrustLevel.UNTRUSTED,
}
_ASSUMPTION_CATEGORY_ALIASES: Mapping[str, AssumptionCategory] = {
    **{item.value: item for item in AssumptionCategory},
    "deployment": AssumptionCategory.DEPLOYMENT_ENVIRONMENT,
    "runtime_environment": AssumptionCategory.DEPLOYMENT_ENVIRONMENT,
    "environment": AssumptionCategory.DEPLOYMENT_ENVIRONMENT,
    "cryptography": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
    "secrets_management": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
    "crypto": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
    "keys": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
    "authentication": AssumptionCategory.IDENTITY_AUTHENTICATION,
    "authorization": AssumptionCategory.IDENTITY_AUTHENTICATION,
    "identity": AssumptionCategory.IDENTITY_AUTHENTICATION,
    "storage": AssumptionCategory.DATA_PROTECTION,
    "persistence": AssumptionCategory.DATA_PROTECTION,
    "supply_chain": AssumptionCategory.EXTERNAL_DEPENDENCY,
    "dependency": AssumptionCategory.EXTERNAL_DEPENDENCY,
    "audit": AssumptionCategory.OBSERVABILITY_AUDIT,
    "logging": AssumptionCategory.OBSERVABILITY_AUDIT,
    "telemetry": AssumptionCategory.OBSERVABILITY_AUDIT,
}
_ASSUMPTION_STATE_ALIASES: Mapping[str, AssumptionState] = {
    **{item.value: item for item in AssumptionState},
    "verified": AssumptionState.EVIDENCE_SUPPORTED,
    "corroborated": AssumptionState.EVIDENCE_SUPPORTED,
    "declared": AssumptionState.UNVERIFIED_STATIC_SCOPE,
    "unverified": AssumptionState.UNVERIFIED_STATIC_SCOPE,
    "contradicted": AssumptionState.CONTRADICTED_BY_EVIDENCE,
}
_EXTERNAL_REPUDIATION_BOUNDARIES = frozenset({
    BoundaryKind.NETWORK, BoundaryKind.PRIVILEGE, BoundaryKind.SUPPLY_CHAIN,
})
_THIRD_PARTY_PREFIXES = ("third_party/", "vendor/", "node_modules/", "external/", "submodules/")
_SUBSYSTEM_BUCKETS: tuple[tuple[str, str, frozenset[str]], ...] = (
    (
        "ingress_protocol",
        "Network Ingress and Protocol",
        frozenset({
            "request", "protocol", "router", "route", "handler", "endpoint", "http",
            "rpc", "grpc", "socket", "listener", "gateway", "ingress", "api", "net",
            "controller", "serve", "server", "clientserver", "accept", "conn", "connection",
        }),
    ),
    (
        "auth_session",
        "Authentication and Session",
        frozenset({
            "auth", "authn", "authz", "authenticate", "authentication", "authorize",
            "authorization", "login", "logout", "session", "token", "jwt",
            "oauth", "oidc", "rbac", "acl", "credential", "identity", "sso", "saml",
        }),
    ),
    (
        "archive_codec",
        "Archive and Payload Processing",
        frozenset({
            "archive", "bundle", "compress", "decompress", "codec", "parser", "parse",
            "serde", "marshal", "unmarshal", "upload", "extract", "tar", "zip", "pack",
        }),
    ),
    (
        "storage_persistence",
        "Storage and File Transfer",
        frozenset({
            "store", "storage", "repo", "repository", "db", "database", "dao", "cache",
            "persist", "persistence", "ledger", "journal", "vault", "receiver", "recv",
            "sender", "transfer", "fileio",
        }),
    ),
    (
        "worker_execution",
        "Worker and Command Execution",
        frozenset({
            "worker", "job", "task", "exec", "spawn", "runner", "plugin", "hook",
            "maintenance", "cron", "sync", "util", "utils", "admin", "daemon",
        }),
    ),
)
_SUBSYSTEM_TITLES: Mapping[str, str] = {
    **{key: title for key, title, _ in _SUBSYSTEM_BUCKETS},
    "core_logic": "Core Application Logic",
}
_SUBSYSTEM_ORDER: tuple[str, ...] = (*(key for key, _, _ in _SUBSYSTEM_BUCKETS), "core_logic")
_GLUE_STEMS = frozenset({"main", "init", "app", "bootstrap", "cli", "config", "env", "common", "types"})
_PROOF_FLOW_DATA: Mapping[AuthProof, str] = {
    AuthProof.IDENTITY: "Caller credential verification",
    AuthProof.SHARED_KEY: "Check that the client holds a shared key (not who the user is)",
    AuthProof.PEER_CERTIFICATE: "Check of the other side's certificate (not who the user is)",
}
_PROOF_NAMES: Mapping[AuthProof, str] = {
    AuthProof.SHARED_KEY: "a key that clients must share",
    AuthProof.PEER_CERTIFICATE: "the other side's certificate",
}
_HIGH_LEVEL_FLOW_DATA: Mapping[Interaction, str] = {
    Interaction.NETWORK_LISTEN: "Inbound listener binding",
    Interaction.NETWORK_RECEIVE: "Inbound network payload",
    Interaction.HTTP_REQUEST_HANDLE: "Inbound HTTP request payload",
    Interaction.RPC_HANDLE: "Inbound RPC request payload",
    Interaction.NETWORK_CONNECT: "Outbound peer connection",
    Interaction.NETWORK_SEND: "Outbound network response",
    Interaction.AUTH_VERIFY: _PROOF_FLOW_DATA[AuthProof.IDENTITY],
    Interaction.SECRET_READ: "Secret and key material read",
    Interaction.DESERIALIZE: "Structured payload deserialization",
    Interaction.FILE_READ: "Local file and archive read",
    Interaction.FILE_WRITE: "Processed file and state write",
    Interaction.DATASTORE_QUERY: "Persistent datastore query",
    Interaction.CODE_LOAD: "Dynamic module load",
    Interaction.PROCESS_SPAWN: "Child command execution",
    Interaction.ENVIRONMENT_READ: "Process environment read",
    Interaction.ARGUMENT_READ: "Startup CLI arguments",
    Interaction.LOCAL_IPC: "Local IPC message",
    Interaction.PRIVILEGE_CHANGE: "Process privilege transition",
}


def _is_third_party_module(path: str) -> bool:
    norm = path.strip().replace("\\", "/").lstrip("./").lower()
    return any(norm.startswith(prefix) or f"/{prefix}" in norm for prefix in _THIRD_PARTY_PREFIXES)


def _classify_subsystem_module(path: str) -> str:
    norm = path.strip().replace("\\", "/").lstrip("./")
    parts = [p for p in norm.split("/") if p]
    filename = parts[-1] if parts else norm
    stem = filename.rsplit(".", 1)[0]
    stem_tokens = frozenset(re.findall(r"[a-z0-9]+", stem.lower()))
    for key, _, vocab in _SUBSYSTEM_BUCKETS:
        if stem_tokens & vocab:
            return key
    dir_tokens = frozenset(tok for seg in parts[:-1] for tok in re.findall(r"[a-z0-9]+", seg.lower()))
    for key, _, vocab in _SUBSYSTEM_BUCKETS:
        if dir_tokens & vocab:
            return key
    if stem_tokens and stem_tokens <= _GLUE_STEMS:
        return "__glue__"
    return "core_logic"


def _library_subsystem_preference(lib_name: str) -> str | None:
    low = lib_name.lower()
    if any(tok in low for tok in ("zlib", "lz4", "zstd", "bz2", "archive", "tar", "zip", "json", "xml", "yaml", "protobuf")):
        return "archive_codec"
    if any(tok in low for tok in ("jwt", "oauth", "oidc", "crypto", "ssl", "tls", "sodium", "pam", "krb")):
        return "auth_session"
    if any(tok in low for tok in ("sql", "sqlite", "pq", "postgres", "mysql", "redis", "mongo", "rocksdb", "leveldb")):
        return "storage_persistence"
    if any(tok in low for tok in ("curl", "http", "grpc", "nghttp", "uv", "asio", "event")):
        return "ingress_protocol"
    return None


@dataclass(frozen=True, slots=True)
class Assembly:
    """The joined model. ``gaps`` holds only the gaps assembly created; lane gaps are the caller's."""
    elements: tuple[Element, ...] = ()
    flows: tuple[Flow, ...] = ()
    boundaries: tuple[Boundary, ...] = ()
    entry_points: tuple[EntryPoint, ...] = ()
    actors: tuple[Actor, ...] = ()
    unknowns: tuple[Unknown, ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    assets: tuple[Asset, ...] = ()
    roles: tuple[Role, ...] = ()
    assumptions: tuple[Assumption, ...] = ()
    pieces: tuple[SystemPiece, ...] = ()
    supplied_documents: tuple[str, ...] = ()
    # Every file behind a flow or asset whose bounded evidence list does not show them all.
    evidence_files: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # Every operation (``path:line``) of a flow whose bounded evidence list does not show them all.
    flow_operations: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # The locations a flow would cite without control results, when those changed its citations: they
    # decide which operations are shown, never which piece a program belongs to.
    unweighted_locations: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


# Every new working file has them; a file that older code left in a continued attempt may not.
OPTIONAL_ASSEMBLY_FIELDS = frozenset({"flow_operations", "unweighted_locations"})


@dataclass(frozen=True, slots=True)
class _Thing:
    """The facts of one process or library identity, merged."""
    kind: FactKind
    key: bytes
    identity: Any
    name: str
    facts: tuple[Fact, ...]
    units: frozenset[str]
    paths: frozenset[str]
    roots: frozenset[str]
    scopes: frozenset[str] = frozenset()
    unit_paths: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class _Site:
    """The facts of one interaction identity, merged."""
    identity: Any
    interaction: Interaction
    path: str | None
    build_unit_id: str | None
    component_id: str | None
    source_class: str | None
    enclosing_symbol: str | None
    basis: Basis
    evidence: tuple[EvidenceRef, ...]
    scope_id: str | None = None
    proof: AuthProof = AuthProof.IDENTITY  # what an ``auth_verify`` shows about the other side
    presence: Mapping[str, Any] | None = None  # which captured builds have the lines; None: no build read the file


@dataclass(frozen=True, slots=True)
class _NamedPeer:
    """A declared or observed data store or external entity from ``DATA_STORE`` / ``EXTERNAL_ENTITY`` facts."""
    element: Element
    subtype: str
    build_unit_id: str | None
    path: str | None
    runtimes: frozenset[str] | None = None  # languages of a package's ecosystems; None: not from a package
    manifest_dirs: frozenset[str] = frozenset()  # directories, ending in "/", whose manifests list the package


@dataclass(slots=True)
class _Crossing:
    """One flow in the making: a process, the peer element beyond it and the sites that show it."""
    process: str
    peer: str
    peer_kind: ElementKind
    peer_name: str
    peer_attributes: Mapping[str, Any]
    interaction: Interaction
    direction: str
    boundary_kind: BoundaryKind | None
    boundary_id: str | None = None
    boundary_inside: tuple[str, ...] = ()
    extra_crosses: tuple[str, ...] = ()
    named_peer: bool = False
    flow_data: str | None = None
    sites: list[_Site] = field(default_factory=list)
    ownership: list[str] = field(default_factory=list)


def bounded_evidence(references: Iterable[EvidenceRef], limit: int) -> tuple[EvidenceRef, ...]:
    """``merge_evidence`` made independent of arrival order when one reference has two readings."""
    ordered = sorted(references, key=lambda item: (BASIS_PRECEDENCE.index(item.basis), item.rule, canonical(item)),
                     reverse=True)  # merge_evidence keeps the last of equal references: the strongest
    return merge_evidence(tuple(ordered), limit=limit)


def _rank(basis: Basis, identity: str) -> tuple[int, str]:
    return (BASIS_PRECEDENCE.index(basis), identity)


def _texts(values: Any) -> frozenset[str]:
    if isinstance(values, str):
        return frozenset((values,))
    return frozenset(item for item in values or () if isinstance(item, str))


def _nonempty_texts(values: Any) -> frozenset[str]:
    if isinstance(values, str):
        return frozenset((values,)) if values.strip() else frozenset()
    return frozenset(item for item in values or () if isinstance(item, str) and item.strip())


def _norm_token(value: Any) -> str:
    return str(value).strip().lower().replace("-", "_").replace(" ", "_") if isinstance(value, str) else ""


def _parse_boundary_kind(value: Any, default: BoundaryKind | None = None) -> BoundaryKind | None:
    return _BOUNDARY_ALIASES.get(_norm_token(value), default)


def _parse_asset_kind(value: Any, default: AssetKind = AssetKind.APPLICATION_DATA) -> AssetKind:
    return _ASSET_KIND_ALIASES.get(_norm_token(value), default)


def _parse_sensitivity(value: Any, default: AssetSensitivity = AssetSensitivity.CONFIDENTIAL) -> AssetSensitivity:
    return _SENSITIVITY_ALIASES.get(_norm_token(value), default)


def _parse_cia(value: Any, default: tuple[SecurityProperty, ...]) -> tuple[SecurityProperty, ...]:
    if isinstance(value, (list, tuple, set, frozenset)):
        picked = {_PROPERTY_ALIASES[k] for item in value if (k := _norm_token(item)) in _PROPERTY_ALIASES}
        ordered = tuple(prop for prop in SecurityProperty if prop in picked)
        if ordered:
            return ordered
    return default


def _parse_role_kind(value: Any, default: RoleKind = RoleKind.UNAUTHENTICATED_EXTERNAL) -> RoleKind:
    return _ROLE_KIND_ALIASES.get(_norm_token(value), default)


def _parse_trust_level(value: Any, default: TrustLevel = TrustLevel.UNTRUSTED) -> TrustLevel:
    return _TRUST_ALIASES.get(_norm_token(value), default)


def _parse_assumption_category(
    value: Any, default: AssumptionCategory = AssumptionCategory.TRUST_BOUNDARY,
) -> AssumptionCategory:
    return _ASSUMPTION_CATEGORY_ALIASES.get(_norm_token(value), default)


def _parse_assumption_state(value: Any, *, only_declared: bool) -> AssumptionState:
    parsed = _ASSUMPTION_STATE_ALIASES.get(_norm_token(value), AssumptionState.UNVERIFIED_STATIC_SCOPE)
    if only_declared and parsed is AssumptionState.EVIDENCE_SUPPORTED:
        return AssumptionState.UNVERIFIED_STATIC_SCOPE
    return parsed


def _fact_components(facts: Sequence[Fact]) -> tuple[str, ...]:
    found: set[str] = set()
    for fact in facts:
        found.update(_nonempty_texts(fact.attributes.get("component_ids")))
        found.update(_nonempty_texts(fact.attributes.get("component_id")))
    return tuple(sorted(found))


def _basis_preserving_declared(facts: Sequence[Fact]) -> Basis:
    bases = tuple(fact.basis for fact in facts)
    if bases and all(item is Basis.DECLARED for item in bases):
        return Basis.DECLARED
    return strongest(*bases)


def _grouped(facts: Sequence[Fact], kind: FactKind) -> dict[bytes, tuple[Fact, ...]]:
    groups: dict[bytes, list[Fact]] = {}
    for fact in facts:
        if fact.kind is kind:
            groups.setdefault(canonical(fact.native_identity), []).append(fact)
    return {key: tuple(sorted(groups[key], key=canonical)) for key in sorted(groups)}


def _things(facts: Sequence[Fact], kind: FactKind) -> dict[bytes, _Thing]:
    things = {}
    for key, group in _grouped(facts, kind).items():
        units = frozenset(unit for fact in group if isinstance(unit := fact.attributes.get("build_unit_id"), str))
        listed = [frozenset().union(*(_texts(fact.attributes.get(name)) for fact in group))
                  for name in ("source_paths", "source_roots", "codeql_scope_ids", "unit_source_paths")]
        things[key] = _Thing(kind, key, group[0].native_identity, min(fact.name for fact in group), group, units,
                             *listed)
    return things


def _sites(facts: Sequence[Fact], limit: int) -> list[_Site]:
    sites = []
    for group in _grouped(facts, FactKind.INTERACTION).values():
        lead = min(group, key=lambda fact: (BASIS_PRECEDENCE.index(fact.basis), canonical(fact)))
        read = lead.attributes.get
        comp = read("component_id") if isinstance(read("component_id"), str) else None
        scope = lead.native_identity.get("scope_id") if isinstance(lead.native_identity, Mapping) else None
        sites.append(_Site(lead.native_identity, Interaction(read("interaction")), read("path"), read("build_unit_id"),
                           comp, read("source_class"), read("enclosing_symbol"),
                           strongest(*(fact.basis for fact in group)),
                           bounded_evidence((item for fact in group for item in fact.evidence), limit),
                           scope if isinstance(scope, str) else None, AuthProof(read("proves", AuthProof.IDENTITY)),
                           read("build_presence")))
    return sites


def _folds(processes: Mapping[bytes, _Thing], libraries: Mapping[bytes, _Thing],
           facts: Sequence[Fact]) -> dict[bytes, frozenset[bytes]]:
    """Library key to the keys of the processes it links into, directly or through other libraries."""
    edges: dict[bytes, set[bytes]] = {}
    for fact in facts:
        if fact.kind is FactKind.LINK and "input" in fact.attributes and "output" in fact.attributes:
            source, target = canonical(fact.attributes["input"]), canonical(fact.attributes["output"])
            if source in libraries:
                edges.setdefault(source, set()).add(target)
    folds = {}
    for library in libraries:
        seen, pending, reached = {library}, [library], set()
        while pending:
            for target in sorted(edges.get(pending.pop(), ())):
                if target in processes:
                    reached.add(target)
                if target in libraries and target not in seen:  # a cycle ends here
                    seen.add(target)
                    pending.append(target)
        folds[library] = frozenset(reached)
    return folds


_SYNTHETIC_RUNTIME_LABELS: Mapping[str, str] = {
    "python": "Python",
    "javascript": "JavaScript",
    "ruby": "Ruby",
    "php": "PHP",
    "shell": "Shell",
}
_SHARED_NATIVE_HEADER_DIRS = frozenset({"include", "inc", "headers"})


_OUTSIDE_BOUNDARIES = frozenset({BoundaryKind.NETWORK, BoundaryKind.SUPPLY_CHAIN})
_SENSITIVE = frozenset({AssetSensitivity.RESTRICTED_SECRET, AssetSensitivity.CONFIDENTIAL})


def _evidence_path(ev: EvidenceRef) -> str | None:
    return ev.locator.split(":", 1)[0] if ev.kind == "index_entity" and ev.locator else None


def evidence_files(evidence: Iterable[EvidenceRef]) -> frozenset[str]:
    """The source files the evidence points into, with ``/`` separators."""
    return frozenset(path.replace("\\", "/") for path in map(_evidence_path, evidence) if path)


# Package ecosystem (package URL type or registry name) to the language of the code that uses it.
_ECOSYSTEM_RUNTIMES: Mapping[str, str] = {
    "pypi": "python", "pip": "python", "conda": "python",
    "npm": "javascript", "yarn": "javascript",
    "maven": "jvm", "gradle": "jvm",
    "nuget": "dotnet",
    "golang": "go", "go": "go",
    "gem": "ruby", "rubygems": "ruby",
    "composer": "php", "packagist": "php",
    "cargo": "native", "crates.io": "native", "conan": "native", "vcpkg": "native",
}


# Whether the code of a process is in a build the review captured (element attribute ``reviewed_builds``).
IN_REVIEWED_BUILDS = "included"
NOT_IN_REVIEWED_BUILDS = "not_included"
REVIEWED_BUILDS_UNKNOWN = "unknown"

_REMOTE_PEER = "remote_network_peer"
_REMOTE_SENDERS = frozenset({
    "remote", "unauthenticated_remote", LOGGED_IN_USER, "other_user_through_server", "server_only"})


def remote_sender(source_class: str | None) -> bool:
    """Whether an entry point's data is stated to come from another machine or another user."""
    sender, _, note = (source_class or "").partition(" (")
    return sender in _REMOTE_SENDERS and not note.startswith("possible")


def possible_remote_sender(source_class: str | None) -> bool:
    return (source_class or "").partition(" (")[0] in _REMOTE_SENDERS and not remote_sender(source_class)


def takes_remote_input(reference: Reference, interaction: Interaction) -> bool:
    """Whether the interaction itself is the receipt of something another machine sent."""
    rule = reference.boundary_for(interaction)
    return rule is not None and rule.direction == "inbound" and (
        rule.boundary_kind is BoundaryKind.NETWORK or rule.external_key == _REMOTE_PEER)


def contacts_other_machine(reference: Reference, interaction: Interaction) -> bool:
    rule = reference.boundary_for(interaction)
    return rule is not None and rule.boundary_kind is BoundaryKind.NETWORK


_CAPTURE_DOUBTS = {
    CAPTURE_OTHER_LANGUAGE: "the captured build of its build unit has no code in its language",
    CAPTURE_UNCONFIRMED: "the records of its build unit's captured build do not settle whether it is in it",
}


def _reviewed_builds(
        processes: Mapping[bytes, _Thing], reachable: Container[bytes]) -> dict[bytes, tuple[str, str | None]]:
    """For each process whether its code is in a reviewed build and, when that is unknown, why.

    Only the program's own build unit can say no: it was captured and the program is not in the
    capture. The build of another program says nothing, because a build that failed or was not tried
    looks the same. A ``reachable`` program (it takes remote input, contacts another machine, whose
    replies it then receives, or has a stated deployment) runs somewhere, so its absence from one
    capture settles nothing either.
    """
    def state(key: bytes, thing: _Thing) -> tuple[str, str | None]:
        matches = {str(found) for fact in thing.facts if (found := fact.attributes.get("capture_match"))}
        if any(fact.attributes.get("built") is True
               or fact.attributes.get("codeql_scope_ids") and not fact.attributes.get("capture_match")
               for fact in thing.facts):
            return IN_REVIEWED_BUILDS, None
        if not thing.units:
            return REVIEWED_BUILDS_UNKNOWN, "no build unit is recorded for it"
        if not matches:
            return REVIEWED_BUILDS_UNKNOWN, "no build of its own build unit was captured"
        if doubts := sorted(matches & _CAPTURE_DOUBTS.keys()):
            return REVIEWED_BUILDS_UNKNOWN, _CAPTURE_DOUBTS[doubts[0]]
        if key in reachable:
            return REVIEWED_BUILDS_UNKNOWN, "the captured build of its build unit does not have it, but it takes " \
                                            "remote input, contacts another machine or has a stated deployment"
        return NOT_IN_REVIEWED_BUILDS, None

    return {key: state(key, thing) for key, thing in processes.items()}


def _program_of(key: bytes, thing: _Thing) -> bytes:
    """A subsystem of a split program stands for that program when programs are told apart."""
    split = isinstance(thing.identity, Mapping) and {"parent", "subsystem"} <= thing.identity.keys()
    return canonical(thing.identity["parent"]) if split else key


def _without_sources(thing: _Thing) -> bool:
    """Whether nothing ties the thing to source files, so its build says nothing about it either."""
    return all(fact.attributes.get("sources_unknown") is True for fact in thing.facts)


class _Owners:
    """Rule 3: which processes own an interaction site."""

    def __init__(self, processes: Mapping[bytes, _Thing], libraries: Mapping[bytes, _Thing],
                 folds: Mapping[bytes, frozenset[bytes]],
                 non_primary_subsystems: frozenset[bytes] = frozenset()) -> None:
        # Candidates are (kind, key) pairs: a process and a library may share an identity.
        self._reach: dict[tuple[str, bytes], frozenset[bytes]] = {}
        self._by_unit: dict[str, set[tuple[str, bytes]]] = {}
        self._by_path: dict[str, set[tuple[str, bytes]]] = {}
        self._by_root: dict[str, set[tuple[str, bytes]]] = {}
        self._by_comp: dict[str, set[tuple[str, bytes]]] = {}
        self._by_scope: dict[str, set[tuple[str, bytes]]] = {}
        self._by_unit_path: dict[str, set[tuple[str, bytes]]] = {}
        self._scopes: dict[tuple[str, bytes], frozenset[str]] = {}
        self._families: dict[tuple[str, bytes], frozenset[str]] = {}
        self._top_dirs: dict[tuple[str, bytes], frozenset[str] | None] = {}
        self._non_primary = frozenset((FactKind.PROCESS.value, k) for k in non_primary_subsystems)
        self._program = {key: _program_of(key, thing) for key, thing in processes.items()}
        self._captured = frozenset(self._program[key] for key, thing in processes.items() if thing.scopes)
        self._parts: dict[bytes, dict[str, bytes]] = {}  # split program -> its subsystems
        self._primary: dict[bytes, bytes] = {}
        self._list_open = frozenset(self._program[key] for key, thing in processes.items()
                                    if any(fact.attributes.get("project_list_open") is True for fact in thing.facts))
        for key, thing in processes.items():
            if self._program[key] != key:
                self._parts.setdefault(self._program[key], {})[thing.identity["subsystem"]] = key
                if key not in non_primary_subsystems:
                    self._primary[self._program[key]] = key
        for things in (processes, libraries):
            for key, thing in things.items():
                candidate = (thing.kind.value, key)
                self._reach[candidate] = folds[key] if thing.kind is FactKind.LIBRARY else frozenset((key,))
                self._scopes[candidate] = frozenset(thing.scopes)
                self._families[candidate] = frozenset(
                    fam for p in thing.paths if (fam := runtime_family(p)) is not None
                )
                self._top_dirs[candidate] = (
                    None
                    if not thing.paths
                    else frozenset(p.split("/", 1)[0] for p in thing.paths if "/" in p)
                )
                comps = _fact_components(thing.facts)
                units = () if _without_sources(thing) else thing.units
                for index, values in ((self._by_unit, units), (self._by_path, thing.paths),
                                      (self._by_root, thing.roots), (self._by_comp, comps),
                                      (self._by_scope, thing.scopes), (self._by_unit_path, thing.unit_paths)):
                    for value in values:
                        index.setdefault(value, set()).add(candidate)
        self._roots = sorted(self._by_root, key=lambda root: (-len(root), root))
        self._by_module: dict[str, set[tuple[str, bytes]]] = {}
        for path, candidates in self._by_path.items():
            self._by_module.setdefault(module_stem(path), set()).update(candidates)

    def holding(self, paths: Iterable[str], components: Iterable[str],
                presence: Sequence[Mapping[str, Any]] = (),
                open_files: Iterable[str] = ()) -> tuple[frozenset[bytes], str | None]:
        """The processes shown to contain the places something was seen at, and what stays open.

        What the captured builds recorded about the places decides; each program whose build has one
        of them counts. The files decide for places no build recorded. ``UNSETTLED`` with processes
        means that others may have one of the places too; without any it is why there is none.
        ``OPEN_LIST`` means the same for a file no build recorded that is one of the ``open_files``.
        """
        found = {str(item["path"]): [] for item in presence}
        for item in presence:
            path = str(item["path"])
            if (decided := self._of_presence(path, item, lambda path=path: self._of_path(path))) is not None:
                found[path].append(decided)
        decided = [item for items in found.values() for item in items]
        rest = [path for path in paths if not found.get(path)]
        keys = self._holding_files(rest, () if decided else components).union(*(owned for owned, _ in decided))
        if keys:
            open_ = (any(self.unsettled(str(item["path"]), item) for item in presence)
                     or any(self._of_path(path)[1] == UNDECIDED for path in rest if runtime_family(path) is not None))
            return keys, UNSETTLED if open_ else None if frozenset(open_files).isdisjoint(rest) else OPEN_LIST
        reasons = {ownership for _, ownership in decided}
        if reasons - {NOT_COMPILED}:
            return keys, UNSETTLED
        # A cited source file without a build's record may still be in a program.
        elsewhere = any(runtime_family(path) is not None for path in rest)
        return keys, NOT_COMPILED if reasons and not elsewhere else None

    def compiling(self, paths: Iterable[str]) -> frozenset[bytes]:
        """The processes whose captured build compiled one of these files."""
        return frozenset().union(*(
            self._within(program, path) for path in paths
            for candidate in self._by_path.get(path, set()) | self._by_unit_path.get(path, set())
            for scope in self._scopes[candidate] for program in self._of_scope(scope, path) or ()))

    def _holding_files(self, paths: Iterable[str], components: Iterable[str]) -> frozenset[bytes]:
        """The processes shown to contain these source files, else the only one they can belong to.

        A program that lists the file, or the other half of its module (``a/b.h`` of ``a/b.cpp``),
        contains it. Build, source root and component are weaker: they count only when they leave
        one program. Files that are not program source (documents, settings) prove no program.
        """
        code = sorted({path for path in paths if runtime_family(path) is not None})
        for index, values in ((self._by_path, code), (self._by_module, sorted({module_stem(p) for p in code}))):
            listed = self._processes(candidate for value in values for candidate in index.get(value, ()))
            if listed:
                return listed
        found = [self._of_path(path) for path in code]
        if any(ownership == UNDECIDED for _, ownership in found):
            return frozenset()
        possible = frozenset().union(*(owned for owned, _ in found))
        if not possible:
            possible = self._processes(self._narrow_primary({
                candidate for component in components for candidate in self._by_comp.get(component, ())}))
        return possible if len(possible) == 1 else frozenset()

    def is_listed_path(self, path: str | None) -> bool:
        return path is not None and path in self._by_path

    def _compatible(
        self,
        candidates: Iterable[tuple[str, bytes]],
        site_path: str | None,
        *,
        root: str | None = None,
    ) -> set[tuple[str, bytes]]:
        site_family = runtime_family(site_path)
        site_top = (site_path.split("/", 1)[0] if "/" in site_path else "") if site_path is not None else None
        kept: set[tuple[str, bytes]] = set()
        for candidate in candidates:
            cand_families = self._families.get(candidate, frozenset())
            if cand_families and site_family is not None and site_family not in cand_families:
                continue
            if root == "" and site_top is not None:
                top_dirs = self._top_dirs.get(candidate)
                if top_dirs is not None:
                    if top_dirs:
                        if site_top not in top_dirs and site_top not in _SHARED_NATIVE_HEADER_DIRS:
                            continue
                    elif site_top != "" and site_top not in _SHARED_NATIVE_HEADER_DIRS:
                        continue
            kept.add(candidate)
        return kept

    def _narrow_primary(self, candidates: set[tuple[str, bytes]]) -> set[tuple[str, bytes]]:
        if not self._non_primary:
            return candidates
        reduced = candidates - self._non_primary
        return reduced if reduced else candidates

    def _processes(self, candidates: Iterable[tuple[str, bytes]]) -> frozenset[bytes]:
        return frozenset().union(*(self._reach[candidate] for candidate in candidates))

    def _possible(self, candidates: set[tuple[str, bytes]]) -> frozenset[bytes] | None:
        """The processes of candidates that may contain a site; ``None`` when they are different programs."""
        programs = {frozenset(self._program[key] for key in reached)
                    for candidate in candidates if (reached := self._reach[candidate])}
        return self._processes(self._narrow_primary(candidates)) if len(programs) < 2 else None

    def _of_path(self, path: str) -> tuple[frozenset[bytes], str]:
        listing = self._by_path.get(path, set())
        if shown := self._processes(listing):
            return shown, SOURCE_PATH
        built = self._by_unit_path.get(path, set()) - listing
        if built:  # known per build, not per program
            procs = self._possible(built)
            return (frozenset(), UNDECIDED) if procs is None else (procs, BUILD_UNIT)
        if listing:
            return frozenset(), SOURCE_PATH
        for root in self._roots:  # longest first; "" matches only compatible roots
            if path.startswith(root):
                procs = self._possible(self._compatible(self._by_root[root], path, root=root))
                if procs is None:
                    return frozenset(), UNDECIDED
                if procs:
                    return procs, SOURCE_ROOT
        return frozenset(), SOURCE_ROOT

    def programs(self, keys: Iterable[bytes]) -> frozenset[bytes]:
        """The programs these processes are, or are subsystems of."""
        return frozenset(self._program[key] for key in keys)

    def others_open(self, program: bytes) -> bool:
        """Whether another program may have files its project does not name, so nothing is this one's alone."""
        return bool(self._list_open - {program})

    def _of_scope(self, scope: str, path: str) -> frozenset[bytes] | None:
        """The programs of one captured build that can have the file; ``None`` when nothing tells them apart."""
        programs = self.programs(self._processes(self._by_scope.get(scope, ())))
        if len(programs) < 2:
            return programs
        return programs & self.programs(self._processes(self._by_path.get(path, ()))) or None

    def unsettled(self, path: str | None, presence: Mapping[str, Any] | None) -> bool:
        """Whether the lines may be in more programs than the builds' records show."""
        return presence is not None and (bool(presence["unknown"]) or path is not None and any(
            self._of_scope(scope, path) is None for scope in presence["contained"]))

    def _within(self, program: bytes, path: str) -> frozenset[bytes]:
        """The process of the program that has the file: the program itself, or the right subsystem of it."""
        parts = self._parts.get(program)
        if parts is None:
            return frozenset((program,))
        listing = self._by_path.get(path, set())
        direct = {item for item in listing if item[0] == FactKind.PROCESS.value}
        for candidates in (direct, listing, self._by_module.get(module_stem(path), ())):
            if found := self._processes(candidates) & frozenset(parts.values()):
                return found
        kind = "" if _is_third_party_module(path) else _classify_subsystem_module(path)
        return frozenset((parts.get(kind, self._primary[program]),))

    def _of_presence(self, path: str, presence: Mapping[str, Any],
                     by_files: Callable[[], tuple[frozenset[bytes], str]]) -> tuple[frozenset[bytes], str] | None:
        """The owners by what the captured builds recorded about some lines; ``None`` when that names no program.

        ``by_files`` gives the owners the file alone suggests, for lines whose conditions stay open.
        """
        contained, excluded, open_ = (
            [self._of_scope(scope, path) for scope in presence[name]]
            for name in ("contained", "excluded", "unknown"))
        if not any(programs is None or programs for programs in (*contained, *excluded, *open_)):
            return None
        # A program without a captured build can only be known by the files it lists.
        listing = self.programs(self._processes(self._by_path.get(path, ()))) - self._captured
        if programs := listing.union(*(known for known in contained if known is not None)):
            return (frozenset().union(*(self._within(program, path) for program in programs)),
                    SOURCE_PATH if listing else BUILD_PRESENCE)
        if None in contained:
            return frozenset(), UNDECIDED
        if contained:
            return frozenset(), UNSETTLED if any(known is None or known for known in open_) else BUILD_PRESENCE
        if not open_:
            return frozenset(), NOT_COMPILED
        owned, rule = by_files()
        if owned and not excluded and None not in open_ and frozenset().union(*open_) <= self.programs(owned):
            return owned, rule
        return frozenset(), UNSETTLED

    def of(self, site: _Site) -> tuple[frozenset[bytes], str]:
        """The owning process keys and the rule that found them (an ``OWNERSHIP`` or ``WITHOUT_OWNER`` value)."""
        decided = (None if site.presence is None or site.path is None
                   else self._of_presence(site.path, site.presence, lambda: self._of_files(site)))
        return decided or self._of_files(site)

    def _of_files(self, site: _Site) -> tuple[frozenset[bytes], str]:
        listing = self._by_path.get(site.path, set()) if site.path is not None else set()
        undecided = False
        for index, value in ((self._by_unit, site.build_unit_id), (self._by_scope, site.scope_id)):
            matched = index.get(value, set()) if value is not None else set()
            narrowed = matched & listing  # a unit with several artifacts: prefer those that list the file
            if narrowed:
                return self._processes(narrowed), SOURCE_PATH
            contained = self._processes(matched) & self._processes(listing)
            if contained:
                return contained, SOURCE_PATH  # through a library that lists the file
            compat_unit = self._compatible(matched, site.path)
            if compat_unit:
                procs = self._possible(compat_unit)
                if procs is not None:
                    return procs, BUILD_UNIT
                undecided = True
        if site.path is not None:
            owned, ownership = self._of_path(site.path)
            if ownership != SOURCE_ROOT or owned and not undecided:
                return owned, ownership
        if undecided:
            return frozenset(), UNDECIDED
        if site.component_id is not None and site.component_id in self._by_comp:
            compat_comp = self._compatible(self._by_comp[site.component_id], site.path)
            procs = self._processes(self._narrow_primary(compat_comp))
            if len(procs) == 1:
                return procs, SOURCE_ROOT
        return frozenset(), SOURCE_ROOT


def _synthesize_scoped_runtime_processes(
    processes: dict[bytes, _Thing],
    libraries: Mapping[bytes, _Thing],
    folds: Mapping[bytes, frozenset[bytes]],
    non_primary_subsystems: frozenset[bytes],
    sites: Sequence[_Site],
    limit: int,
) -> dict[bytes, _Thing]:
    """Bind unowned script/web runtime sites to scoped directory/runtime synthetic processes."""
    if not sites:
        return processes
    initial_owners = _Owners(processes, libraries, folds, non_primary_subsystems)
    grouped: dict[tuple[str, str, bool], list[_Site]] = {}
    for site in sites:
        if site.path is None or initial_owners.is_listed_path(site.path):
            continue
        owned, ownership = initial_owners.of(site)
        if owned or ownership in WITHOUT_OWNER:
            continue
        family = runtime_family(site.path)
        if family not in _SYNTHETIC_RUNTIME_LABELS:
            continue
        norm = site.path.strip().replace("\\", "/").lstrip("./")
        parts = [part for part in norm.split("/") if part]
        if not parts:
            continue
        has_subdir = len(parts) >= 2
        scope_dir = parts[0] if has_subdir else (parts[0].rsplit(".", 1)[0] or parts[0])
        grouped.setdefault((scope_dir, family, has_subdir), []).append(site)
    if not grouped:
        return processes

    out = dict(processes)
    for (scope_dir, family, has_subdir), group_sites in sorted(grouped.items()):
        native_id = ["process", "synthetic_runtime", family, scope_dir]
        key = canonical(native_id)
        if key in out:
            continue
        label = _SYNTHETIC_RUNTIME_LABELS[family]
        proc_name = f"{scope_dir} ({label})"
        mod_paths = tuple(sorted({s.path for s in group_sites if isinstance(s.path, str) and s.path}))
        roots_tuple = (f"{scope_dir}/",) if has_subdir else ()
        comp_ids = sorted({s.component_id for s in group_sites if isinstance(s.component_id, str) and s.component_id})
        attrs: dict[str, Any] = {
            "built": False,
            "build_unit_id": None,
            "artifact_path": None,
            "source_paths": list(mod_paths),
            "source_roots": list(roots_tuple),
            "source_modules": list(mod_paths),
            "synthetic_runtime": family,
        }
        if comp_ids:
            attrs["component_ids"] = comp_ids
        ev = bounded_evidence((item for s in group_sites for item in s.evidence), limit)
        fact = Fact(FactKind.PROCESS, native_id, proc_name, Basis.DERIVED, ev, attrs)
        out[key] = _Thing(
            FactKind.PROCESS,
            key,
            native_id,
            proc_name,
            (fact,),
            frozenset(),
            frozenset(mod_paths),
            frozenset(roots_tuple),
        )
    return out


@dataclass(frozen=True, slots=True)
class _DecomposedGroup:
    parent_id: str
    parent_name: str
    subsystem_keys: tuple[bytes, ...]
    primary_key: bytes
    basis: Basis
    evidence: tuple[EvidenceRef, ...]


def _decompose_multi_module_processes(
    processes: dict[bytes, _Thing],
    libraries: Mapping[bytes, _Thing],
    folds: dict[bytes, frozenset[bytes]],
    sites: Sequence[_Site],
    facts: Sequence[Fact],
    limit: int,
) -> tuple[dict[bytes, _Thing], dict[bytes, frozenset[bytes]], tuple[_DecomposedGroup, ...], frozenset[bytes]]:
    site_paths = {site.path for site in sites if site.path}
    evidence_by_path: dict[str, list[EvidenceRef]] = {}
    for site in sites:
        if site.path:
            evidence_by_path.setdefault(site.path, []).extend(site.evidence)
    for fact in facts:
        fpath = fact.attributes.get("path")
        if isinstance(fpath, str) and fpath:
            evidence_by_path.setdefault(fpath, []).extend(fact.evidence)

    out_procs: dict[bytes, _Thing] = {}
    replacement_by_parent: dict[bytes, tuple[dict[str, bytes], bytes]] = {}
    groups: list[_DecomposedGroup] = []
    non_primary: set[bytes] = set()

    for key in sorted(processes):
        thing = processes[key]
        first_party = sorted(p for p in thing.paths if p and not _is_third_party_module(p))
        if len(first_party) < 4:
            out_procs[key] = thing
            continue

        raw_buckets: dict[str, list[str]] = {}
        glue_paths: list[str] = []
        for path in first_party:
            bkey = _classify_subsystem_module(path)
            if bkey == "__glue__":
                glue_paths.append(path)
            else:
                raw_buckets.setdefault(bkey, []).append(path)

        ordered_keys = [b for b in _SUBSYSTEM_ORDER if b in raw_buckets]
        if len(ordered_keys) < 2:
            out_procs[key] = thing
            continue

        primary_bucket = "ingress_protocol" if "ingress_protocol" in raw_buckets else ordered_keys[0]
        if glue_paths:
            raw_buckets.setdefault(primary_bucket, []).extend(glue_paths)

        active_buckets = [b for b in ordered_keys if any(p in site_paths for p in raw_buckets[b])]
        if len(active_buckets) < 2:
            out_procs[key] = thing
            continue

        if primary_bucket not in active_buckets:
            primary_bucket = "ingress_protocol" if "ingress_protocol" in active_buckets else active_buckets[0]
        for inactive in [b for b in ordered_keys if b not in active_buckets]:
            raw_buckets[primary_bucket].extend(raw_buckets.pop(inactive))

        final_buckets = [b for b in _SUBSYSTEM_ORDER if b in raw_buckets]
        parent_id = element_id("proc", thing.identity)
        parent_basis = strongest(*(f.basis for f in thing.facts))
        parent_ev = bounded_evidence((ev for f in thing.facts for ev in f.evidence), limit)

        bucket_to_sub_key: dict[str, bytes] = {}
        sub_keys: list[bytes] = []
        for bkey in final_buckets:
            bpaths = sorted(set(raw_buckets[bkey]))
            sub_identity = {"parent": thing.identity, "subsystem": bkey}
            sub_key = canonical(sub_identity)
            sub_label = f"{thing.name}: {_SUBSYSTEM_TITLES[bkey]}"
            module_ev = [ev for p in bpaths for ev in evidence_by_path.get(p, ())]
            sub_facts: list[Fact] = []
            for pfact in thing.facts:
                updated_attrs = {
                    **pfact.attributes,
                    "source_paths": tuple(bpaths),
                    "source_roots": (),
                    "parent_process": thing.name,
                    "parent_process_id": parent_id,  # two programs can have the same name
                    "subsystem_role": bkey,
                    "source_modules": tuple(bpaths),
                }
                merged_ev = bounded_evidence((*pfact.evidence, *module_ev), limit)
                sub_facts.append(replace(
                    pfact,
                    native_identity=sub_identity,
                    name=sub_label,
                    evidence=merged_ev,
                    attributes=updated_attrs,
                ))
            out_procs[sub_key] = _Thing(
                FactKind.PROCESS,
                sub_key,
                sub_identity,
                sub_label,
                tuple(sub_facts),
                thing.units,
                frozenset(bpaths),
                thing.roots if bkey == primary_bucket else frozenset(),
                thing.scopes,
                thing.unit_paths,
            )
            bucket_to_sub_key[bkey] = sub_key
            sub_keys.append(sub_key)
            if bkey != primary_bucket:
                non_primary.add(sub_key)

        primary_sub_key = bucket_to_sub_key[primary_bucket]
        replacement_by_parent[key] = (bucket_to_sub_key, primary_sub_key)
        groups.append(_DecomposedGroup(
            parent_id=parent_id,
            parent_name=thing.name,
            subsystem_keys=tuple(sub_keys),
            primary_key=primary_sub_key,
            basis=parent_basis,
            evidence=parent_ev,
        ))

    if not replacement_by_parent:
        return processes, folds, (), frozenset()

    out_folds: dict[bytes, frozenset[bytes]] = {}
    for lib_key, reached in folds.items():
        lib_pref = _library_subsystem_preference(libraries[lib_key].name) if lib_key in libraries else None
        mapped: set[bytes] = set()
        for proc_key in reached:
            if proc_key in replacement_by_parent:
                bucket_map, primary_sub_key = replacement_by_parent[proc_key]
                if lib_pref and lib_pref in bucket_map:
                    mapped.add(bucket_map[lib_pref])
                else:
                    mapped.add(primary_sub_key)
            else:
                mapped.add(proc_key)
        out_folds[lib_key] = frozenset(mapped)

    return out_procs, out_folds, tuple(groups), frozenset(non_primary)


def _code(paths: Iterable[str]) -> set[str]:
    return {path for path in paths if runtime_family(path) is not None}


def _source_files(processes: Mapping[bytes, _Thing], libraries: Mapping[bytes, _Thing],
                  folds: Mapping[bytes, frozenset[bytes]], sites: Sequence[_Site], limits: Limits, unit_id: str,
                  gaps: list[Mapping[str, Any]]) -> dict[bytes, dict[str, Any]]:
    """The attributes that name each program's source files; a file in several programs is in each.

    A program contains the files its own list or a library linked into it names. When a build made
    one program and all its libraries go into it, the program contains all files of the build.
    Files no program is shown to contain are counted in a gap.
    """
    members = {key: _code(thing.paths) for key, thing in processes.items()}
    for key, library in libraries.items():
        for process in folds[key]:
            members[process] |= _code(library.paths)
    program = {key: _program_of(key, thing) for key, thing in processes.items()}
    of_unit: dict[str, set[bytes]] = {}
    for things in (processes, libraries):
        for key, thing in things.items():
            for unit in () if _without_sources(thing) else thing.units:
                of_unit.setdefault(unit, set()).update(
                    {program[key]} if thing.kind is FactKind.PROCESS else {program[item] for item in folds[key]} or {b""})
    for key, thing in processes.items():
        if thing.unit_paths and all(of_unit[unit] == {program[key]} for unit in thing.units):
            members[key] |= _code(thing.unit_paths)
    known = frozenset().union(*members.values())
    unlinked = frozenset().union(*(_code(thing.paths) for key, thing in libraries.items() if not folds[key])) - known
    built = frozenset().union(*(
        _code(thing.unit_paths) for things in (processes, libraries) for thing in things.values())) - known - unlinked
    if unlinked or built:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{len(unlinked) + len(built)} source files are in no known program: {len(unlinked)} are in libraries no "
            f"program is shown to link, {len(built)} are known only by the build that compiled them",
            unit_id=unit_id, scope_id=FILES_WITHOUT_PROGRAM_SCOPE))

    # Subsystems and runtime processes name their files in ``source_modules``.
    listed = {key: paths for key, paths in members.items()
              if paths and not any(fact.attributes.get("source_modules") for fact in processes[key].facts)}
    times = Counter(path for paths in listed.values() for path in paths)
    seen = {site.path for site in sites}
    room, dropped = limits.max_core_bundle_kb * 1024 // SOURCE_FILES_SHARE, 0
    attributes: dict[bytes, dict[str, Any]] = {}
    for left, key in zip(range(len(listed), 0, -1), sorted(listed, key=lambda item: (len(listed[item]), item))):
        share, kept = room // left, []
        for path in sorted(listed[key], key=lambda item: (item not in seen, item)):
            size = len(canonical(path)) + 1
            if size > share:
                break
            share, room = share - size, room - size
            kept.append(path)
        dropped += len(listed[key]) - len(kept)
        attributes[key] = {"source_files": tuple(sorted(kept)), "source_file_count": len(listed[key]),
                           "shared_source_file_count": sum(times[path] > 1 for path in listed[key])}
    if dropped:
        gaps.append(producer_gap(
            GapCode.TRUNCATED,
            f"the file lists of the programs leave out {dropped} of {sum(map(len, listed.values()))} entries to keep "
            "the model within its size limit; files with a known interaction are kept first",
            unit_id=unit_id, scope_id=SOURCE_FILES_BOUND))
    return attributes


def _process(thing: _Thing, libraries: Sequence[str], limits: Limits,
             source_files: Mapping[str, Any] = {}) -> Element:
    facts = thing.facts
    built = any(fact.attributes.get("built") is True for fact in facts)
    synthetic_runtimes = sorted(
        rt for fact in facts if isinstance(rt := fact.attributes.get("synthetic_runtime"), str) and rt
    )
    attributes: dict[str, Any] = {
        "built": built,
        "build_unit_id": min(thing.units, default=None),
        "artifact_path": min((path for fact in facts if isinstance(path := fact.attributes.get("artifact_path"), str)),
                             default=None),
        "libraries": tuple(sorted(set(libraries))),
        **source_files,
    }
    if synthetic_runtimes:
        attributes["runtime"] = synthetic_runtimes[0]
    for flag in ("test_only", "project_list_open"):
        if any(fact.attributes.get(flag) is True for fact in facts):
            attributes[flag] = True
    for extra_key in ("parent_process", "parent_process_id", "subsystem_role"):
        vals = sorted(v for fact in facts if isinstance(v := fact.attributes.get(extra_key), str) and v)
        if vals:
            attributes[extra_key] = vals[0]
    mod_paths = sorted({
        m for fact in facts
        for m in _texts(fact.attributes.get("source_modules"))
        if m
    })
    if mod_paths:
        attributes["source_modules"] = tuple(mod_paths)
    name_basis = (
        NameBasis.DERIVED
        if synthetic_runtimes
        else (NameBasis.ARTIFACT_NAME if built else NameBasis.DECLARED_NAME)
    )
    return Element(element_id("proc", thing.identity), ElementKind.PROCESS, thing.name,
                   name_basis,
                   strongest(*(fact.basis for fact in facts)),
                   bounded_evidence((item for fact in facts for item in fact.evidence),
                                    limits.max_evidence_refs_per_element),
                   attributes, _fact_components(facts))


def _named_peers(facts: Sequence[Fact], fact_kind: FactKind, elem_kind: ElementKind, prefix: str, subtype_key: str,
                 limit: int) -> list[_NamedPeer]:
    peers: list[_NamedPeer] = []
    for group in _grouped(facts, fact_kind).values():
        names = [str(raw).strip() for fact in group
                 for raw in (fact.attributes.get("name"), fact.name)
                 if isinstance(raw, str) and raw.strip()]
        name = min(names) if names else ("Declared data store" if elem_kind is ElementKind.DATA_STORE else "External peer")
        basis = _basis_preserving_declared(group)
        subtypes = [_norm_token(fact.attributes.get(subtype_key)) for fact in group if fact.attributes.get(subtype_key)]
        subtype = min((s for s in subtypes if s), default="unspecified")
        attrs: dict[str, Any] = {subtype_key: subtype, "named": True}
        for opt_key in ("package", "path"):
            vals = sorted(v for fact in group if isinstance(v := fact.attributes.get(opt_key), str) and v.strip())
            if vals:
                attrs[opt_key] = vals[0]
        units = sorted(u for fact in group if isinstance(u := fact.attributes.get("build_unit_id"), str) and u.strip())
        paths = sorted(p for fact in group if isinstance(p := fact.attributes.get("path"), str) and p.strip())
        elem = Element(
            element_id(prefix, group[0].native_identity),
            elem_kind,
            name,
            NameBasis.DECLARED_NAME,
            basis,
            bounded_evidence((ev for fact in group for ev in fact.evidence), limit),
            attrs,
            _fact_components(group),
        )
        runtimes = None if "package" not in attrs else frozenset(filter(None, (
            *(_ECOSYSTEM_RUNTIMES.get(name) for fact in group for name in _texts(fact.attributes.get("ecosystems"))),
            *map(runtime_family, paths))))  # code that uses the package shows its language too
        manifests = {path for fact in group for path in _texts(fact.attributes.get("manifests"))}
        # A manifest in the top directory covers everything.
        covered = frozenset() if any("/" not in path for path in manifests) else frozenset(
            path.rpartition("/")[0] + "/" for path in manifests)
        peers.append(_NamedPeer(elem, subtype, units[0] if units else None, paths[0] if paths else None,
                                runtimes, covered))
    return peers


def _speaks_for(peer: _NamedPeer, path: str | None) -> bool:
    """Whether code in this file can use the peer; only a peer that comes from a package is tied to a language."""
    if peer.runtimes is None:
        return True
    return path is not None and runtime_family(path) in peer.runtimes and (
        not peer.manifest_dirs or any(path.startswith(item) for item in peer.manifest_dirs))


def _peer_matches_process(peer: _NamedPeer, proc: Element, thing: _Thing, all_proc_comps: frozenset[str]) -> bool:
    peer_comps = frozenset(peer.element.component_ids)
    if peer_comps and all_proc_comps:
        return bool(peer_comps & frozenset(proc.component_ids))
    if peer.build_unit_id is not None and thing.units:
        return peer.build_unit_id in thing.units
    if peer.path is not None and (thing.paths or thing.roots):
        if peer.path in thing.paths or any(peer.path.startswith(r) for r in thing.roots):
            return True
        if not peer_comps:
            return False
    return True


def _store_matches_interaction(peer: _NamedPeer, interaction: Interaction) -> bool:
    st = peer.subtype
    low_name = f"{peer.element.name} {peer.element.attributes.get('package', '')}".lower()
    is_secret = st in {"secret_store", "vault", "kms", "secrets"} or any(
        tok in low_name for tok in ("secret", "vault", "kms", "key", "credential")
    )
    if interaction is Interaction.SECRET_READ:
        return is_secret or st == "unspecified"
    if interaction is Interaction.FILE_WRITE:
        return st in {"filesystem", "object_store", "unspecified"} and not is_secret
    if interaction is Interaction.DATASTORE_QUERY:
        return st not in {"filesystem", "secret_store", "vault", "kms"}
    return False


def auth_proofs(flows: Iterable[Flow]) -> frozenset[AuthProof]:
    """What the ``auth_verify`` places behind these flows show about the other side."""
    return frozenset(AuthProof(item) for flow in flows if flow.interaction is Interaction.AUTH_VERIFY
                     for item in flow.attributes.get("proves", (AuthProof.IDENTITY,)))


def _ext_matches_interaction(peer: _NamedPeer, interaction: Interaction) -> bool:
    et = peer.subtype
    if interaction is Interaction.AUTH_VERIFY:
        return et in {"idp", "http_peer", "cloud_api", "unspecified"}
    if interaction in {Interaction.HTTP_REQUEST_HANDLE, Interaction.NETWORK_RECEIVE}:
        return et in {"http_peer", "unspecified"}
    if interaction is Interaction.RPC_HANDLE:
        return et in {"rpc_peer", "http_peer", "unspecified"}
    if interaction in {Interaction.NETWORK_SEND, Interaction.NETWORK_CONNECT}:
        return et in {"cloud_api", "third_party_api", "http_peer", "rpc_peer", "idp", "ci_runner", "unspecified"}
    if interaction in {Interaction.CODE_LOAD, Interaction.PROCESS_SPAWN, Interaction.FILE_READ}:
        return et in {"ci_runner", "supply_chain"}
    return False


def _sender(site: _Site) -> str:
    """The declared sender without its "(possible)" mark."""
    return (site.source_class or "").removesuffix(" (possible)")


def _fed_by_a_server(owned: Sequence[tuple[_Site, frozenset[bytes], str]], owners: _Owners) -> dict[bytes, bool]:
    """The programs that alone contain handlers fed by a server.

    ``True`` when another program alone contains handlers for logged-in users and none of the former:
    then the two are the ends of one connection as far as the declarations tell.
    """
    alone: dict[bytes, set[str]] = {}
    for site, keys, ownership in owned:
        programs = owners.programs(keys)
        if (len(programs) == 1 and ownership in {BUILD_PRESENCE, SOURCE_PATH}
                and not owners.unsettled(site.path, site.presence)
                and not owners.others_open(next(iter(programs)))):
            alone.setdefault(next(iter(programs)), set()).add(site.source_class or "")
    fed = {program for program, senders in alone.items() if FROM_A_SERVER & senders}
    serving = any(LOGGED_IN_USER in senders for program, senders in alone.items() if program not in fed)
    return {program: serving for program in fed}


def _unsettled_senders(found: Mapping[bytes, Sequence[EntryPoint]], from_server: Mapping[bytes, bool],
                       processes: Mapping[bytes, _Thing]) -> Iterable[Unknown]:
    """Says for which entry points the declared sender does not fit the program, and what speaks for another."""
    names = {_program_of(key, thing): thing.name if _program_of(key, thing) == key
             else str(thing.facts[0].attributes["parent_process"]) for key, thing in processes.items()}
    for program, entries in sorted(found.items()):
        why = ("another program alone contains handlers for logged-in users, so the server is the more likely sender "
               "here" if from_server[program] else
               "no other program is shown to be that server, so the declared sender is kept")
        yield unknown(
            UnknownKind.PEER_UNIDENTIFIED,
            f"who sends to {len(entries)} entry points of {names[program]} that are declared for a logged-in user is "
            f"not settled: {names[program]} alone contains handlers declared to receive from a server, and {why}",
            subject_ids=tuple(sorted({item.process for item in entries})), would_resolve=RESOLVE_SENDER)


def _files_of(sites: Iterable[_Site]) -> str:
    return _listed_files(site.path for site in sites if site.path)


def _listed_files(paths: Iterable[str]) -> str:
    files = sorted(Counter(paths).items())
    listed = ", ".join(f"{path} ({count})" for path, count in files[:MAX_GAP_FILES])
    more = f", and {len(files) - MAX_GAP_FILES} other files" if len(files) > MAX_GAP_FILES else ""
    return f"; files: {listed}{more}" if files else ""


def _boundary_id(process: str, kind: BoundaryKind) -> str:
    return element_id("tb", {"process": process, "kind": kind.value})


def _storage_boundary_id(store_id: str) -> str:
    return element_id("tb", {"store": store_id, "kind": BoundaryKind.STORAGE.value})


def _boundary_label(kind: BoundaryKind, subject_name: str) -> str:
    template = BOUNDARY_LABELS.get(kind, "{kind} boundary around {name}")
    return template.format(name=subject_name, kind=kind.value)


def _site_evidence(crossing: _Crossing) -> list[EvidenceRef]:
    return [item for site in crossing.sites for item in site.evidence]


def _flow_evidence(crossing: _Crossing, judged: Sequence[PlacesByFile], expected: Sequence[ExpectedControl],
                   components: frozenset[str], limit: int) -> tuple[EvidenceRef, ...]:
    """The bounded citations of a flow, with one operation of each judged function that concerns it.

    Failures come first; satisfied controls take at most half of the citations.
    """
    cited = _site_evidence(crossing)
    kept = bounded_evidence(cited, limit)
    if len({item.ref for item in cited}) <= limit:
        return kept
    operations: dict[str, list[tuple[int, EvidenceRef]]] = {}
    for item in cited:
        if (found := cited_operation(item)) is not None:
            operations.setdefault(found[0], []).append((found[1], item))
    lines = {path: sorted({line for line, _ in items}) for path, items in operations.items()}
    needed: dict[str, EvidenceRef] = {}
    for places, most in zip(judged, (limit, limit // 2)):
        for place in concerning(places.holding(lines), expected, components):
            if len(needed) >= most:
                break
            chosen = min((item for line, item in operations[place.path] if place.start_line <= line <= place.end_line),
                         key=lambda item: _rank(item.basis, item.ref))
            needed.setdefault(chosen.ref, chosen)
    rest = [item for item in kept if item.ref not in needed][:limit - len(needed)]
    return bounded_evidence((*needed.values(), *rest), limit)


def _flow(crossing: _Crossing, limits: Limits, reference: Reference, judged: Sequence[PlacesByFile],
          components: frozenset[str]) -> Flow:
    identity = element_id("flow", {"process": crossing.process, "peer": crossing.peer,
                                   "interaction": crossing.interaction.value})
    inbound = crossing.direction == INBOUND
    data, attributes = crossing.flow_data, {"direction": crossing.direction, "site_count": len(crossing.sites),
                                            "ownership": max(crossing.ownership, key=OWNERSHIP.index)}
    if crossing.interaction is Interaction.AUTH_VERIFY:
        proofs = sorted({site.proof for site in crossing.sites})
        if proofs != [AuthProof.IDENTITY]:
            data = "; ".join(_PROOF_FLOW_DATA[proof] for proof in proofs)
            attributes["proves"] = tuple(proof.value for proof in proofs)
    crosses_list: list[str] = []
    if crossing.boundary_id is not None:
        crosses_list.append(crossing.boundary_id)
    elif crossing.boundary_kind is not None:
        crosses_list.append(_boundary_id(crossing.process, crossing.boundary_kind))
    for extra in crossing.extra_crosses:
        if extra not in crosses_list:
            crosses_list.append(extra)
    return Flow(identity, crossing.peer if inbound else crossing.process, crossing.process if inbound else crossing.peer,
                crossing.interaction, strongest(*(site.basis for site in crossing.sites)),
                _flow_evidence(crossing, judged, reference.controls_for_flow(crossing.interaction, crossing.direction),
                               components, limits.max_evidence_refs_per_element),
                tuple(sorted(set(crosses_list))), data, attributes)


def _bounded(records: list[Any], limit: int, bound: str, unit_id: str, gaps: list[Mapping[str, Any]], *,
             importance: Callable[[Any], tuple[int, ...]] = lambda _: (),
             label: Callable[[Any], str] | None = None) -> list[Any]:
    """Most important first, then strongest basis, then id; a reached bound is a ``truncated`` gap."""
    if len(records) <= limit:
        return records
    ordered = sorted(records, key=lambda item: (importance(item), _rank(item.basis, item.id)))
    if not any(gap.get("scope_id") == bound for gap in gaps):
        kinds = Counter(map(label, ordered[limit:])) if label is not None else None
        gaps.append(truncated_gap(bound, limit, unit_id=unit_id, dropped=len(records) - limit, kinds=kinds))
    return ordered[:limit]


def _boundary_order(reference: Reference, interaction: Interaction) -> int:
    """0 for what outsiders can reach, 1 for another trust boundary, 2 for none."""
    rule = reference.boundary_for(interaction)
    return 2 if rule is None else int(rule.boundary_kind not in _OUTSIDE_BOUNDARIES)


def _by_id(records: Iterable[Any]) -> tuple[Any, ...]:
    return tuple(sorted({item.id: item for item in records}.values(), key=lambda item: item.id))


def _collect_supplied_documents(facts: Sequence[Fact]) -> tuple[str, ...]:
    docs: set[str] = set()
    for fact in facts:
        docs.update(_nonempty_texts(fact.attributes.get("supplied_document")))
        docs.update(_nonempty_texts(fact.attributes.get("supplied_documents")))
    return tuple(sorted(docs))


def _resolve_holder_elements(
    group: Sequence[Fact], elements_by_id: Mapping[str, Element], owners: _Owners,
    process_ids: Mapping[bytes, str],
) -> tuple[tuple[str, ...], str | None]:
    """The programs and stores the evidence shows to hold this asset, and what stays open (see ``holding``)."""
    possible = {eid: elem for eid, elem in elements_by_id.items()
                if elem.kind in {ElementKind.PROCESS, ElementKind.DATA_STORE}}
    hints = {
        h.strip().lower() for fact in group
        for h in (
            *_nonempty_texts(fact.attributes.get("holder_hint")),
            *_nonempty_texts(fact.attributes.get("held_by")),
        )
    }
    named = {eid for eid, elem in possible.items() if eid in hints or elem.name.lower() in hints}
    if named:
        return tuple(sorted(named)), None
    open_files = {path for fact in group for path in fact.attributes.get("open_paths", ())}
    of_component = {path for fact in group for path in fact.attributes.get("component_sources", ())}
    open_component = OPEN_LIST if open_files & of_component else None
    if keys := owners.compiling(of_component):
        return tuple(sorted(process_ids[key] for key in keys if key in process_ids)), open_component
    comps = frozenset(_fact_components(group))
    paths = {
        path for fact in group
        for path in (fact.attributes.get("path"), *fact.attributes.get("uncited_paths", ()),
                     *(_evidence_path(ev) for ev in fact.evidence))
        if isinstance(path, str) and path.strip()
    }
    presence = [item for fact in group for item in fact.attributes.get("build_presence", ())]
    keys, reason = owners.holding(paths, comps, presence, open_files)
    if keys:
        return tuple(sorted(process_ids[key] for key in keys if key in process_ids)), reason or open_component
    in_component = [elem for elem in possible.values() if comps & frozenset(elem.component_ids)]
    # A store of a component that has a program only inherited that component from the program.
    if len(in_component) == 1 and in_component[0].kind is ElementKind.DATA_STORE:
        return (in_component[0].id,), UNSETTLED if reason == UNSETTLED else open_component
    return (), reason


def _why_unplaced(group: Sequence[Fact], files: Iterable[str]) -> str:
    """Why an asset has no holder when the captured builds' records do not already say so."""
    if not files:
        return OF_COMPONENT if _fact_components(group) else WITHOUT_FILE
    return IN_NO_PROGRAM if any(runtime_family(path) is not None for path in files) else NOT_SOURCE


def _asset_label(asset: Asset) -> str:
    return f"{asset.asset_kind.value} ({asset.sensitivity.value})"


def _merged_assets(assets: Iterable[Asset], limit: int, files: dict[str, frozenset[str]],
                   reasons: dict[str, str | None]) -> dict[str, Asset]:
    """One asset per name, kind and holders; assets without a holder must also come from the same files.

    ``files`` and ``reasons`` then speak for all assets merged into one.
    """
    groups: dict[tuple[Any, ...], list[Asset]] = {}
    for asset in sorted(assets, key=lambda item: item.id):
        apart = frozenset() if asset.held_by else files[asset.id]
        groups.setdefault((asset.name, asset.asset_kind, asset.held_by, apart), []).append(asset)
    merged: dict[str, Asset] = {}
    for same in groups.values():
        files[same[0].id] = frozenset().union(*(files[asset.id] for asset in same))
        why = {reasons[asset.id] for asset in same}
        reasons[same[0].id] = next((reason for reason in (UNSETTLED, OPEN_LIST) if reason in why),
                                   why.pop() if len(why) == 1 else None)
        merged[same[0].id] = same[0] if len(same) == 1 else replace(
            same[0],
            evidence=bounded_evidence((ref for asset in same for ref in asset.evidence), limit),
            basis=min((asset.basis for asset in same), key=lambda basis: _rank(basis, "")),
            sensitivity=min((asset.sensitivity for asset in same), key=tuple(AssetSensitivity).index),
            cia_concerns=tuple(p for p in SecurityProperty if any(p in asset.cia_concerns for asset in same)),
        )
    return merged


def _build_assets(
    facts: Sequence[Fact],
    elements_by_id: Mapping[str, Element],
    flows: Sequence[Flow],
    named_store_ids: frozenset[str],
    owners: _Owners,
    process_ids: Mapping[bytes, str],
    limits: Limits,
    unit_id: str,
    gaps: list[Mapping[str, Any]],
    files: dict[str, frozenset[str]],
) -> tuple[Asset, ...]:
    """The assets of the model. ``files`` holds the files behind each flow and receives those of each asset."""
    if not elements_by_id:
        return ()
    limit = limits.max_evidence_refs_per_element
    candidates: dict[str, Asset] = {}
    reasons: dict[str, str | None] = {}

    for group in _grouped(facts, FactKind.ASSET_HINT).values():
        holders, reason = _resolve_holder_elements(group, elements_by_id, owners, process_ids)
        names = [str(raw).strip() for fact in group
                 for raw in (fact.attributes.get("name"), fact.name)
                 if isinstance(raw, str) and raw.strip()]
        name = min(names) if names else "Declared application asset"
        lead = group[0]
        asset_kind = _parse_asset_kind(lead.attributes.get("asset_kind"), AssetKind.APPLICATION_DATA)
        default_sens = (
            AssetSensitivity.RESTRICTED_SECRET
            if asset_kind in {AssetKind.CREDENTIAL_SECRET, AssetKind.CRYPTOGRAPHIC_MATERIAL, AssetKind.SESSION_TOKEN}
            else AssetSensitivity.CONFIDENTIAL
        )
        sensitivity = _parse_sensitivity(lead.attributes.get("sensitivity"), default_sens)
        cia = _parse_cia(
            lead.attributes.get("cia_concerns"),
            (SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY, SecurityProperty.AVAILABILITY),
        )
        basis = _basis_preserving_declared(group)
        aid = element_id("asset", {"hint": lead.native_identity})
        files[aid] = evidence_files(ev for fact in group for ev in fact.evidence).union(
            path.replace("\\", "/") for fact in group for path in fact.attributes.get("uncited_paths", ()))
        reasons[aid] = reason if holders or reason is not None else _why_unplaced(group, files[aid])
        candidates[aid] = Asset(
            aid, name, holders, basis,
            bounded_evidence((ev for fact in group for ev in fact.evidence), limit),
            asset_kind, sensitivity, cia,
        )
    candidates = {aid: replace(asset, holders_incomplete=_INCOMPLETE.get(reasons[aid] or "")) if asset.held_by else asset
                  for aid, asset in _merged_assets(candidates.values(), limit, files, reasons).items()}
    hinted = frozenset(candidates)
    unplaced = [asset for asset in candidates.values() if not asset.held_by]
    if unplaced:
        sensitive = sum(asset.sensitivity in _SENSITIVE for asset in unplaced)
        why = Counter(reasons[asset.id] for asset in unplaced)
        by_build = "".join(f" {text.format(count=why[reason])}" for reason, text in _WHY_UNPLACED if why[reason])
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{len(unplaced)} of {len(hinted)} assets ({sensitive} sensitive) could not be tied to one program or data "
            f"store. They are listed without a holder and raise no threat's priority.{by_build}",
            unit_id=unit_id, scope_id=UNPLACED_ASSETS_SCOPE))
    partly = [asset.id for asset in candidates.values() if asset.held_by and reasons[asset.id] == UNSETTLED]
    if partly:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{len(partly)} of {len(hinted)} assets have a holder, but whether another program has one of their "
            f"places too is not settled{_listed_files(path for aid in partly for path in files[aid])}",
            unit_id=unit_id, scope_id=PARTLY_HELD_SCOPE))
    if by_open_list := sum(asset.holders_incomplete is HoldersIncomplete.PROJECT_FILE_LIST_OPEN
                           for asset in candidates.values()):
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{by_open_list} of {len(hinted)} assets have a holder, but a project that does not name one of their files "
            "has entries that could not be followed and may have it too, so further programs may hold them",
            unit_id=unit_id, scope_id=OPEN_LIST_HELD_SCOPE))

    flows_by_elem: dict[str, list[Flow]] = {}
    for flow in flows:
        flows_by_elem.setdefault(flow.source, []).append(flow)
        flows_by_elem.setdefault(flow.target, []).append(flow)

    for store in sorted((e for e in elements_by_id.values() if e.kind is ElementKind.DATA_STORE), key=lambda e: e.id):
        touching = flows_by_elem.get(store.id, ())
        interactions = {f.interaction for f in touching}
        st = str(store.attributes.get("store_type") or "")
        is_secret = Interaction.SECRET_READ in interactions or st in {"secret_store", "vault", "kms", "secrets"}
        if is_secret:
            aid = element_id("asset", {"derived": "secret_store", "store": store.id})
            files[aid] = evidence_files(store.evidence).union(*(files[f.id] for f in touching))
            candidates.setdefault(
                aid,
                Asset(
                    aid, f"Secret material in {store.name}", (store.id,),
                    Basis.DECLARED if store.basis is Basis.DECLARED else Basis.DERIVED,
                    bounded_evidence((*store.evidence, *(ev for f in touching for ev in f.evidence)), limit),
                    AssetKind.CREDENTIAL_SECRET, AssetSensitivity.RESTRICTED_SECRET,
                    (SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY),
                ),
            )
        else:
            is_named = store.id in named_store_ids
            sens = (
                AssetSensitivity.CONFIDENTIAL if is_named and st in {"sql", "nosql", "object_store"}
                else AssetSensitivity.INTERNAL if is_named
                else AssetSensitivity.UNCLASSIFIED
            )
            aid = element_id("asset", {"derived": "store_data", "store": store.id})
            files[aid] = evidence_files(store.evidence).union(*(files[f.id] for f in touching))
            candidates.setdefault(
                aid,
                Asset(
                    aid, f"Application data in {store.name}", (store.id,),
                    Basis.DECLARED if store.basis is Basis.DECLARED else Basis.DERIVED,
                    bounded_evidence((*store.evidence, *(ev for f in touching for ev in f.evidence)), limit),
                    AssetKind.APPLICATION_DATA, sens,
                    (SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY, SecurityProperty.AVAILABILITY),
                ),
            )

    for proc in sorted((e for e in elements_by_id.values() if e.kind is ElementKind.PROCESS), key=lambda e: e.id):
        touching = flows_by_elem.get(proc.id, ())
        auth_flows = [f for f in touching if f.interaction is Interaction.SECRET_READ
                      or auth_proofs((f,)) & {AuthProof.IDENTITY, AuthProof.SHARED_KEY}]
        if auth_flows:
            aid = element_id("asset", {"derived": "credentials", "process": proc.id})
            files[aid] = frozenset().union(*(files[f.id] for f in auth_flows))
            candidates.setdefault(
                aid,
                Asset(
                    aid, f"Credentials and tokens handled by {proc.name}", (proc.id,), Basis.DERIVED,
                    bounded_evidence((ev for f in auth_flows for ev in f.evidence), limit),
                    AssetKind.CREDENTIAL_SECRET, AssetSensitivity.RESTRICTED_SECRET,
                    (SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY),
                ),
            )
        exec_flows = [
            f for f in touching
            if f.interaction in {Interaction.PROCESS_SPAWN, Interaction.CODE_LOAD, Interaction.PRIVILEGE_CHANGE}
        ]
        if exec_flows:
            aid = element_id("asset", {"derived": "execution_integrity", "process": proc.id})
            files[aid] = frozenset().union(*(files[f.id] for f in exec_flows))
            candidates.setdefault(
                aid,
                Asset(
                    aid, f"Execution integrity and configuration of {proc.name}", (proc.id,), Basis.DERIVED,
                    bounded_evidence((ev for f in exec_flows for ev in f.evidence), limit),
                    AssetKind.CODE_EXECUTION_INTEGRITY, AssetSensitivity.CONFIDENTIAL,
                    (SecurityProperty.INTEGRITY, SecurityProperty.AVAILABILITY),
                ),
            )

    def importance(asset: Asset) -> tuple[int, ...]:
        # What a program or store of the model holds, then secrets, then confidential and special kinds;
        # application data named after a class or module comes last.
        if asset.id not in hinted:
            tier = 0 if asset.sensitivity in _SENSITIVE else 2
        elif asset.sensitivity in _SENSITIVE:
            tier = 1
        else:
            tier = 4 if asset.asset_kind is AssetKind.APPLICATION_DATA else 3
        return (tier, tuple(AssetSensitivity).index(asset.sensitivity), not asset.held_by)

    bounded = _bounded(list(candidates.values()), limits.max_assets, ASSET_BOUND, unit_id, gaps,
                       importance=importance, label=_asset_label)
    return _by_id(bounded)


def _build_roles(
    facts: Sequence[Fact],
    elements_by_id: Mapping[str, Element],
    flows: Sequence[Flow],
    boundaries: Sequence[Boundary],
    entry_points: Sequence[EntryPoint],
    actors: Sequence[Actor],
    limits: Limits,
    unit_id: str,
    gaps: list[Mapping[str, Any]],
    unknowns: list[Unknown],
) -> tuple[Role, ...]:
    if not elements_by_id:
        return ()
    limit = limits.max_evidence_refs_per_element
    actor_by_ext = {actor.external_entity: actor for actor in actors}
    actor_ids_known = {actor.id for actor in actors}
    ep_ids_known = {ep.id for ep in entry_points}
    boundary_ids_known = {b.id for b in boundaries}
    eps_by_proc: dict[str, list[EntryPoint]] = {}
    for ep in entry_points:
        eps_by_proc.setdefault(ep.process, []).append(ep)
    boundaries_by_proc: dict[str, list[Boundary]] = {}
    for b in boundaries:
        for member in b.inside:
            boundaries_by_proc.setdefault(member, []).append(b)
    flows_by_proc: dict[str, list[Flow]] = {}
    for f in flows:
        flows_by_proc.setdefault(f.source, []).append(f)
        flows_by_proc.setdefault(f.target, []).append(f)

    candidates: dict[str, Role] = {}
    declared_role_ids_by_proc: dict[str, list[str]] = {}

    for group in _grouped(facts, FactKind.ROLE_HINT).values():
        lead = group[0]
        names = [str(raw).strip() for fact in group
                 for raw in (fact.attributes.get("role_name"), fact.attributes.get("name"), fact.name)
                 if isinstance(raw, str) and raw.strip()]
        name = min(names) if names else "Declared role"
        rkind = _parse_role_kind(lead.attributes.get("role_kind"), RoleKind.AUTHENTICATED_USER)
        default_trust = (
            TrustLevel.PRIVILEGED if rkind in {RoleKind.PRIVILEGED_ADMINISTRATOR, RoleKind.LOCAL_OPERATOR}
            else TrustLevel.SYSTEM_INTERNAL if rkind in {RoleKind.SERVICE_IDENTITY, RoleKind.BUILD_AUTOMATION}
            else TrustLevel.AUTHENTICATED if rkind is RoleKind.AUTHENTICATED_USER
            else TrustLevel.UNTRUSTED
        )
        trust = _parse_trust_level(lead.attributes.get("trust_level"), default_trust)
        desc_vals = [str(d).strip() for fact in group
                     if isinstance(d := fact.attributes.get("description"), str) and d.strip()]
        desc = desc_vals[0] if desc_vals else f"{name} ({rkind.value}, {trust.value})"
        comps = frozenset(_fact_components(group))
        matched_procs = sorted(
            e.id for e in elements_by_id.values()
            if e.kind is ElementKind.PROCESS and (not comps or bool(comps & frozenset(e.component_ids)))
        )
        role_paths = {
            p for fact in group
            if isinstance(p := fact.attributes.get("path"), str) and p.strip()
        }
        if role_paths and len(matched_procs) > 1:
            narrowed_procs = [
                pid for pid in matched_procs
                if any(role_paths & set(_texts(elements_by_id[pid].attributes.get(name)))
                       for name in ("source_modules", "source_files"))
            ]
            if narrowed_procs:
                matched_procs = narrowed_procs
        ep_ids: set[str] = set()
        for pid in matched_procs:
            ep_ids.update(ep.id for ep in eps_by_proc.get(pid, ()))
        for hint in _texts(lead.attributes.get("entry_point_hint")):
            if hint in ep_ids_known:
                ep_ids.add(hint)
            else:
                ep_ids.update(ep.id for ep in entry_points if ep.enclosing_symbol == hint)
        act_ids: set[str] = set()
        for hint in _texts(lead.attributes.get("actor_hint")):
            if hint in actor_ids_known:
                act_ids.add(hint)
            elif hint in actor_by_ext:
                act_ids.add(actor_by_ext[hint].id)
        if not act_ids:
            for pid in matched_procs:
                for f in flows_by_proc.get(pid, ()):
                    other = f.source if f.target == pid else f.target
                    if other in actor_by_ext:
                        act_ids.add(actor_by_ext[other].id)
        b_ids = {
            b.id for pid in matched_procs for b in boundaries_by_proc.get(pid, ())
            if b.id in boundary_ids_known
        }
        basis = _basis_preserving_declared(group)
        rid = element_id("role", {"hint": lead.native_identity})
        candidates[rid] = Role(
            rid, name, rkind, trust, desc,
            tuple(sorted(act_ids & actor_ids_known)),
            tuple(sorted(ep_ids & ep_ids_known)),
            tuple(sorted(b_ids)),
            (),
            basis,
            bounded_evidence((ev for fact in group for ev in fact.evidence), limit),
        )
        if basis is Basis.DECLARED:
            for pid in matched_procs or ("",):
                declared_role_ids_by_proc.setdefault(pid, []).append(rid)

    for proc in sorted((e for e in elements_by_id.values() if e.kind is ElementKind.PROCESS), key=lambda e: e.id):
        proc_eps = eps_by_proc.get(proc.id, ())
        if not proc_eps:
            continue
        proc_flows = flows_by_proc.get(proc.id, ())
        has_auth = AuthProof.IDENTITY in auth_proofs(proc_flows)
        net_eps = [
            ep for ep in proc_eps
            if ep.interaction in {
                Interaction.NETWORK_RECEIVE, Interaction.NETWORK_LISTEN, Interaction.HTTP_REQUEST_HANDLE,
                Interaction.AUTH_VERIFY, Interaction.DESERIALIZE,
            }
        ]
        rpc_ipc_eps = [ep for ep in proc_eps if ep.interaction in {Interaction.RPC_HANDLE, Interaction.LOCAL_IPC}]
        local_eps = [
            ep for ep in proc_eps
            if ep.interaction in {
                Interaction.ARGUMENT_READ, Interaction.ENVIRONMENT_READ, Interaction.PRIVILEGE_CHANGE,
            }
        ]

        if net_eps:
            rkind = RoleKind.AUTHENTICATED_USER if has_auth else RoleKind.UNAUTHENTICATED_EXTERNAL
            trust = TrustLevel.AUTHENTICATED if has_auth else TrustLevel.UNTRUSTED
            label = f"Authenticated caller of {proc.name}" if has_auth else f"External network caller of {proc.name}"
            net_bids = sorted(
                b.id for b in boundaries_by_proc.get(proc.id, ())
                if b.kind in {BoundaryKind.NETWORK, BoundaryKind.PRIVILEGE}
            )
            net_actors = sorted({
                actor_by_ext[f.source].id for f in proc_flows
                if f.target == proc.id and f.source in actor_by_ext
                and f.interaction in {
                    Interaction.NETWORK_RECEIVE, Interaction.NETWORK_LISTEN, Interaction.HTTP_REQUEST_HANDLE,
                    Interaction.AUTH_VERIFY, Interaction.DESERIALIZE,
                }
            })
            rid = element_id("role", {"derived": rkind.value, "process": proc.id})
            candidates.setdefault(
                rid,
                Role(
                    rid, label, rkind, trust,
                    f"Callers reaching {proc.name} across external network or content entry points.",
                    tuple(net_actors), tuple(sorted(ep.id for ep in net_eps)), tuple(net_bids), (),
                    Basis.DERIVED, bounded_evidence((ev for ep in net_eps for ev in ep.evidence), limit),
                ),
            )
        if rpc_ipc_eps:
            svc_bids = sorted(
                b.id for b in boundaries_by_proc.get(proc.id, ())
                if b.kind in {BoundaryKind.NETWORK, BoundaryKind.PROCESS}
            )
            svc_actors = sorted({
                actor_by_ext[f.source].id for f in proc_flows
                if f.target == proc.id and f.source in actor_by_ext
                and f.interaction in {Interaction.RPC_HANDLE, Interaction.LOCAL_IPC}
            })
            rid = element_id("role", {"derived": RoleKind.SERVICE_IDENTITY.value, "process": proc.id})
            candidates.setdefault(
                rid,
                Role(
                    rid, f"Peer service caller of {proc.name}", RoleKind.SERVICE_IDENTITY, TrustLevel.AUTHENTICATED,
                    f"Service or IPC callers invoking {proc.name} over RPC or local IPC.",
                    tuple(svc_actors), tuple(sorted(ep.id for ep in rpc_ipc_eps)), tuple(svc_bids), (),
                    Basis.DERIVED, bounded_evidence((ev for ep in rpc_ipc_eps for ev in ep.evidence), limit),
                ),
            )
        if local_eps:
            has_priv = any(ep.interaction is Interaction.PRIVILEGE_CHANGE for ep in local_eps)
            rkind = RoleKind.PRIVILEGED_ADMINISTRATOR if has_priv else RoleKind.LOCAL_OPERATOR
            loc_bids = sorted(
                b.id for b in boundaries_by_proc.get(proc.id, ())
                if b.kind in {BoundaryKind.LOCAL_USER, BoundaryKind.LAUNCH_ENVIRONMENT, BoundaryKind.PRIVILEGE}
            )
            loc_actors = sorted({
                actor_by_ext[f.source].id for f in proc_flows
                if f.target == proc.id and f.source in actor_by_ext
                and f.interaction in {
                    Interaction.ARGUMENT_READ, Interaction.ENVIRONMENT_READ, Interaction.PRIVILEGE_CHANGE,
                }
            })
            rid = element_id("role", {"derived": rkind.value, "process": proc.id})
            candidates.setdefault(
                rid,
                Role(
                    rid, f"Local operator of {proc.name}", rkind, TrustLevel.PRIVILEGED,
                    f"Local user or administrator supplying launch parameters or privilege transitions to {proc.name}.",
                    tuple(loc_actors), tuple(sorted(ep.id for ep in local_eps)), tuple(loc_bids), (),
                    Basis.DERIVED, bounded_evidence((ev for ep in local_eps for ev in ep.evidence), limit),
                ),
            )

    bounded = _bounded(list(candidates.values()), limits.max_roles, ROLE_BOUND, unit_id, gaps)
    kept = _by_id(bounded)
    kept_ids = {r.id for r in kept}

    for proc in sorted((e for e in elements_by_id.values() if e.kind is ElementKind.PROCESS), key=lambda e: e.id):
        proc_eps = eps_by_proc.get(proc.id, ())
        proc_flows = flows_by_proc.get(proc.id, ())
        has_auth = AuthProof.IDENTITY in auth_proofs(proc_flows)
        non_auth_net = [
            ep for ep in proc_eps
            if ep.interaction in {Interaction.NETWORK_RECEIVE, Interaction.HTTP_REQUEST_HANDLE, Interaction.RPC_HANDLE}
        ]
        local_priv = [
            ep for ep in proc_eps
            if ep.interaction in {Interaction.ARGUMENT_READ, Interaction.ENVIRONMENT_READ, Interaction.PRIVILEGE_CHANGE}
        ]
        declared_rids = [rid for rid in declared_role_ids_by_proc.get(proc.id, ()) if rid in kept_ids]
        mixed_multi_ep = len(proc_eps) >= 2 and (
            (bool(non_auth_net) and bool(local_priv))
            or (len(non_auth_net) >= 2 and not has_auth)
            or (bool(non_auth_net) and has_auth and len(proc_eps) > 1)
        )
        if declared_rids:
            unknowns.append(unknown(
                UnknownKind.ROLE_PRIVILEGE_AMBIGUOUS,
                f"role boundaries for {proc.name} rely on declared role hints without code-verified enforcement",
                subject_ids=tuple(sorted(declared_rids)),
                would_resolve=RESOLVE_CONTROLS,
            ))
        elif mixed_multi_ep:
            linked_roles = sorted(
                r.id for r in kept if set(r.allowed_entry_point_ids) & {ep.id for ep in proc_eps}
            )
            if linked_roles:
                unknowns.append(unknown(
                    UnknownKind.ROLE_PRIVILEGE_AMBIGUOUS,
                    f"multiple entry points on {proc.name} carry mixed or unverified authentication and privilege signals",
                    subject_ids=tuple(linked_roles),
                    would_resolve=RESOLVE_CONTROLS,
                ))

    for rid in sorted(set(declared_role_ids_by_proc.get("", ())) & kept_ids):
        unknowns.append(unknown(
            UnknownKind.ROLE_PRIVILEGE_AMBIGUOUS,
            f"declared role {rid} is not bound to verified enforcement on a specific process",
            subject_ids=(rid,),
            would_resolve=RESOLVE_CONTROLS,
        ))

    return kept


def _build_assumptions(
    facts: Sequence[Fact],
    elements_by_id: Mapping[str, Element],
    flows: Sequence[Flow],
    boundaries: Sequence[Boundary],
    entry_points: Sequence[EntryPoint],
    actors: Sequence[Actor],
    assets: Sequence[Asset],
    roles: Sequence[Role],
    limits: Limits,
    unit_id: str,
    gaps: list[Mapping[str, Any]],
    unknowns: list[Unknown],
) -> tuple[Assumption, ...]:
    if not elements_by_id:
        return ()
    limit = limits.max_evidence_refs_per_element
    known_subjects = (
        set(elements_by_id)
        | {f.id for f in flows}
        | {b.id for b in boundaries}
        | {ep.id for ep in entry_points}
        | {a.id for a in actors}
        | {a.id for a in assets}
        | {r.id for r in roles}
    )
    candidates: dict[str, Assumption] = {}
    untied = 0

    for group in _grouped(facts, FactKind.ASSUMPTION_HINT).values():
        lead = group[0]
        only_declared = all(fact.basis is Basis.DECLARED for fact in group)
        basis = Basis.DECLARED if only_declared else strongest(*(fact.basis for fact in group))
        category = _parse_assumption_category(lead.attributes.get("category"), AssumptionCategory.TRUST_BOUNDARY)
        state = _parse_assumption_state(lead.attributes.get("state"), only_declared=only_declared)
        stmt = next(
            (str(s).strip() for fact in group
             if isinstance(s := fact.attributes.get("statement"), str) and s.strip()),
            lead.name,
        )
        rationale = next(
            (str(s).strip() for fact in group
             if isinstance(s := fact.attributes.get("rationale"), str) and s.strip()),
            "Derived from target architecture or configuration observation.",
        )
        impact = next(
            (str(s).strip() for fact in group
             if isinstance(s := fact.attributes.get("impact_if_false"), str) and s.strip()),
            "Security controls relying on this assumption could be bypassed across the trust boundary.",
        )
        guidance = next(
            (str(s).strip() for fact in group
             if isinstance(s := fact.attributes.get("validation_guidance"), str) and s.strip()),
            "Verify runtime configuration, code-level enforcement and deployment posture against this claim.",
        )
        subj: set[str] = set()
        for raw_subj in (*_texts(lead.attributes.get("subject_hint")), *_texts(lead.attributes.get("subject_ids"))):
            if raw_subj in known_subjects:
                subj.add(raw_subj)
            else:
                for eid, elem in elements_by_id.items():
                    if elem.name.lower() == raw_subj.lower():
                        subj.add(eid)
        comps = frozenset(_fact_components(group))
        if not subj and comps:
            subj.update(eid for eid, elem in elements_by_id.items() if comps & frozenset(elem.component_ids))
        untied += not subj
        asid = element_id("assump", {"hint": lead.native_identity})
        candidates[asid] = Assumption(
            asid, category, state, stmt, rationale, impact, guidance,
            tuple(sorted(subj & known_subjects)), (), basis,
            bounded_evidence((ev for fact in group for ev in fact.evidence), limit),
        )

    if untied:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{untied} security assumptions named by the evidence are not shown to be about any part of the model; "
            "they are listed without a subject",
            unit_id=unit_id, scope_id=UNTIED_ASSUMPTIONS_SCOPE))

    for b in boundaries:
        if b.kind in {BoundaryKind.NETWORK, BoundaryKind.PROCESS}:
            asid = element_id("assump", {"derived": "boundary_validation", "boundary": b.id})
            bname = b.name or b.id
            candidates.setdefault(
                asid,
                Assumption(
                    asid,
                    AssumptionCategory.TRUST_BOUNDARY,
                    AssumptionState.UNVERIFIED_STATIC_SCOPE,
                    f"Inputs crossing {bname} are authenticated, integrity-protected and validated before use.",
                    f"{bname} separates callers of differing trust levels.",
                    "Unvalidated or unauthenticated traffic across the boundary enables spoofing, tampering or injection.",
                    "Inspect listener TLS/authentication middleware and input validation guards on every crossing flow.",
                    (b.id,), (), Basis.DERIVED, b.evidence,
                ),
            )
        elif b.kind is BoundaryKind.STORAGE:
            asid = element_id("assump", {"derived": "storage_custody", "boundary": b.id})
            bname = b.name or b.id
            candidates.setdefault(
                asid,
                Assumption(
                    asid,
                    AssumptionCategory.DATA_PROTECTION,
                    AssumptionState.UNVERIFIED_STATIC_SCOPE,
                    f"Persistent stores inside {bname} enforce access control and encryption at rest.",
                    f"{bname} encloses persistent or secret storage.",
                    "Unauthorized store access or unencrypted storage exposes or corrupts persistent records and secrets.",
                    "Verify store ACLs, connection credential scoping and encryption-at-rest settings.",
                    (b.id,), (), Basis.DERIVED, b.evidence,
                ),
            )
        elif b.kind is BoundaryKind.SUPPLY_CHAIN:
            asid = element_id("assump", {"derived": "supply_chain_integrity", "boundary": b.id})
            bname = b.name or b.id
            candidates.setdefault(
                asid,
                Assumption(
                    asid,
                    AssumptionCategory.EXTERNAL_DEPENDENCY,
                    AssumptionState.UNVERIFIED_STATIC_SCOPE,
                    f"External build inputs and dependencies crossing {bname} are pinned and integrity-verified.",
                    f"{bname} introduces external build or artifact dependencies.",
                    "Compromised upstream artifacts or unpinned build inputs achieve code execution in build or runtime.",
                    "Check lockfile digest pinning, provenance verification and CI runner isolation.",
                    (b.id,), (), Basis.DERIVED, b.evidence,
                ),
            )

    for asset in assets:
        if asset.sensitivity is AssetSensitivity.RESTRICTED_SECRET:
            asid = element_id("assump", {"derived": "secret_custody", "asset": asset.id})
            candidates.setdefault(
                asid,
                Assumption(
                    asid,
                    AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
                    AssumptionState.UNVERIFIED_STATIC_SCOPE,
                    f"{asset.name} is provisioned out-of-band, rotated and never logged in cleartext.",
                    "Restricted credentials and cryptographic material require strict lifecycle custody.",
                    "Cleartext exposure or static unrotated secrets allow caller impersonation or data decryption.",
                    "Confirm secret injection source, absence from source/logs and rotation policy.",
                    (asset.id, *asset.held_by), (), Basis.DERIVED, asset.evidence,
                ),
            )

    for proc in sorted((e for e in elements_by_id.values() if e.kind is ElementKind.PROCESS), key=lambda e: e.id):
        proc_eps = [ep for ep in entry_points if ep.process == proc.id]
        if proc_eps:
            asid = element_id("assump", {"derived": "authn_authz", "process": proc.id})
            candidates.setdefault(
                asid,
                Assumption(
                    asid,
                    AssumptionCategory.IDENTITY_AUTHENTICATION,
                    AssumptionState.UNVERIFIED_STATIC_SCOPE,
                    f"Entry points of {proc.name} enforce caller authentication and least-privilege authorization.",
                    f"{proc.name} exposes {len(proc_eps)} entry point(s) to external or local callers.",
                    "Missing or inconsistent checks allow unauthorized callers to invoke privileged operations.",
                    "Verify authentication and authorization guards on every entry point handler.",
                    (proc.id,), (), Basis.DERIVED,
                    bounded_evidence((ev for ep in proc_eps for ev in ep.evidence), limit),
                ),
            )

    bounded = _bounded(list(candidates.values()), limits.max_assumptions, ASSUMPTION_BOUND, unit_id, gaps,
                       importance=lambda item: (not item.subject_ids,),
                       label=lambda item: item.category.value)
    kept = _by_id(bounded)

    critical_subjects = (
        {b.id for b in boundaries if b.kind in {BoundaryKind.NETWORK, BoundaryKind.STORAGE, BoundaryKind.SUPPLY_CHAIN}}
        | {a.id for a in assets if a.sensitivity is AssetSensitivity.RESTRICTED_SECRET}
    )
    for item in kept:
        if item.state is AssumptionState.UNVERIFIED_STATIC_SCOPE and (
            item.basis is Basis.DECLARED or bool(set(item.subject_ids) & critical_subjects)
        ):
            unknowns.append(unknown(
                UnknownKind.ASSUMPTION_UNVERIFIED,
                f"security assumption ({item.category.value}) remains unverified in static scope: {item.statement}",
                subject_ids=(item.id,),
                would_resolve=RESOLVE_CONTROLS,
            ))

    return kept


def assemble(lane_results: Sequence[LaneResult], reference: Reference, limits: Limits, *,
             unit_id: str = "assembly.dfd") -> Assembly:
    """Join lane facts into the DFD records; the result does not depend on the order of its inputs."""
    facts = [fact for result in lane_results for fact in result.facts]
    limit = limits.max_evidence_refs_per_element
    supplied_documents = _collect_supplied_documents(facts)
    sites = _sites(facts, limit)
    raw_proc_things, libraries = _things(facts, FactKind.PROCESS), _things(facts, FactKind.LIBRARY)
    raw_folds = _folds(raw_proc_things, libraries, facts)
    processes, folds, decomposed_groups, non_primary_subsystems = _decompose_multi_module_processes(
        raw_proc_things, libraries, raw_folds, sites, facts, limit,
    )
    processes = _synthesize_scoped_runtime_processes(
        processes, libraries, folds, non_primary_subsystems, sites, limit,
    )
    owners = _Owners(processes, libraries, folds, non_primary_subsystems)
    unknowns: list[Unknown] = []
    gaps: list[Mapping[str, Any]] = []

    folded: dict[bytes, list[str]] = {}
    for key, library in libraries.items():
        for process in folds[key]:
            folded.setdefault(process, []).append(library.name)
        if not folds[key]:
            unknowns.append(unknown(UnknownKind.RUNTIME_ROLE_UNKNOWN,
                                    f"library {library.name} is not shown to link into any process",
                                    would_resolve=RESOLVE_LINKS))
    source_files = _source_files(processes, libraries, folds, sites, limits, unit_id, gaps)
    raw_processes = {key: _process(thing, folded.get(key, ()), limits, source_files.get(key, {}))
                     for key, thing in processes.items()}
    kept_proc_list = _bounded(list(raw_processes.values()), limits.max_processes, PROCESS_BOUND, unit_id, gaps)
    kept_proc_ids = {elem.id for elem in kept_proc_list}
    elements = {key: elem for key, elem in raw_processes.items() if elem.id in kept_proc_ids}
    proc_by_id = {elem.id: elem for elem in elements.values()}
    thing_by_proc_id = {elem.id: processes[key] for key, elem in elements.items()}
    all_proc_comps = frozenset(comp for elem in elements.values() for comp in elem.component_ids)
    names = {element.id: element.name for element in elements.values()}
    parent_scope_by_proc: dict[str, tuple[str, str]] = {}
    for dgroup in decomposed_groups:
        for sub_key in dgroup.subsystem_keys:
            if sub_key in elements:
                parent_scope_by_proc[elements[sub_key].id] = (dgroup.parent_id, dgroup.parent_name)

    raw_named_stores = _named_peers(facts, FactKind.DATA_STORE, ElementKind.DATA_STORE, "store", "store_type", limit)
    kept_named_store_elems = _bounded(
        [p.element for p in raw_named_stores], limits.max_data_stores, DATA_STORE_BOUND, unit_id, gaps,
    )
    kept_named_store_ids = frozenset(e.id for e in kept_named_store_elems)
    named_stores = {p.element.id: p for p in raw_named_stores if p.element.id in kept_named_store_ids}

    raw_named_exts = _named_peers(
        facts, FactKind.EXTERNAL_ENTITY, ElementKind.EXTERNAL_ENTITY, "ext", "entity_type", limit,
    )
    kept_named_ext_elems = _bounded(
        [p.element for p in raw_named_exts], limits.max_external_entities, EXTERNAL_ENTITY_BOUND, unit_id, gaps,
    )
    kept_named_ext_ids = frozenset(e.id for e in kept_named_ext_elems)
    named_exts = {p.element.id: p for p in raw_named_exts if p.element.id in kept_named_ext_ids}

    hint_boundaries_by_proc: dict[str, list[tuple[str, BoundaryKind, str, Basis, tuple[EvidenceRef, ...]]]] = {}
    for group in _grouped(facts, FactKind.BOUNDARY_HINT).values():
        lead = group[0]
        bkind = _parse_boundary_kind(lead.attributes.get("boundary_kind"))
        if bkind is None:
            continue
        bname = next(
            (str(n).strip() for fact in group if isinstance(n := fact.attributes.get("name"), str) and n.strip()),
            lead.name,
        )
        bbasis = _basis_preserving_declared(group)
        bev = bounded_evidence((ev for fact in group for ev in fact.evidence), limit)
        comps = frozenset(_fact_components(group))
        bunits = frozenset(
            u.strip() for fact in group
            for u in (
                (fact.attributes.get("build_unit_id"),)
                if isinstance(fact.attributes.get("build_unit_id"), str)
                else _texts(fact.attributes.get("build_unit_id"))
            )
            if isinstance(u, str) and u.strip()
        )
        for pid, proc in sorted(proc_by_id.items()):
            proc_units = thing_by_proc_id[pid].units
            comp_ok = not comps or not all_proc_comps or bool(comps & frozenset(proc.component_ids))
            unit_ok = not bunits or (bool(proc_units) and bool(bunits & frozenset(proc_units)))
            if comp_ok and unit_ok:
                bid = (
                    _boundary_id(pid, bkind)
                    if bkind not in {BoundaryKind.STORAGE, BoundaryKind.SUBSYSTEM}
                    else element_id("tb", {"hint": lead.native_identity, "process": pid})
                )
                hint_boundaries_by_proc.setdefault(pid, []).append((bid, bkind, bname, bbasis, bev))

    crossings: dict[tuple[str, str, str], _Crossing] = {}
    entry_points: list[EntryPoint] = []
    unowned: dict[tuple[str, str], int] = {}
    unowned_kinds: dict[tuple[str, str], int] = {}
    build_wide = 0
    unsettled: list[_Site] = []
    maybe_elsewhere: list[_Site] = []
    not_compiled: list[_Site] = []
    shared_entry_points: set[str] = set()
    owned_sites = [(site, *owners.of(site)) for site in sites]
    from_server = _fed_by_a_server(owned_sites, owners)
    other_sender: dict[bytes, list[EntryPoint]] = {}
    program_of = {elem.id: _program_of(key, processes[key]) for key, elem in elements.items()}

    def entry_point(site: _Site, process: str, keys: frozenset[bytes]) -> EntryPoint:
        found = EntryPoint(
            element_id("ep", {"process": process, "fact": site.identity}), process, site.interaction,
            site.source_class, site.enclosing_symbol, site.basis, site.evidence)
        if len(owners.programs(keys)) > 1:
            shared_entry_points.add(found.id)
        program = program_of[process]
        if program in from_server and _sender(site) == LOGGED_IN_USER:
            if from_server[program]:
                found = replace(found, source_class=LIKELY_SERVER.format(declared=site.source_class))
            other_sender.setdefault(program, []).append(found)
        return found

    for site, keys, ownership in owned_sites:
        owning = sorted(elements[key].id for key in keys if key in elements)
        if ownership == UNDECIDED:
            build_wide += 1
            continue
        if ownership in WITHOUT_OWNER:
            (unsettled if ownership == UNSETTLED else not_compiled).append(site)
            continue
        if keys and owners.unsettled(site.path, site.presence):
            maybe_elsewhere.append(site)
        if not owning:
            if not keys:
                segment = site.path.split("/", 1)[0] if site.path else "an unstated path"
                unowned[(site.interaction.value, segment)] = unowned.get((site.interaction.value, segment), 0) + 1
                kind = (runtime_family(site.path) or "unknown runtime", site.interaction.value)
                unowned_kinds[kind] = unowned_kinds.get(kind, 0) + 1
            continue
        rule = reference.boundary_for(site.interaction)
        for process in owning:
            proc_elem = proc_by_id[process]
            proc_thing = thing_by_proc_id[process]
            peer_scope_id, peer_scope_name = parent_scope_by_proc.get(process, (process, names[process]))
            high_level_data = _HIGH_LEVEL_FLOW_DATA.get(site.interaction) if process in parent_scope_by_proc else None
            hint_extra = tuple(
                bid for bid, bkind, _, _, _ in hint_boundaries_by_proc.get(process, ())
                if bkind not in {BoundaryKind.STORAGE, BoundaryKind.SUBSYSTEM}
            )
            matched_stores = sorted(
                (p for p in named_stores.values()
                 if _store_matches_interaction(p, site.interaction) and _speaks_for(p, site.path)
                 and _peer_matches_process(p, proc_elem, proc_thing, all_proc_comps)),
                key=lambda p: p.element.id,
            )
            if site.interaction is Interaction.SECRET_READ:
                entry_points.append(entry_point(site, process, keys))
                if matched_stores:
                    for target_store in matched_stores:
                        sid = target_store.element.id
                        sbid = _storage_boundary_id(sid)
                        made = _Crossing(
                            process, sid, ElementKind.DATA_STORE, target_store.element.name,
                            target_store.element.attributes, site.interaction, INBOUND, BoundaryKind.STORAGE,
                            boundary_id=sbid, boundary_inside=(sid,), extra_crosses=hint_extra, named_peer=True,
                            flow_data=high_level_data,
                        )
                        crossing = crossings.setdefault((process, sid, site.interaction.value), made)
                        crossing.sites.append(site)
                        crossing.ownership.append(ownership)
                else:
                    sid = element_id("store", {"process": peer_scope_id, "interaction": site.interaction.value})
                    sname = STORE_NAMES[Interaction.SECRET_READ].format(name=peer_scope_name)
                    sbid = _storage_boundary_id(sid)
                    made = _Crossing(
                        process, sid, ElementKind.DATA_STORE, sname,
                        {"interaction": site.interaction.value, "process": peer_scope_id, "store_type": "secret_store"},
                        site.interaction, INBOUND, BoundaryKind.STORAGE,
                        boundary_id=sbid, boundary_inside=(sid,), extra_crosses=hint_extra,
                        flow_data=high_level_data,
                    )
                    crossing = crossings.setdefault((process, sid, site.interaction.value), made)
                    crossing.sites.append(site)
                    crossing.ownership.append(ownership)
                continue

            if rule is None:
                if matched_stores:
                    for target_store in matched_stores:
                        sid = target_store.element.id
                        sbid = _storage_boundary_id(sid)
                        made = _Crossing(
                            process, sid, ElementKind.DATA_STORE, target_store.element.name,
                            target_store.element.attributes, site.interaction, OUTBOUND, BoundaryKind.STORAGE,
                            boundary_id=sbid, boundary_inside=(sid,), extra_crosses=hint_extra, named_peer=True,
                            flow_data=high_level_data,
                        )
                        crossing = crossings.setdefault((process, sid, site.interaction.value), made)
                        crossing.sites.append(site)
                        crossing.ownership.append(ownership)
                else:
                    peer = element_id("store", {"process": peer_scope_id, "interaction": site.interaction.value})
                    name = STORE_NAMES.get(site.interaction, "Store reached by {name} through " + site.interaction.value)
                    made = _Crossing(process, peer, ElementKind.DATA_STORE, name.format(name=peer_scope_name),
                                     {"interaction": site.interaction.value, "process": peer_scope_id}, site.interaction,
                                     OUTBOUND, None, extra_crosses=hint_extra, flow_data=high_level_data)
                    crossing = crossings.setdefault((process, peer, site.interaction.value), made)
                    crossing.sites.append(site)
                    crossing.ownership.append(ownership)
                continue

            if rule.direction == INBOUND:
                entry_points.append(entry_point(site, process, keys))
            matched_exts = sorted(
                (p for p in named_exts.values()
                 if _ext_matches_interaction(p, site.interaction) and _speaks_for(p, site.path)
                 and (site.proof is AuthProof.IDENTITY or p.subtype != "idp")
                 and _peer_matches_process(p, proc_elem, proc_thing, all_proc_comps)),
                key=lambda p: p.element.id,
            )
            if matched_exts:
                for target_ext in matched_exts:
                    eid = target_ext.element.id
                    ext_extra = list(hint_extra)
                    if target_ext.subtype in {"ci_runner", "supply_chain"}:
                        sc_bid = _boundary_id(process, BoundaryKind.SUPPLY_CHAIN)
                        if sc_bid not in ext_extra:
                            ext_extra.append(sc_bid)
                    primary_bid = _boundary_id(process, rule.boundary_kind)
                    made = _Crossing(
                        process, eid, ElementKind.EXTERNAL_ENTITY, target_ext.element.name,
                        target_ext.element.attributes, site.interaction, rule.direction, rule.boundary_kind,
                        boundary_id=primary_bid, boundary_inside=(process,),
                        extra_crosses=tuple(ext_extra), named_peer=True, flow_data=high_level_data,
                    )
                    crossing = crossings.setdefault((process, eid, site.interaction.value), made)
                    crossing.sites.append(site)
                    crossing.ownership.append(ownership)
            else:
                peer = element_id("ext", {"process": peer_scope_id, "key": rule.external_key})
                primary_bid = _boundary_id(process, rule.boundary_kind)
                made = _Crossing(process, peer, ElementKind.EXTERNAL_ENTITY, rule.external_name,
                                 {"external_key": rule.external_key, "process": peer_scope_id}, site.interaction,
                                 rule.direction, rule.boundary_kind,
                                 boundary_id=primary_bid, boundary_inside=(process,), extra_crosses=hint_extra,
                                 flow_data=high_level_data)
                crossing = crossings.setdefault((process, peer, site.interaction.value), made)
                crossing.sites.append(site)
                crossing.ownership.append(ownership)

    for (interaction, segment), count in sorted(unowned.items()):
        unknowns.append(unknown(
            UnknownKind.FLOW_ENDPOINT_UNRESOLVED,
            f"{count} {interaction} interaction sites under {segment} are not attributed to any process",
            would_resolve=RESOLVE_OWNER))
    if unowned_kinds:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{sum(unowned_kinds.values())} of {len(sites)} interaction sites belong to no known process and have no "
            "flow: " + ", ".join(f"{count} {family} {interaction}"
                                 for (family, interaction), count in sorted(unowned_kinds.items())),
            unit_id=unit_id, scope_id=UNOWNED_SCOPE))
    if build_wide:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{build_wide} of {len(sites)} interaction sites are known only by the build that compiled them; which "
            "of its programs contain the code is not known, so they are given to no program and have no flow",
            unit_id=unit_id, scope_id=SHARED_BUILD_SCOPE))
    if unsettled:
        reasons = Counter(reason for site in unsettled for reason in {*site.presence["unknown"].values()})
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"for {len(unsettled)} of {len(sites)} interaction sites the build records do not settle which build "
            "compiled the code, so they are given to no program and have no flow; "
            + "; ".join(f"{count}: {reason}" for reason, count in sorted(reasons.items())) + _files_of(unsettled),
            unit_id=unit_id, scope_id=UNSETTLED_SCOPE))
    if maybe_elsewhere:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{len(maybe_elsewhere)} of {len(sites)} interaction sites have a program, but the records of a build do "
            f"not settle whether it compiled the code, or which of its programs has it{_files_of(maybe_elsewhere)}",
            unit_id=unit_id, scope_id=PARTLY_SETTLED_SCOPE))
    if not_compiled:
        gaps.append(producer_gap(
            GapCode.LOCATION_UNRESOLVED,
            f"{len(not_compiled)} of {len(sites)} interaction sites are in code that every captured build left out, so "
            f"they belong to no program and have no flow; a build with other settings may have them"
            f"{_files_of(not_compiled)}",
            unit_id=unit_id, scope_id=NOT_COMPILED_SCOPE))
    unknowns.extend(_unsettled_senders(other_sender, from_server, processes))

    peer_components = {item.element.id: {*item.element.component_ids}
                       for item in (*named_stores.values(), *named_exts.values())}
    for crossing in crossings.values():
        if crossing.peer_kind is ElementKind.DATA_STORE:  # a store has the components of all its programs
            peer_components.setdefault(crossing.peer, set()).update(proc_by_id[crossing.process].component_ids)
    judged = judged_places(facts)
    by_flow = {(flow := _flow(crossing, limits, reference, judged, frozenset((
        *proc_by_id[crossing.process].component_ids, *peer_components.get(crossing.peer, ()))))).id: (flow, crossing)
        for crossing in crossings.values()}
    flows = _bounded([flow for flow, _ in by_flow.values()], limits.max_flows, FLOW_BOUND, unit_id, gaps,
                     importance=lambda flow: (not flow.crosses,), label=lambda flow: flow.interaction.value)
    entry_points = _bounded(
        list(_by_id(entry_points)), limits.max_entry_points, ENTRY_POINT_BOUND, unit_id, gaps,
        importance=lambda item: (_boundary_order(reference, item.interaction),),
        label=lambda item: item.interaction.value)

    shared_count = Counter(item.process for item in entry_points if item.id in shared_entry_points)
    elements = {key: elem if elem.id not in shared_count else replace(
        elem, attributes={**elem.attributes, "shared_entry_point_count": shared_count[elem.id]})
        for key, elem in elements.items()}

    remote = {by_flow[flow.id][1].process for flow in flows
              if takes_remote_input(reference, flow.interaction) or contacts_other_machine(reference, flow.interaction)}
    remote.update(item.process for item in entry_points if remote_sender(item.source_class))
    exposed = {pid for pid, items in hint_boundaries_by_proc.items()
               if any(bkind is BoundaryKind.DEPLOYMENT_EXPOSURE for _, bkind, _, _, _ in items)}
    reachable = {program_of[pid] for pid in remote | exposed if pid in program_of}
    in_builds = _reviewed_builds(
        {key: processes[key] for key in elements},
        {key for key, elem in elements.items() if program_of[elem.id] in reachable})
    elements = {key: replace(elem, attributes={
        **elem.attributes, "reviewed_builds": state, **({} if why is None else {"reviewed_builds_reason": why})})
        for key, elem in elements.items() for state, why in (in_builds[key],)}
    if any(thing.scopes for thing in (*processes.values(), *libraries.values())):
        open_ = {program_of[elem.id]: in_builds[key][1] for key, elem in elements.items()
                 if in_builds[key][0] == REVIEWED_BUILDS_UNKNOWN and processes[key].units}
        if open_:
            gaps.append(producer_gap(
                GapCode.LOCATION_UNRESOLVED,
                f"for {len(open_)} of {len(set(program_of.values()))} programs the build evidence does not say whether "
                "a reviewed build has them; they keep their priority: " + "; ".join(
                    f"{count}: {why}" for why, count in sorted(Counter(map(str, open_.values())).items())),
                unit_id=unit_id, scope_id=BUILD_STATE_SCOPE))

    peers_raw: dict[str, list[Flow]] = {}
    for flow in flows:
        peers_raw.setdefault(by_flow[flow.id][1].peer, []).append(flow)

    store_candidates: dict[str, Element] = {eid: p.element for eid, p in named_stores.items()}
    ext_candidates: dict[str, Element] = {eid: p.element for eid, p in named_exts.items()}
    # Control results decide what a flow cites, never what its peer cites: the peer's citations choose its pieces.
    unweighted = {key: bounded_evidence(_site_evidence(crossing), limit) for key, (_, crossing) in by_flow.items()}
    for peer, touching in sorted(peers_raw.items()):
        crossing = by_flow[touching[0].id][1]
        evidence = bounded_evidence((item for flow in touching for item in unweighted[flow.id]), limit)
        touching_comps = sorted({
            comp for flow in touching
            for pid in (by_flow[flow.id][1].process,)
            if pid in proc_by_id
            for comp in proc_by_id[pid].component_ids
        })
        if crossing.peer_kind is ElementKind.DATA_STORE:
            if peer in store_candidates:
                existing_store = store_candidates[peer]
                merged_comps = tuple(sorted(set(existing_store.component_ids) | set(touching_comps)))
                store_candidates[peer] = replace(
                    existing_store,
                    evidence=bounded_evidence((*existing_store.evidence, *evidence), limit),
                    component_ids=merged_comps,
                )
            else:
                store_candidates[peer] = Element(
                    peer, ElementKind.DATA_STORE, crossing.peer_name, NameBasis.DERIVED, Basis.DERIVED,
                    evidence, crossing.peer_attributes, tuple(touching_comps),
                )
        else:
            if peer in ext_candidates:
                existing_ext = ext_candidates[peer]
                ext_candidates[peer] = replace(
                    existing_ext,
                    evidence=bounded_evidence((*existing_ext.evidence, *evidence), limit),
                )
            else:
                ext_candidates[peer] = Element(
                    peer, ElementKind.EXTERNAL_ENTITY, crossing.peer_name, NameBasis.DERIVED, Basis.DERIVED,
                    evidence, crossing.peer_attributes,
                )

    kept_stores = _bounded(list(store_candidates.values()), limits.max_data_stores, DATA_STORE_BOUND, unit_id, gaps)
    kept_exts = _bounded(
        list(ext_candidates.values()), limits.max_external_entities, EXTERNAL_ENTITY_BOUND, unit_id, gaps,
    )
    surviving_elem_ids = kept_proc_ids | {e.id for e in kept_stores} | {e.id for e in kept_exts}
    flows = [f for f in flows if f.source in surviving_elem_ids and f.target in surviving_elem_ids]

    peers: dict[str, list[Flow]] = {}
    crossed: dict[str, list[Flow]] = {}
    for flow in flows:
        peers.setdefault(by_flow[flow.id][1].peer, []).append(flow)
        for boundary in flow.crosses:
            crossed.setdefault(boundary, []).append(flow)

    final_stores: list[Element] = []
    for store in kept_stores:
        if store.id in named_stores:
            final_stores.append(store)
        elif store.id in peers:
            final_stores.append(store)
            if store.attributes.get("store_type") != "secret_store":
                unknowns.append(unknown(
                    UnknownKind.DATASTORE_UNIDENTIFIED,
                    f"which store {store.name} is, is not named by the evidence",
                    subject_ids=(store.id,), would_resolve=RESOLVE_STORE,
                ))

    final_exts: list[Element] = []
    actors: list[Actor] = []
    for ext in kept_exts:
        touching = peers.get(ext.id, ())
        if ext.id not in named_exts and not touching:
            continue
        final_exts.append(ext)
        if not touching:
            continue
        positions: set[str] = set()
        crossed_kinds: set[BoundaryKind] = set()
        for flow in touching:
            kind = by_flow[flow.id][1].boundary_kind
            if kind is not None:
                crossed_kinds.add(kind)
                for template in reference.templates_for(flow.interaction, kind, flow.attributes["direction"]):
                    positions.update(reference.crosswalk_for(template.template_id)["attacker_positions"])
        if crossed_kinds & _EXTERNAL_REPUDIATION_BOUNDARIES:
            for etemplate in reference.element_templates_for(ElementKind.EXTERNAL_ENTITY):
                positions.update(reference.crosswalk_for(etemplate.template_id)["attacker_positions"])
        ev = bounded_evidence((item for flow in touching for item in flow.evidence), limit)
        actors.append(Actor(element_id("actor", ext.id), ext.id, tuple(sorted(positions)), ev))

    raw_boundaries: dict[str, Boundary] = {}
    kinds: dict[str, set[BoundaryKind]] = {}
    hint_meta = {
        bid: (pid, bkind, bname, bbasis, bev)
        for pid, items in hint_boundaries_by_proc.items()
        for bid, bkind, bname, bbasis, bev in items
    }
    store_by_id = {s.id: s for s in final_stores}

    for boundary_id, crossing_flows in sorted(crossed.items()):
        sample_crossing = by_flow[crossing_flows[0].id][1]
        flow_ev = bounded_evidence((item for flow in crossing_flows for item in flow.evidence), limit)
        if boundary_id in hint_meta:
            pid, bkind, bname, bbasis, bev = hint_meta[boundary_id]
            kinds.setdefault(pid, set()).add(bkind)
            raw_boundaries[boundary_id] = Boundary(
                boundary_id, bkind, (pid,), bbasis, bounded_evidence((*bev, *flow_ev), limit), bname,
            )
        elif sample_crossing.boundary_id == boundary_id and sample_crossing.boundary_kind is BoundaryKind.STORAGE:
            inside = sample_crossing.boundary_inside
            sname = store_by_id[inside[0]].name if inside and inside[0] in store_by_id else sample_crossing.peer_name
            kinds.setdefault(sample_crossing.process, set()).add(BoundaryKind.STORAGE)
            raw_boundaries[boundary_id] = Boundary(
                boundary_id, BoundaryKind.STORAGE, inside, Basis.DERIVED, flow_ev,
                _boundary_label(BoundaryKind.STORAGE, sname),
            )
        else:
            pid = sample_crossing.process
            bkind = (
                BoundaryKind.SUPPLY_CHAIN
                if boundary_id == _boundary_id(pid, BoundaryKind.SUPPLY_CHAIN)
                else sample_crossing.boundary_kind or BoundaryKind.NETWORK
            )
            kinds.setdefault(pid, set()).add(bkind)
            raw_boundaries[boundary_id] = Boundary(
                boundary_id, bkind, (pid,), Basis.DERIVED, flow_ev,
                _boundary_label(bkind, names.get(pid, pid)),
            )

    for store in final_stores:
        if store.id in named_stores or store.attributes.get("store_type") == "secret_store":
            sbid = _storage_boundary_id(store.id)
            raw_boundaries.setdefault(
                sbid,
                Boundary(
                    sbid, BoundaryKind.STORAGE, (store.id,), store.basis, store.evidence,
                    _boundary_label(BoundaryKind.STORAGE, store.name),
                ),
            )

    for pid, items in sorted(hint_boundaries_by_proc.items()):
        for bid, bkind, bname, bbasis, bev in items:
            if bkind in {BoundaryKind.STORAGE, BoundaryKind.SUBSYSTEM} and bid not in raw_boundaries:
                raw_boundaries[bid] = Boundary(bid, bkind, (pid,), bbasis, bev, bname)

    enclosing_crosses_by_flow: dict[str, list[str]] = {}
    for dgroup in decomposed_groups:
        surviving_subs = tuple(sorted(
            elements[sub_key].id for sub_key in dgroup.subsystem_keys if sub_key in elements
        ))
        if len(surviving_subs) >= 2:
            surviving_set = set(surviving_subs)
            crossing_group_flows = [
                f for f in flows
                if (f.source in surviving_set) != (f.target in surviving_set)
            ]
            if crossing_group_flows:
                pbid = element_id("tb", {"process_group": dgroup.parent_id, "kind": BoundaryKind.PROCESS.value})
                group_ev = bounded_evidence(
                    (*dgroup.evidence, *(item for flow in crossing_group_flows for item in flow.evidence)),
                    limit,
                )
                raw_boundaries.setdefault(
                    pbid,
                    Boundary(
                        pbid,
                        BoundaryKind.PROCESS,
                        surviving_subs,
                        dgroup.basis,
                        group_ev,
                        f"Application process boundary enclosing {dgroup.parent_name}",
                    ),
                )
                for flow in crossing_group_flows:
                    enclosing_crosses_by_flow.setdefault(flow.id, []).append(pbid)

    if enclosing_crosses_by_flow:
        flows = [
            replace(f, crosses=tuple(sorted(set(f.crosses) | set(enclosing_crosses_by_flow[f.id]))))
            if f.id in enclosing_crosses_by_flow
            else f
            for f in flows
        ]

    kept_boundaries = _bounded(list(raw_boundaries.values()), limits.max_boundaries, BOUNDARY_BOUND, unit_id, gaps,
                               importance=lambda item: (item.kind not in _OUTSIDE_BOUNDARIES,),
                               label=lambda item: item.kind.value)
    kept_boundary_ids = {b.id for b in kept_boundaries}
    flows = [
        f if set(f.crosses) <= kept_boundary_ids
        else replace(f, crosses=tuple(b for b in f.crosses if b in kept_boundary_ids))
        for f in flows
    ]

    named_network_peers = {crossing.process for flow in flows if (crossing := by_flow[flow.id][1]).named_peer
                           and crossing.boundary_kind is BoundaryKind.NETWORK}
    for process in sorted(elements.values(), key=lambda item: item.id):
        subject, name = (process.id,), process.name
        unknowns.append(unknown(
            UnknownKind.RUNTIME_ROLE_UNKNOWN,
            f"whether {name} runs as a service, a command-line tool or a test helper is not established",
            subject_ids=subject, would_resolve=RESOLVE_DEPLOYMENT))
        unknowns.append(unknown(UnknownKind.DEPLOYMENT_NOT_DESCRIBED,
                                f"where and how {name} is deployed is not described by any accepted input",
                                subject_ids=subject, would_resolve=RESOLVE_DEPLOYMENT))
        if process.id not in kinds:
            unknowns.append(unknown(UnknownKind.BOUNDARY_NOT_ESTABLISHED,
                                    f"no evidenced flow of {name} crosses a trust boundary",
                                    subject_ids=subject, would_resolve=RESOLVE_INTERACTIONS))
        if BoundaryKind.NETWORK in kinds.get(process.id, ()):
            if process.id not in named_network_peers and not any(
                p.runtimes is None and _peer_matches_process(p, process, thing_by_proc_id[process.id], all_proc_comps)
                for p in named_exts.values()
            ):
                unknowns.append(unknown(UnknownKind.PEER_UNIDENTIFIED,
                                        f"who the network peers of {name} are is not established",
                                        subject_ids=subject, would_resolve=RESOLVE_DEPLOYMENT))
            unknowns.append(unknown(UnknownKind.PROTOCOL_UNKNOWN,
                                    f"which protocol {name} speaks on the network is not established",
                                    subject_ids=subject, would_resolve=RESOLVE_DEPLOYMENT))
            proofs = auth_proofs(f for f in flows if process.id in (f.source, f.target))
            if AuthProof.IDENTITY not in proofs:
                checked = " and ".join(_PROOF_NAMES[proof] for proof in sorted(proofs))
                unknowns.append(unknown(UnknownKind.AUTHENTICATION_NOT_LOCATED,
                                        f"code of {name} sets up a check of {checked}; where a connection is tied to a "
                                        "user account is not located" if proofs else
                                        f"where {name} authenticates a network peer is not located",
                                        subject_ids=subject, would_resolve=RESOLVE_INTERACTIONS))
    if not elements:
        unknowns.append(unknown(UnknownKind.NO_ELEMENT_ESTABLISHED,
                                "no process is established: no accepted input names an executable build point "
                                "or a built executable",
                                would_resolve=RESOLVE_FIRST_ELEMENT))

    all_elements = _by_id((*elements.values(), *final_stores, *final_exts))
    elements_by_id = {e.id: e for e in all_elements}
    sorted_flows = _by_id(flows)
    sorted_boundaries = _by_id(kept_boundaries)
    sorted_eps = _by_id(entry_points)
    sorted_actors = _by_id(actors)

    files = {flow.id: evidence_files(flow.evidence).union(
        site.path.replace("\\", "/") for site in by_flow[flow.id][1].sites if site.path) for flow in sorted_flows}
    assets = _build_assets(
        facts, elements_by_id, sorted_flows, kept_named_store_ids, owners,
        {key: elem.id for key, elem in elements.items()}, limits, unit_id, gaps, files,
    )
    roles = _build_roles(
        facts, elements_by_id, sorted_flows, sorted_boundaries, sorted_eps, sorted_actors,
        limits, unit_id, gaps, unknowns,
    )
    assumptions = _build_assumptions(
        facts, elements_by_id, sorted_flows, sorted_boundaries, sorted_eps, sorted_actors, assets, roles,
        limits, unit_id, gaps, unknowns,
    )

    operations = {flow.id: {found for site in by_flow[flow.id][1].sites for item in site.evidence
                            if (found := cited_operation(item)) is not None} for flow in sorted_flows}

    return Assembly(
        all_elements,
        sorted_flows,
        sorted_boundaries,
        sorted_eps,
        sorted_actors,
        _by_id(unknowns),
        tuple(gaps),
        assets=assets,
        roles=roles,
        assumptions=assumptions,
        pieces=(),
        supplied_documents=supplied_documents,
        evidence_files={item.id: tuple(sorted(files[item.id])) for item in (*sorted_flows, *assets)
                        if files[item.id] - evidence_files(item.evidence)},
        flow_operations={flow.id: tuple(f"{path}:{line}" for path, line in sorted(operations[flow.id]))
                         for flow in sorted_flows if operations[flow.id] - set(map(cited_operation, flow.evidence))},
        unweighted_locations={flow.id: tuple(item.locator for item in unweighted[flow.id] if item.locator)
                              for flow in sorted_flows if unweighted[flow.id] != flow.evidence},
    )
