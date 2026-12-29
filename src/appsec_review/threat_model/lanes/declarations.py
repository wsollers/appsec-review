"""The declarations, inventory, tagging, CI, static-observation and OWASP lane (step ``facts.declarations``).

Extracts deterministic, evidence-backed ``Fact`` records across declared upstream evidence without
reading the target tree or opening shards directly:
- ``job_target_catalog``: ``declaration_symbols``, ``target_documents``; ``components`` and
  ``catalog_documents`` only to find the files of a component (the structure lane accounts for both)
- ``job_dependency_intelligence``: ``dependency_context``, ``native_spdx``
- ``job_security_tagging``: ``tag_assignments``
- ``job_ci_configuration_analysis``: ``ci_observations``, ``ci_findings``
- ``job_evidence_collection``: ``static_tool_observations``
- ``job_owasp_control_assessment``: ``owasp_workbench``, ``owasp_control_gaps``

Trust invariant (AGENTS.md): target-owned documents (``target_documents``) are untrusted declarations,
never verified security controls. Every citation from ``target_documents`` uses ``Basis.DECLARED``,
carries ``supplied_document`` in ``attributes``, and never emits ``MITIGATION_HINT`` with
``state_hint="evidence_found"``.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
import re
from typing import Any, Callable, Iterable, Mapping, Sequence

from appsec_review.generic_key_hits import GENERIC_KEY_RULE, ORDINARY_CODE_REASON, KeyHit, key_hit
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.project_sources import could_name
from appsec_review.owasp_workbench.failures import place_of
from appsec_review.retrieval.model import EntityKind
from appsec_review.tag_subjects import subject_components
from appsec_review.threat_model import view as views
from appsec_review.threat_model.contract import (
    BASIS_PRECEDENCE,
    AssetKind,
    AssetSensitivity,
    AssumptionCategory,
    AssumptionState,
    Basis,
    BoundaryKind,
    EvidenceRecord,
    EvidenceRef,
    Fact,
    FactKind,
    InputLedgerRow,
    InputState,
    LaneResult,
    Limits,
    MitigationState,
    RoleKind,
    SecurityProperty,
    Stride,
    TrustLevel,
    canonical,
    canonical_sha256,
    cite,
    cite_artifact,
    merge_evidence,
    strongest,
)
from appsec_review.threat_model.languages import module_stem, runtime_family
from appsec_review.threat_model.reference import Reference
from appsec_review.threat_model.view import EvidenceView, LineRange

COMPONENTS_INPUT = ("job_target_catalog", "components")
PROJECTS_INPUT = ("job_target_catalog", "catalog_documents")
SYMBOLS_INPUT = ("job_target_catalog", "declaration_symbols")
DOCUMENTS_INPUT = ("job_target_catalog", "target_documents")
DEPENDENCY_INPUT = ("job_dependency_intelligence", "dependency_context")
SPDX_INPUT = ("job_dependency_intelligence", "native_spdx")
TAGS_INPUT = ("job_security_tagging", "tag_assignments")
CI_OBSERVATIONS_INPUT = ("job_ci_configuration_analysis", "ci_observations")
CI_FINDINGS_INPUT = ("job_ci_configuration_analysis", "ci_findings")
STATIC_OBS_INPUT = ("job_evidence_collection", "static_tool_observations")
CODEQL_OBS_INPUT = ("job_codeql_analysis", "codeql_observations")
CLANG_STATIC_OBS_INPUT = ("job_clang_static_analysis", "clang_static_observations")
INFER_OBS_INPUT = ("job_cpp_compiled_analysis", "infer_observations")
OWASP_WORKBENCH_INPUT = ("job_owasp_control_assessment", "owasp_workbench")
OWASP_GAPS_INPUT = ("job_owasp_control_assessment", "owasp_control_gaps")

_LOCATOR = re.compile(r"([^:]+):(\d+)-(\d+)(?=[#@])")  # ``SourceSpan.locator``
DECLARATION_BOUND = "declarations.max_declaration_records"
COMPONENT_ASSET = "owasp_component_asset"
# What the projects whose file lists are read can compile.
_PROJECT_FAMILIES = frozenset({"native", "dotnet"})
COMPILED_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".c++")
OWASP_FAMILIES = ("control-result", "finding-package", "component-classification")

_DATASTORE_PACKAGES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("psycopg", "psycopg2", "asyncpg", "pg", "postgres", "postgresql", "mysql", "pymysql", "mariadb",
      "sqlite", "sqlite3", "aiosqlite", "sqlalchemy", "sqlmodel", "prisma", "typeorm", "sequelize",
      "knex", "hibernate", "jdbc", "jooq", "diesel", "sqlx", "gorm", "ent", "mssql", "pyodbc", "oracle"), "sql"),
    (("mongodb", "pymongo", "motor", "mongoose", "dynamodb", "cassandra", "scylla", "couchdb", "couchbase",
      "neo4j", "arangodb", "firestore", "cosmos", "elasticsearch", "opensearch", "leveldb", "rocksdb",
      "etcd", "consul"), "nosql"),
    (("redis", "ioredis", "aioredis", "valkey", "memcached", "pymemcache", "hazelcast"), "cache"),
    (("kafka", "aiokafka", "confluent-kafka", "kafkajs", "rabbitmq", "pika", "aio-pika", "amqplib",
      "celery", "bull", "bullmq", "nats", "pulsar", "activemq", "sqs"), "queue"),
    (("boto3", "botocore", "s3", "aws-sdk-s3", "@aws-sdk/client-s3", "minio", "azure-storage-blob",
      "@azure/storage-blob", "google-cloud-storage", "@google-cloud/storage", "gcs"), "object_store"),
)

_EXTERNAL_SDK_PACKAGES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("oauthlib", "authlib", "requests-oauthlib", "auth0", "okta", "msal", "pyjwt", "python-jose",
      "jose", "jsonwebtoken", "jwks-rsa", "passport", "keycloak", "oidc", "openid", "cognito",
      "firebase-admin"), "idp"),
    (("boto3", "botocore", "aws-sdk", "@aws-sdk/", "azure-identity", "azure-keyvault", "azure-mgmt",
      "@azure/", "google-cloud-", "@google-cloud/", "kubernetes"), "cloud_api"),
    (("grpc", "grpcio", "@grpc/grpc-js", "protobuf", "thrift", "twirp", "connectrpc"), "rpc_peer"),
    (("stripe", "braintree", "adyen", "paypal", "twilio", "sendgrid", "slack-sdk", "@slack/",
      "openai", "anthropic", "langchain", "sentry-sdk", "datadog"), "third_party_api"),
    (("requests", "httpx", "aiohttp", "urllib3", "axios", "node-fetch", "undici", "got", "superagent",
      "okhttp", "retrofit", "reqwest", "libcurl", "curl"), "http_peer"),
)

_STRIDE_VALUES = frozenset(item.value for item in Stride)
_ROLE_KIND_MAP: Mapping[str, str] = {
    "external_user": RoleKind.UNAUTHENTICATED_EXTERNAL.value,
    "unauthenticated": RoleKind.UNAUTHENTICATED_EXTERNAL.value,
    "anonymous": RoleKind.UNAUTHENTICATED_EXTERNAL.value,
    "public": RoleKind.UNAUTHENTICATED_EXTERNAL.value,
    "unauthenticated_external": RoleKind.UNAUTHENTICATED_EXTERNAL.value,
    "authenticated_user": RoleKind.AUTHENTICATED_USER.value,
    "user": RoleKind.AUTHENTICATED_USER.value,
    "member": RoleKind.AUTHENTICATED_USER.value,
    "customer": RoleKind.AUTHENTICATED_USER.value,
    "administrator": RoleKind.PRIVILEGED_ADMINISTRATOR.value,
    "admin": RoleKind.PRIVILEGED_ADMINISTRATOR.value,
    "superuser": RoleKind.PRIVILEGED_ADMINISTRATOR.value,
    "root": RoleKind.PRIVILEGED_ADMINISTRATOR.value,
    "privileged_administrator": RoleKind.PRIVILEGED_ADMINISTRATOR.value,
    "service_account": RoleKind.SERVICE_IDENTITY.value,
    "service": RoleKind.SERVICE_IDENTITY.value,
    "workload": RoleKind.SERVICE_IDENTITY.value,
    "daemon": RoleKind.SERVICE_IDENTITY.value,
    "service_identity": RoleKind.SERVICE_IDENTITY.value,
    "operator": RoleKind.LOCAL_OPERATOR.value,
    "local_operator": RoleKind.LOCAL_OPERATOR.value,
    "maintainer": RoleKind.LOCAL_OPERATOR.value,
    "ci_automation": RoleKind.BUILD_AUTOMATION.value,
    "ci": RoleKind.BUILD_AUTOMATION.value,
    "build_automation": RoleKind.BUILD_AUTOMATION.value,
    "third_party": RoleKind.THIRD_PARTY_SYSTEM.value,
    "webhook": RoleKind.THIRD_PARTY_SYSTEM.value,
    "partner": RoleKind.THIRD_PARTY_SYSTEM.value,
    "third_party_system": RoleKind.THIRD_PARTY_SYSTEM.value,
}
_TRUST_LEVEL_MAP: Mapping[str, str] = {
    "untrusted": TrustLevel.UNTRUSTED.value,
    "public": TrustLevel.UNTRUSTED.value,
    "external": TrustLevel.UNTRUSTED.value,
    "authenticated": TrustLevel.AUTHENTICATED.value,
    "semi_trusted": TrustLevel.AUTHENTICATED.value,
    "user": TrustLevel.AUTHENTICATED.value,
    "privileged": TrustLevel.PRIVILEGED.value,
    "admin": TrustLevel.PRIVILEGED.value,
    "high": TrustLevel.PRIVILEGED.value,
    "system_internal": TrustLevel.SYSTEM_INTERNAL.value,
    "internal": TrustLevel.SYSTEM_INTERNAL.value,
    "system": TrustLevel.SYSTEM_INTERNAL.value,
}
_ASSUMPTION_CATEGORY_MAP: Mapping[str, str] = {
    "trust_boundary": AssumptionCategory.TRUST_BOUNDARY.value,
    "network": AssumptionCategory.TRUST_BOUNDARY.value,
    "boundary": AssumptionCategory.TRUST_BOUNDARY.value,
    "deployment_environment": AssumptionCategory.DEPLOYMENT_ENVIRONMENT.value,
    "deployment": AssumptionCategory.DEPLOYMENT_ENVIRONMENT.value,
    "infrastructure": AssumptionCategory.DEPLOYMENT_ENVIRONMENT.value,
    "runtime": AssumptionCategory.DEPLOYMENT_ENVIRONMENT.value,
    "cryptography_key_management": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value,
    "crypto": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value,
    "cryptography": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value,
    "tls": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value,
    "keys": AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value,
    "identity_authentication": AssumptionCategory.IDENTITY_AUTHENTICATION.value,
    "auth": AssumptionCategory.IDENTITY_AUTHENTICATION.value,
    "authentication": AssumptionCategory.IDENTITY_AUTHENTICATION.value,
    "authorization": AssumptionCategory.IDENTITY_AUTHENTICATION.value,
    "identity": AssumptionCategory.IDENTITY_AUTHENTICATION.value,
    "data_protection": AssumptionCategory.DATA_PROTECTION.value,
    "data": AssumptionCategory.DATA_PROTECTION.value,
    "privacy": AssumptionCategory.DATA_PROTECTION.value,
    "storage": AssumptionCategory.DATA_PROTECTION.value,
    "external_dependency": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
    "supply_chain": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
    "dependency": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
    "third_party": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
    "ci": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
    "observability_audit": AssumptionCategory.OBSERVABILITY_AUDIT.value,
    "audit": AssumptionCategory.OBSERVABILITY_AUDIT.value,
    "logging": AssumptionCategory.OBSERVABILITY_AUDIT.value,
    "telemetry": AssumptionCategory.OBSERVABILITY_AUDIT.value,
}
_ASSET_KIND_MAP: Mapping[str, str] = {
    "credential": AssetKind.CREDENTIAL_SECRET.value,
    "secret": AssetKind.CREDENTIAL_SECRET.value,
    "password": AssetKind.CREDENTIAL_SECRET.value,
    "api_key": AssetKind.CREDENTIAL_SECRET.value,
    "credential_secret": AssetKind.CREDENTIAL_SECRET.value,
    "cryptographic_key": AssetKind.CRYPTOGRAPHIC_MATERIAL.value,
    "key": AssetKind.CRYPTOGRAPHIC_MATERIAL.value,
    "certificate": AssetKind.CRYPTOGRAPHIC_MATERIAL.value,
    "cryptographic_material": AssetKind.CRYPTOGRAPHIC_MATERIAL.value,
    "session_token": AssetKind.SESSION_TOKEN.value,
    "token": AssetKind.SESSION_TOKEN.value,
    "jwt": AssetKind.SESSION_TOKEN.value,
    "cookie": AssetKind.SESSION_TOKEN.value,
    "application_data": AssetKind.APPLICATION_DATA.value,
    "pii": AssetKind.APPLICATION_DATA.value,
    "customer_data": AssetKind.APPLICATION_DATA.value,
    "database_record": AssetKind.APPLICATION_DATA.value,
    "configuration_policy": AssetKind.CONFIGURATION_POLICY.value,
    "config": AssetKind.CONFIGURATION_POLICY.value,
    "policy": AssetKind.CONFIGURATION_POLICY.value,
    "code_execution_integrity": AssetKind.CODE_EXECUTION_INTEGRITY.value,
    "code": AssetKind.CODE_EXECUTION_INTEGRITY.value,
    "artifact": AssetKind.CODE_EXECUTION_INTEGRITY.value,
    "audit_log": AssetKind.AUDIT_TELEMETRY.value,
    "audit_telemetry": AssetKind.AUDIT_TELEMETRY.value,
    "telemetry": AssetKind.AUDIT_TELEMETRY.value,
}
_SENSITIVITY_MAP: Mapping[str, str] = {
    "restricted": AssetSensitivity.RESTRICTED_SECRET.value,
    "restricted_secret": AssetSensitivity.RESTRICTED_SECRET.value,
    "secret": AssetSensitivity.RESTRICTED_SECRET.value,
    "critical": AssetSensitivity.RESTRICTED_SECRET.value,
    "confidential": AssetSensitivity.CONFIDENTIAL.value,
    "high": AssetSensitivity.CONFIDENTIAL.value,
    "sensitive": AssetSensitivity.CONFIDENTIAL.value,
    "internal": AssetSensitivity.INTERNAL.value,
    "medium": AssetSensitivity.INTERNAL.value,
    "unclassified": AssetSensitivity.UNCLASSIFIED.value,
    "public": AssetSensitivity.UNCLASSIFIED.value,
    "low": AssetSensitivity.UNCLASSIFIED.value,
}
_WORD_SPLIT = re.compile(r"[^a-z0-9]+")
_CAMEL_SPLIT = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


@dataclass(frozen=True, slots=True)
class _PendingFact:
    kind: FactKind
    native_identity: Any
    name: str
    basis: Basis
    reference: EvidenceRef
    attributes: Mapping[str, Any]

    @property
    def rank(self) -> tuple[int, str, str]:
        return (BASIS_PRECEDENCE.index(self.reference.basis), self.reference.rule, self.reference.ref)


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _mapping(value: Any, key: str) -> Mapping[str, Any]:
    found = value.get(key) if isinstance(value, Mapping) else None
    return found if isinstance(found, Mapping) else {}


def _seq_maps(value: Any) -> tuple[Mapping[str, Any], ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, Mapping))


def _seq_strs(value: Any) -> tuple[str, ...]:
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


def _tokens(text: str) -> set[str]:
    expanded = _CAMEL_SPLIT.sub(" ", text)
    words = [tok for tok in _WORD_SPLIT.split(expanded.lower()) if tok]
    pairs = [f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)]
    return set(words) | set(pairs)


def _normalize_pkg(name: str) -> str:
    lowered = name.strip().lower()
    if lowered.startswith("pkg:"):
        body = lowered.split("?", 1)[0].split("@", 1)[0]
        parts = body.split("/")
        lowered = "/".join(parts[-2:]) if len(parts) >= 2 and parts[-2].startswith("@") else parts[-1]
    return lowered.replace("_", "-")


def _classify_datastore_pkg(pkg_name: str) -> str | None:
    norm = _normalize_pkg(pkg_name)
    leaf = norm.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    for needles, store_type in _DATASTORE_PACKAGES:
        for needle in needles:
            n_norm = needle.lower().replace("_", "-")
            if norm == n_norm or leaf == n_norm or norm.startswith(n_norm + "-") or leaf.startswith(n_norm + "-"):
                return store_type
    return None


def _classify_external_pkg(pkg_name: str) -> str | None:
    norm = _normalize_pkg(pkg_name)
    leaf = norm.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    for needles, entity_type in _EXTERNAL_SDK_PACKAGES:
        for needle in needles:
            n_norm = needle.lower().replace("_", "-")
            if n_norm.endswith("/") or n_norm.endswith("-"):
                if norm.startswith(n_norm) or leaf.startswith(n_norm):
                    return entity_type
            elif norm == n_norm or leaf == n_norm or norm.startswith(n_norm + "-") or leaf.startswith(n_norm + "-"):
                return entity_type
    return None


def _map_role_kind(raw: str | None, *, default: RoleKind = RoleKind.AUTHENTICATED_USER) -> str:
    if not raw:
        return default.value
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    if key in _ROLE_KIND_MAP:
        return _ROLE_KIND_MAP[key]
    toks = _tokens(key)
    if toks & {"admin", "administrator", "superuser", "root", "privileged"}:
        return RoleKind.PRIVILEGED_ADMINISTRATOR.value
    if toks & {"ci", "workflow", "pipeline", "github_actions", "runner", "build"}:
        return RoleKind.BUILD_AUTOMATION.value
    if toks & {"service", "daemon", "worker", "bot", "machine", "workload"}:
        return RoleKind.SERVICE_IDENTITY.value
    if toks & {"operator", "ops", "sre", "maintainer"}:
        return RoleKind.LOCAL_OPERATOR.value
    if toks & {"webhook", "partner", "external_system", "third_party"}:
        return RoleKind.THIRD_PARTY_SYSTEM.value
    if toks & {"anonymous", "unauthenticated", "guest", "public", "external"}:
        return RoleKind.UNAUTHENTICATED_EXTERNAL.value
    return default.value


def _default_trust_for_role(role_kind: str) -> str:
    if role_kind == RoleKind.UNAUTHENTICATED_EXTERNAL.value:
        return TrustLevel.UNTRUSTED.value
    if role_kind in {RoleKind.PRIVILEGED_ADMINISTRATOR.value, RoleKind.LOCAL_OPERATOR.value,
                     RoleKind.BUILD_AUTOMATION.value}:
        return TrustLevel.PRIVILEGED.value
    if role_kind == RoleKind.SERVICE_IDENTITY.value:
        return TrustLevel.SYSTEM_INTERNAL.value
    return TrustLevel.AUTHENTICATED.value


def _map_trust_level(raw: str | None, role_kind: str) -> str:
    if raw:
        key = raw.strip().lower().replace("-", "_").replace(" ", "_")
        if key in _TRUST_LEVEL_MAP:
            return _TRUST_LEVEL_MAP[key]
    return _default_trust_for_role(role_kind)


def _map_assumption_category(raw: str | None, *, default: AssumptionCategory = AssumptionCategory.TRUST_BOUNDARY) -> str:
    if not raw:
        return default.value
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    if key in _ASSUMPTION_CATEGORY_MAP:
        return _ASSUMPTION_CATEGORY_MAP[key]
    toks = _tokens(key)
    if toks & {"crypto", "tls", "key", "encryption", "certificate", "mtls"}:
        return AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT.value
    if toks & {"auth", "authn", "authz", "jwt", "oauth", "oidc", "session", "identity", "rbac"}:
        return AssumptionCategory.IDENTITY_AUTHENTICATION.value
    if toks & {"deploy", "deployment", "network", "vpc", "ingress", "container", "k8s", "host"}:
        return AssumptionCategory.DEPLOYMENT_ENVIRONMENT.value
    if toks & {"supply", "dependency", "package", "ci", "registry", "sbom", "third"}:
        return AssumptionCategory.EXTERNAL_DEPENDENCY.value
    if toks & {"data", "pii", "storage", "database", "backup", "retention"}:
        return AssumptionCategory.DATA_PROTECTION.value
    if toks & {"log", "audit", "telemetry", "monitor"}:
        return AssumptionCategory.OBSERVABILITY_AUDIT.value
    return default.value


def _map_asset_kind(raw: str | None, *, default: AssetKind = AssetKind.APPLICATION_DATA) -> str:
    if not raw:
        return default.value
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    if key in _ASSET_KIND_MAP:
        return _ASSET_KIND_MAP[key]
    toks = _tokens(key)
    if toks & {"secret", "password", "credential", "apikey"}:
        return AssetKind.CREDENTIAL_SECRET.value
    if toks & {"private", "key", "cert", "certificate", "signing", "hmac", "kms"}:
        return AssetKind.CRYPTOGRAPHIC_MATERIAL.value
    if toks & {"token", "session", "jwt", "cookie", "bearer"}:
        return AssetKind.SESSION_TOKEN.value
    if toks & {"audit", "log", "telemetry"}:
        return AssetKind.AUDIT_TELEMETRY.value
    if toks & {"config", "configuration", "policy", "rbac", "acl"}:
        return AssetKind.CONFIGURATION_POLICY.value
    if toks & {"code", "binary", "image", "pipeline", "script"}:
        return AssetKind.CODE_EXECUTION_INTEGRITY.value
    return default.value


def _map_sensitivity(raw: str | None, asset_kind: str) -> str:
    if raw:
        key = raw.strip().lower().replace("-", "_").replace(" ", "_")
        if key in _SENSITIVITY_MAP:
            return _SENSITIVITY_MAP[key]
    if asset_kind in {AssetKind.CREDENTIAL_SECRET.value, AssetKind.CRYPTOGRAPHIC_MATERIAL.value}:
        return AssetSensitivity.RESTRICTED_SECRET.value
    if asset_kind in {AssetKind.SESSION_TOKEN.value, AssetKind.APPLICATION_DATA.value}:
        return AssetSensitivity.CONFIDENTIAL.value
    return AssetSensitivity.INTERNAL.value


def _map_cia(raw: Any, asset_kind: str) -> tuple[str, ...]:
    valid = {item.value for item in SecurityProperty}
    chosen = tuple(dict.fromkeys(item.lower() for item in _seq_strs(raw) if item.lower() in valid))
    if chosen:
        return chosen
    if asset_kind in {AssetKind.CREDENTIAL_SECRET.value, AssetKind.CRYPTOGRAPHIC_MATERIAL.value,
                      AssetKind.SESSION_TOKEN.value}:
        return (SecurityProperty.CONFIDENTIALITY.value, SecurityProperty.INTEGRITY.value)
    if asset_kind == AssetKind.AUDIT_TELEMETRY.value:
        return (SecurityProperty.INTEGRITY.value, SecurityProperty.AVAILABILITY.value)
    if asset_kind in {AssetKind.CONFIGURATION_POLICY.value, AssetKind.CODE_EXECUTION_INTEGRITY.value}:
        return (SecurityProperty.INTEGRITY.value,)
    return (SecurityProperty.CONFIDENTIALITY.value, SecurityProperty.INTEGRITY.value,
            SecurityProperty.AVAILABILITY.value)


def _stride_from_text(text: str, *, default: tuple[str, ...] = (Stride.TAMPERING.value,)) -> tuple[str, ...]:
    lowered = text.lower()
    hints: list[str] = []
    if any(k in lowered for k in ("auth", "spoof", "jwt", "session", "credential", "token", "cwe-287", "cwe-306", "cwe-798")):
        hints.append(Stride.SPOOFING.value)
    if any(k in lowered for k in ("inject", "sql", "xss", "csrf", "tamper", "deserial", "command", "path", "write",
                                  "integrity", "pin", "supply", "cwe-89", "cwe-78", "cwe-79", "cwe-502", "cwe-22")):
        hints.append(Stride.TAMPERING.value)
    if any(k in lowered for k in ("log", "audit", "repudiat", "trace", "cwe-778", "cwe-117")):
        hints.append(Stride.REPUDIATION.value)
    if any(k in lowered for k in ("secret", "leak", "disclos", "cleartext", "crypto", "tls", "hash", "cipher",
                                  "expos", "ssrf", "xxe", "cwe-200", "cwe-319", "cwe-327", "cwe-532")):
        hints.append(Stride.INFORMATION_DISCLOSURE.value)
    if any(k in lowered for k in ("dos", "denial", "rate", "timeout", "resource", "regex", "redos", "cwe-400")):
        hints.append(Stride.DENIAL_OF_SERVICE.value)
    if any(k in lowered for k in ("priv", "rbac", "acl", "admin", "authz", "permission", "idor", "bypass",
                                  "workflow", "pull_request_target", "cwe-269", "cwe-862", "cwe-863")):
        hints.append(Stride.ELEVATION_OF_PRIVILEGE.value)
    return tuple(dict.fromkeys(hints)) if hints else default


def _normalize_strides(raw: Any, fallback_text: str,
                       *, default: tuple[str, ...] = (Stride.TAMPERING.value,)) -> tuple[str, ...]:
    explicit = tuple(dict.fromkeys(item.lower() for item in _seq_strs(raw) if item.lower() in _STRIDE_VALUES))
    return explicit if explicit else _stride_from_text(fallback_text, default=default)


def _record_path(record: EvidenceRecord) -> str | None:
    if record.span is not None:
        return record.span.path
    payload = record.payload
    return (_text(payload.get("path")) or _text(payload.get("file_path"))
            or _text(_mapping(payload, "location").get("path")))


def _open_optional_input(view: EvidenceView, producer: str, output_kind: str, *,
                         unit_id: str) -> tuple[bool, InputLedgerRow, tuple[Mapping[str, Any], ...]]:
    """Open an optional declaration input without turning absent/disabled/empty into a gap."""
    status = view.input_status(producer, output_kind)
    row = InputLedgerRow(producer, output_kind, status.state, status.handoff_sha256,
                         status.coverage_disposition, status.upstream_gap_count)
    if status.state in {InputState.ABSENT, InputState.DISABLED, InputState.NOT_REGISTERED, InputState.EMPTY}:
        return False, row, ()
    if status.state is InputState.PARTIAL:
        scope = f"{producer}/{output_kind}"
        gap = producer_gap(
            GapCode.PRODUCER_REPORTED_GAP,
            f"{scope} was accepted with {status.upstream_gap_count} upstream gaps "
            f"(coverage {status.coverage_disposition or 'unstated'})",
            unit_id=unit_id, scope_id=scope,
        )
        return True, row, (gap,)
    return True, row, ()


class _AssetPlaces:
    """Every place each asset was seen at, however few of them its evidence cites."""

    def __init__(self) -> None:
        self._lines: dict[str, set[LineRange]] = {}  # identity digest of the asset -> lines
        self._files: dict[str, set[str]] = {}

    def add(self, identity: str, items: Iterable[_PendingFact]) -> None:
        for item in items:
            locator = item.reference.locator
            if item.kind is not FactKind.ASSET_HINT or item.reference.kind != "index_entity" or not locator:
                continue
            self._files.setdefault(identity, set()).add(locator.split(":", 1)[0])
            if (found := _LOCATOR.match(locator)) is not None:
                self._lines.setdefault(identity, set()).add((found[1], int(found[2]), int(found[3])))

    def of(self, fact: Fact) -> tuple[frozenset[LineRange], frozenset[str]]:
        identity = canonical_sha256(fact.native_identity)
        return frozenset(self._lines.get(identity, ())), frozenset(self._files.get(identity, ()))


def _compact(items: Sequence[_PendingFact], limits: Limits, places: _AssetPlaces) -> list[_PendingFact]:
    """The subset of ``items`` that ``_merge_pending`` turns into the same facts.

    Symbols and tags roll up to a few facts per module, each citing at most
    ``max_evidence_refs_per_element`` records. Dropping what the merge would drop keeps memory
    bounded by the modules, not by the number of symbols read; of an asset, ``places`` keeps the
    lines of what is dropped.
    """
    grouped: dict[tuple[str, str], list[_PendingFact]] = {}
    for item in items:
        grouped.setdefault((item.kind.value, canonical_sha256(item.native_identity)), []).append(item)
    kept: list[_PendingFact] = []
    for (_, identity), group in grouped.items():
        places.add(identity, group)
        cited = {ref.ref for ref in merge_evidence(tuple(item.reference for item in group),
                                                   limit=limits.max_evidence_refs_per_element)}
        first: dict[str, _PendingFact] = {}
        for item in sorted(group, key=lambda cand: cand.rank):
            if not first or item.reference.ref in cited:
                first.setdefault(item.reference.ref, item)
        kept.extend(first.values())
    return kept


def _merge_pending(items: Sequence[_PendingFact], limits: Limits, places: _AssetPlaces) -> list[Fact]:
    grouped: dict[tuple[str, str], list[_PendingFact]] = {}
    for item in items:
        key = (item.kind.value, canonical_sha256(item.native_identity))
        grouped.setdefault(key, []).append(item)
    merged: list[Fact] = []
    for (_, identity), group in grouped.items():
        places.add(identity, group)
        lead = min(group, key=lambda cand: cand.rank)
        evidence = merge_evidence(tuple(cand.reference for cand in group), limit=limits.max_evidence_refs_per_element)
        merged.append(Fact(
            kind=lead.kind,
            native_identity=lead.native_identity,
            name=lead.name,
            basis=strongest(*(cand.basis for cand in group)),
            evidence=evidence,
            attributes={**lead.attributes, **{
                key: tuple(sorted({value for cand in group for value in cand.attributes.get(key, ())}))
                for key in ("ecosystems", "manifests") if key in lead.attributes}},
        ))
    return merged


def _with_places(view: EvidenceView, facts: list[Fact], places: _AssetPlaces) -> list[Fact]:
    """The facts, each asset with all its files and what the captured builds' own records say of its places."""
    seen = {number: places.of(fact) for number, fact in enumerate(facts) if fact.kind is FactKind.ASSET_HINT}
    known = view.build_presence(tuple(sorted(set().union(*(lines for lines, _ in seen.values())))))
    found_facts = list(facts)
    for number, (lines, files) in seen.items():
        said = {canonical(entry): entry for at in lines if at in known
                for entry in ({"path": at[0], **known[at].attributes()},)}
        cited = {ref.locator.split(":", 1)[0] for ref in facts[number].evidence
                 if ref.kind == "index_entity" and ref.locator}
        more: dict[str, Any] = {}
        if said:
            more["build_presence"] = tuple(said[key] for key in sorted(said))
        if files - cited:
            more["uncited_paths"] = tuple(sorted(files - cited))
        if more:
            found_facts[number] = replace(facts[number], attributes={**facts[number].attributes, **more})
    return found_facts


def _with_component_sources(view: EvidenceView, facts: list[Fact], batch: int) -> list[Fact]:
    """The facts, each asset of a component with the files to compile that only its project file names.

    Headers and files that several projects name say nothing: code of other components has them too. A
    project that names a file has it, whatever the entries of another project that could not be followed
    may mean. Such an entry only leaves open whether that other project has the file too: ``open_paths``
    holds the files of an asset, placed by a component or not, where it does. A source file that no project
    names, such as a header, is among them when a further project has an entry that could name it: one besides
    those that name the other half of its module or, without any, besides that of the asset's component.
    """
    wanted = {number: str(fact.attributes["component_id"]) for number, fact in enumerate(facts)
              if fact.kind is FactKind.ASSET_HINT and isinstance(fact.native_identity, (list, tuple))
              and fact.native_identity[0] == COMPONENT_ASSET}
    declared = getattr(view, "_inputs", None)
    if not any(fact.kind is FactKind.ASSET_HINT for fact in facts) or any(
            declared is not None and source not in declared
            or view.input_status(*source).state not in {InputState.READ, InputState.PARTIAL}
            for source in (COMPONENTS_INPUT, PROJECTS_INPUT)):
        return facts
    project_of = {str(record.payload.get("component_id")): record.payload.get("manifest")
                  for records in view.entity_batches(*COMPONENTS_INPUT, EntityKind.COMPONENT.value, batch=batch)
                  for record in records}
    projects_of: dict[str, set[str | None]] = {}
    open_names: dict[str | None, set[str]] = {}
    for project in view.build_projects():
        open_names.setdefault(project.path, set()).update(project.open_names)
        for path in project.sources:
            projects_of.setdefault(path, set()).add(project.path)
    own: dict[str, list[str]] = {}
    for path, projects in projects_of.items():
        if len(projects) == 1 and path.lower().endswith(COMPILED_SUFFIXES) and (project := next(iter(projects))):
            own.setdefault(project, []).append(path)
    found_facts = list(facts)
    files: dict[int, set[str]] = {}
    for number, fact in enumerate(facts):
        if fact.kind is not FactKind.ASSET_HINT:
            continue
        sources = own.get(project_of.get(wanted.get(number, "")) or "", ())
        if sources:
            found_facts[number] = replace(fact, attributes={**fact.attributes, "component_sources": tuple(sorted(sources))})
        seen = {fact.attributes.get("path"), *fact.attributes.get("uncited_paths", ()),
                *(ref.locator.split(":", 1)[0] for ref in fact.evidence if ref.kind == "index_entity" and ref.locator)}
        files[number] = {*sources, *(path for path in seen if path in projects_of
                                     or runtime_family(path) in _PROJECT_FAMILIES)}
    halves: dict[str, set[str | None]] = {}
    for path, projects in projects_of.items():
        halves.setdefault(module_stem(path), set()).update(projects)
    every = frozenset().union(*files.values())
    could_have: dict[str, set[str | None]] = {}
    for project, names in open_names.items():
        for path in could_name(names, every) if names else ():
            could_have.setdefault(path, set()).add(project)
    for number, paths in files.items():
        component = {project_of.get(str(facts[number].attributes.get("component_id")))} - {None}
        if doubtful := {path for path in paths if could_have.get(path, set())
                        - (projects_of.get(path) or halves.get(module_stem(path)) or component)}:
            found_facts[number] = replace(found_facts[number], attributes={
                **found_facts[number].attributes, "open_paths": tuple(sorted(doubtful))})
    return found_facts


def _ecosystem(purl: str | None, declared: str | None = None) -> str | None:
    """The package ecosystem: the type of the package URL, else the declared one."""
    if purl is not None and purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0].lower() or None
    return declared.lower() if declared is not None else None


def _manifest_paths(source_info: str | None) -> tuple[str, ...]:
    """The manifests an SPDX ``sourceInfo`` names after its introduction, relative to the target."""
    listed = (source_info or "").partition(": ")[2].split(", ")
    return tuple(sorted({path.strip().lstrip("/") for path in listed if path.strip().startswith("/")}))


def _extract_package_facts(pkg_name: str, component_id: str | None, ref: EvidenceRef,
                           risk_text: str | None, out: list[_PendingFact], *, ecosystem: str | None = None,
                           manifests: tuple[str, ...] = ()) -> None:
    origin = {"ecosystems": () if ecosystem is None else (ecosystem,), "manifests": manifests}
    store_type = _classify_datastore_pkg(pkg_name)
    if store_type is not None:
        norm = _normalize_pkg(pkg_name)
        out.append(_PendingFact(
            kind=FactKind.DATA_STORE,
            native_identity=["dependency_datastore", component_id or "global", norm],
            name=f"{norm} ({store_type})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "name": norm,
                "store_type": store_type,
                "package": pkg_name,
                "component_id": component_id,
                **origin,
            },
        ))
        out.append(_PendingFact(
            kind=FactKind.BOUNDARY_HINT,
            native_identity=["boundary_hint", BoundaryKind.STORAGE.value, component_id or "global", norm],
            name=f"storage boundary ({norm})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "boundary_kind": BoundaryKind.STORAGE.value,
                "name": f"{norm} storage boundary",
                "package": pkg_name,
                "component_id": component_id,
            },
        ))
    ext_type = _classify_external_pkg(pkg_name)
    if ext_type is not None:
        norm = _normalize_pkg(pkg_name)
        out.append(_PendingFact(
            kind=FactKind.EXTERNAL_ENTITY,
            native_identity=["dependency_external", component_id or "global", norm],
            name=f"{norm} ({ext_type})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "name": norm,
                "entity_type": ext_type,
                "package": pkg_name,
                "component_id": component_id,
                **origin,
            },
        ))
        out.append(_PendingFact(
            kind=FactKind.BOUNDARY_HINT,
            native_identity=["boundary_hint", BoundaryKind.SUPPLY_CHAIN.value, component_id or "global", norm],
            name=f"supply-chain boundary ({norm})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "boundary_kind": BoundaryKind.SUPPLY_CHAIN.value,
                "name": f"{norm} external SDK boundary",
                "package": pkg_name,
                "component_id": component_id,
            },
        ))
    if risk_text:
        norm = _normalize_pkg(pkg_name)
        out.append(_PendingFact(
            kind=FactKind.MITIGATION_HINT,
            native_identity=["dependency_risk", component_id or "global", norm, risk_text[:80]],
            name=f"dependency risk {norm}",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "source": "dependency_intelligence",
                "state_hint": MitigationState.GAP_IDENTIFIED.value,
                "mitigation_kind": "dependency_hygiene",
                "package": pkg_name,
                "component_id": component_id,
                "stride_hints": _stride_from_text(
                    risk_text, default=(Stride.TAMPERING.value, Stride.ELEVATION_OF_PRIVILEGE.value)),
                "summary": risk_text,
            },
        ))
        out.append(_PendingFact(
            kind=FactKind.ASSUMPTION_HINT,
            native_identity=["dependency_assumption", component_id or "global", norm],
            name=f"supply-chain integrity of {norm}",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "category": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
                "category_hint": "supply_chain",
                "state": AssumptionState.UNVERIFIED_STATIC_SCOPE.value,
                "declared_state": "unverified",
                "component_id": component_id,
                "package": pkg_name,
                "statement": f"Third-party package {pkg_name} behaves according to upstream security guarantees.",
                "rationale": risk_text,
                "impact_if_false": f"Compromise or vulnerability in {pkg_name} exposes dependent components.",
                "validation_guidance": f"Verify pinned version, advisory status, and reachability of {pkg_name}.",
            },
        ))


def _extract_dependency_records(records: Sequence[EvidenceRecord], out: list[_PendingFact]) -> None:
    for rec in records:
        payload = rec.payload
        pkg_name = (_text(payload.get("package_name")) or _text(payload.get("name"))
                    or _text(payload.get("purl")) or _text(rec.name))
        if not pkg_name:
            continue
        component_id = _text(payload.get("component_id")) or _text(_mapping(payload, "scope").get("component_id"))
        ref = cite(rec, Basis.DECLARED, f"declarations.dependency.{rec.entity_kind}")
        risk_parts: list[str] = []
        if rec.entity_kind == "review_signal":
            summary = (_text(payload.get("summary")) or _text(payload.get("message"))
                       or _text(payload.get("reason")) or _text(payload.get("rule_id")))
            if summary:
                risk_parts.append(summary)
        vulns = payload.get("vulnerabilities") or payload.get("advisories") or payload.get("cve_ids")
        if isinstance(vulns, (list, tuple)) and vulns:
            risk_parts.append(f"{len(vulns)} dependency advisory signal(s) reported for {pkg_name}")
        elif payload.get("vulnerable") is True or payload.get("unmaintained") is True:
            risk_parts.append(f"Dependency risk signal flagged on {pkg_name}")
        scorecard = _mapping(payload, "scorecard")
        score = scorecard.get("score")
        if isinstance(score, (int, float)) and score < 4.0:
            risk_parts.append(f"Low OpenSSF Scorecard score ({score}) for {pkg_name}")
        _extract_package_facts(pkg_name, component_id, ref, "; ".join(risk_parts) if risk_parts else None, out,
                               ecosystem=_ecosystem(_text(payload.get("purl")) or pkg_name,
                                                    _text(payload.get("ecosystem"))))


def _extract_spdx_artifacts(records: Sequence[EvidenceRecord], out: list[_PendingFact]) -> None:
    for rec in records:
        packages = _seq_maps(rec.payload.get("packages"))
        for idx, pkg in enumerate(packages):
            pkg_name = _text(pkg.get("name"))
            if not pkg_name:
                continue
            pkg_id = _text(pkg.get("SPDXID")) or _text(pkg.get("id")) or f"{pkg_name}#{idx}"
            external_refs = _seq_maps(pkg.get("externalRefs"))
            purl = next((_text(er.get("referenceLocator")) for er in external_refs
                         if _text(er.get("referenceType")) == "purl"), None)
            ref = cite_artifact(rec, Basis.DECLARED, "declarations.native_spdx.package", locator=pkg_id)
            _extract_package_facts(purl or pkg_name, _text(pkg.get("component_id")), ref, None, out,
                                   ecosystem=_ecosystem(purl), manifests=_manifest_paths(_text(pkg.get("sourceInfo"))))


def _extract_target_documents(records: Sequence[EvidenceRecord], out: list[_PendingFact]) -> None:
    """Extract untrusted target-declared hints. NEVER use Basis != DECLARED or evidence_found mitigations."""
    for rec in records:
        payload = rec.payload
        doc_path = _record_path(rec) or rec.entity_id
        component_id = _text(payload.get("component_id"))
        # Strict trust invariant: target-owned documents ALWAYS use Basis.DECLARED.
        ref = cite(rec, Basis.DECLARED, f"declarations.target_documents.{rec.entity_kind}")

        # 1. Explicit structured lists or API operation metadata in target_documents payloads
        for idx, raw_role in enumerate(_seq_maps(payload.get("roles") or payload.get("actors"))):
            role_name = _text(raw_role.get("name")) or _text(raw_role.get("role")) or f"declared_role_{idx}"
            role_kind = _map_role_kind(_text(raw_role.get("kind")) or _text(raw_role.get("role_kind")) or role_name)
            trust_level = _map_trust_level(_text(raw_role.get("trust_level")), role_kind)
            out.append(_PendingFact(
                kind=FactKind.ROLE_HINT,
                native_identity=["declared_role", doc_path, role_name.lower()],
                name=role_name,
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "role_name": role_name,
                    "role_kind": role_kind,
                    "trust_level": trust_level,
                    "path": doc_path,
                    "component_id": component_id,
                    "symbol": None,
                    "supplied_document": doc_path,
                    "description": _text(raw_role.get("description"))
                    or f"Role {role_name} declared in {doc_path}.",
                },
            ))
        for role_str in _seq_strs(payload.get("required_roles") or payload.get("auth_roles") or payload.get("scopes")):
            role_kind = _map_role_kind(role_str)
            out.append(_PendingFact(
                kind=FactKind.ROLE_HINT,
                native_identity=["declared_role", doc_path, role_str.lower()],
                name=role_str,
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "role_name": role_str,
                    "role_kind": role_kind,
                    "trust_level": _default_trust_for_role(role_kind),
                    "path": doc_path,
                    "component_id": component_id,
                    "symbol": _text(payload.get("operation_id")) or _text(rec.name),
                    "supplied_document": doc_path,
                    "description": f"API/document role {role_str} declared in {doc_path}.",
                },
            ))
        if rec.entity_kind == "api_operation":
            auth_scheme = _text(payload.get("auth")) or _text(payload.get("security"))
            if auth_scheme and auth_scheme.lower() in {"none", "public", "anonymous", "unauthenticated"}:
                out.append(_PendingFact(
                    kind=FactKind.ROLE_HINT,
                    native_identity=["declared_role", doc_path, "unauthenticated_caller"],
                    name="Unauthenticated API Caller",
                    basis=Basis.DECLARED,
                    reference=ref,
                    attributes={
                        "role_name": "Unauthenticated API Caller",
                        "role_kind": RoleKind.UNAUTHENTICATED_EXTERNAL.value,
                        "trust_level": TrustLevel.UNTRUSTED.value,
                        "path": doc_path,
                        "component_id": component_id,
                        "symbol": _text(payload.get("operation_id")) or _text(rec.name),
                        "supplied_document": doc_path,
                        "description": f"Unauthenticated API operation declared in {doc_path}.",
                    },
                ))

        for idx, raw_store in enumerate(_seq_maps(payload.get("data_stores") or payload.get("datastores"))):
            store_name = _text(raw_store.get("name")) or f"declared_store_{idx}"
            store_type = _text(raw_store.get("store_type")) or _text(raw_store.get("type")) or "declared"
            out.append(_PendingFact(
                kind=FactKind.DATA_STORE,
                native_identity=["declared_datastore", doc_path, store_name.lower()],
                name=store_name,
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "name": store_name,
                    "store_type": store_type,
                    "component_id": component_id,
                    "path": doc_path,
                    "supplied_document": doc_path,
                },
            ))

        for idx, raw_ext in enumerate(_seq_maps(payload.get("external_entities") or payload.get("external_systems"))):
            ext_name = _text(raw_ext.get("name")) or f"declared_external_{idx}"
            ext_type = _text(raw_ext.get("entity_type")) or _text(raw_ext.get("type")) or "external_system"
            out.append(_PendingFact(
                kind=FactKind.EXTERNAL_ENTITY,
                native_identity=["declared_external", doc_path, ext_name.lower()],
                name=ext_name,
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "name": ext_name,
                    "entity_type": ext_type,
                    "component_id": component_id,
                    "path": doc_path,
                    "supplied_document": doc_path,
                },
            ))

        for idx, raw_asset in enumerate(_seq_maps(payload.get("assets"))):
            asset_name = _text(raw_asset.get("name")) or f"declared_asset_{idx}"
            asset_kind = _map_asset_kind(_text(raw_asset.get("asset_kind")) or _text(raw_asset.get("kind")) or asset_name)
            sensitivity = _map_sensitivity(_text(raw_asset.get("sensitivity")), asset_kind)
            out.append(_PendingFact(
                kind=FactKind.ASSET_HINT,
                native_identity=["declared_asset", doc_path, asset_name.lower()],
                name=asset_name,
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "name": asset_name,
                    "asset_kind": asset_kind,
                    "sensitivity": sensitivity,
                    "cia_concerns": _map_cia(raw_asset.get("cia_concerns"), asset_kind),
                    "component_id": component_id,
                    "path": doc_path,
                    "supplied_document": doc_path,
                },
            ))

        assumptions_raw = list(_seq_maps(payload.get("assumptions") or payload.get("security_assumptions")
                                         or payload.get("trust_boundaries")))
        # NOTE: Even if target docs claim "controls" or "mitigations", treat them ONLY as unverified declared
        # assumptions, NEVER as verified MITIGATION_HINT with state_hint="evidence_found"!
        for claimed_ctrl in _seq_maps(payload.get("controls") or payload.get("mitigations")):
            ctrl_stmt = (_text(claimed_ctrl.get("statement")) or _text(claimed_ctrl.get("summary"))
                         or _text(claimed_ctrl.get("description")) or _text(claimed_ctrl.get("name")))
            if ctrl_stmt:
                assumptions_raw.append({
                    "category": claimed_ctrl.get("category") or "trust_boundary",
                    "statement": f"Target document declares control claim: {ctrl_stmt}",
                    "rationale": f"Declared in target-owned document {doc_path}; requires code/tool verification.",
                })
        text_blob = " ".join(filter(None, (
            _text(payload.get("title")), _text(payload.get("heading")),
            _text(payload.get("summary")), _text(payload.get("text")), _text(payload.get("content")),
        )))
        if not assumptions_raw and text_blob:
            lowered = text_blob.lower()
            if any(w in lowered for w in ("assum", "trust boundary", "must be deployed", "behind tls",
                                          "reverse proxy", "internal network")):
                snippet = text_blob[:200]
                assumptions_raw.append({
                    "category": _map_assumption_category(lowered),
                    "statement": snippet,
                    "rationale": f"Extracted from target document {doc_path}.",
                })
        for idx, raw_assump in enumerate(assumptions_raw):
            stmt = (_text(raw_assump.get("statement")) or _text(raw_assump.get("description"))
                    or _text(raw_assump.get("name")) or f"Declared security assumption #{idx + 1} in {doc_path}")
            cat = _map_assumption_category(_text(raw_assump.get("category")) or stmt)
            out.append(_PendingFact(
                kind=FactKind.ASSUMPTION_HINT,
                native_identity=["declared_assumption", doc_path, canonical_sha256(stmt)[:16]],
                name=stmt[:80],
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "category": cat,
                    "state": AssumptionState.UNVERIFIED_STATIC_SCOPE.value,
                    "declared_state": "declared",
                    "statement": stmt,
                    "rationale": _text(raw_assump.get("rationale"))
                    or f"Declared in target-supplied document {doc_path}; unverified by static analysis.",
                    "impact_if_false": _text(raw_assump.get("impact_if_false"))
                    or "Violating this declared assumption invalidates the target's stated security boundary.",
                    "validation_guidance": _text(raw_assump.get("validation_guidance"))
                    or f"Verify implementation and deployment evidence independent of {doc_path}.",
                    "component_id": component_id,
                    "path": doc_path,
                    "supplied_document": doc_path,
                },
            ))


def _non_redacted(value: Any) -> str | None:
    text = _text(value)
    if text is None or text.lower() in {"<redacted>", "[redacted]", "***"}:
        return None
    return text


_THIRD_PARTY_DIRS = frozenset({"third_party", "vendor", "node_modules", "external", "submodules"})

_ASSET_KIND_TITLES: Mapping[str, str] = {
    AssetKind.CRYPTOGRAPHIC_MATERIAL.value: "Cryptographic key material",
    AssetKind.SESSION_TOKEN.value: "Session and authentication tokens",
    AssetKind.CREDENTIAL_SECRET.value: "Credentials and secret material",
    AssetKind.AUDIT_TELEMETRY.value: "Audit and telemetry records",
    AssetKind.APPLICATION_DATA.value: "Application domain data",
}


def _is_third_party_path(path: str | None) -> bool:
    if not path:
        return False
    parts = [seg for seg in path.replace("\\", "/").lower().split("/")[:-1] if seg]
    return any(seg in _THIRD_PARTY_DIRS for seg in parts)


def _is_gap_entity(rec: EvidenceRecord) -> bool:
    return rec.entity_kind == "gap" or rec.entity_id.startswith("gap:")


def _module_scope(path: str | None) -> str | None:
    if not path:
        return None
    norm = path.replace("\\", "/").strip("/")
    if not norm:
        return None
    stem = norm.rsplit(".", 1)[0] if "." in norm.rsplit("/", 1)[-1] else norm
    return stem


def _extract_symbols_and_tags(records: Sequence[EvidenceRecord], source_label: str,
                              out: list[_PendingFact]) -> None:
    for rec in records:
        if _is_gap_entity(rec):
            continue
        payload = rec.payload
        path = _record_path(rec)
        if _is_third_party_path(path):
            continue
        owner = _text(payload.get("component_id")) or _text(_mapping(payload, "scope").get("component_id"))
        # A tag names its component on its subject; a file several projects list counts for each of them.
        components = (owner,) if owner else subject_components(_mapping(payload, "subject"))
        symbol = (_non_redacted(payload.get("symbol")) or _non_redacted(payload.get("qualified_name"))
                  or _non_redacted(payload.get("target_name")) or _non_redacted(rec.name) or rec.entity_id)
        if symbol.startswith("gap:"):
            continue
        tag = (_non_redacted(payload.get("tag")) or _non_redacted(payload.get("tag_id"))
               or _non_redacted(payload.get("category")) or _non_redacted(payload.get("pattern")) or "")
        rec_name = _non_redacted(rec.name) or ""
        combined = f"{symbol} {rec_name} {tag} {' '.join(_seq_strs(payload.get('tags')))}"
        toks = _tokens(combined)
        ref = cite(rec, Basis.DECLARED, f"declarations.{source_label}.{rec.entity_kind}")
        for component_id in components or (None,):
            _role_and_asset_hints(out, ref, toks, symbol=symbol, path=path, component_id=component_id,
                                  scope_key=component_id or _module_scope(path) or rec.entity_id)


def _role_and_asset_hints(out: list[_PendingFact], ref: EvidenceRef, toks: set[str], *, symbol: str,
                          path: str | None, component_id: str | None, scope_key: str) -> None:
    # Role hints from auth/RBAC/admin/session symbols & tags (rolled up to module/component scope)
    if toks & {"admin", "administrator", "superuser", "rbac", "authorize", "require_role", "is_admin"}:
        role_kind = RoleKind.PRIVILEGED_ADMINISTRATOR.value
        role_name = "Administrator"
    elif toks & {"service_account", "workload_identity", "daemon", "worker_auth", "mtls"}:
        role_kind = RoleKind.SERVICE_IDENTITY.value
        role_name = "Service Identity"
    elif toks & {"auth", "authenticate", "login", "jwt", "oauth", "oidc", "session", "bearer", "middleware"}:
        role_kind = RoleKind.AUTHENTICATED_USER.value
        role_name = "Authenticated User"
    elif toks & {"public", "anonymous", "webhook"}:
        role_kind = (RoleKind.THIRD_PARTY_SYSTEM.value if "webhook" in toks
                     else RoleKind.UNAUTHENTICATED_EXTERNAL.value)
        role_name = "Webhook Sender" if "webhook" in toks else "External Caller"
    else:
        role_kind = ""
        role_name = ""

    if role_kind:
        out.append(_PendingFact(
            kind=FactKind.ROLE_HINT,
            native_identity=["code_role", scope_key, role_kind],
            name=f"{role_name} ({scope_key})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "role_name": role_name,
                "role_kind": role_kind,
                "trust_level": _default_trust_for_role(role_kind),
                "path": path,
                "component_id": component_id,
                "symbol": symbol,
                "description": f"{role_name} surface indicated in {scope_key}.",
            },
        ))

    # Asset hints from credential/token/key/PII/audit symbols & tags (high-level asset view, no C-symbol stores)
    if toks & {"password", "secret", "credential", "apikey", "api_key", "private_key", "signing_key",
               "crypto", "x509", "hmac", "kms", "keyvault", "jwt", "session_token", "access_token",
               "refresh_token", "cookie"}:
        if toks & {"private_key", "signing_key", "kms", "crypto", "keyvault", "x509", "hmac"}:
            asset_kind = AssetKind.CRYPTOGRAPHIC_MATERIAL.value
            sensitivity = AssetSensitivity.RESTRICTED_SECRET.value
        elif toks & {"jwt", "session_token", "access_token", "refresh_token", "cookie", "session"}:
            asset_kind = AssetKind.SESSION_TOKEN.value
            sensitivity = AssetSensitivity.CONFIDENTIAL.value
        else:
            asset_kind = AssetKind.CREDENTIAL_SECRET.value
            sensitivity = AssetSensitivity.RESTRICTED_SECRET.value
        asset_label = f"{_ASSET_KIND_TITLES[asset_kind]} ({scope_key})"
        out.append(_PendingFact(
            kind=FactKind.ASSET_HINT,
            native_identity=["code_asset", scope_key, asset_kind],
            name=asset_label,
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "name": asset_label,
                "asset_kind": asset_kind,
                "sensitivity": sensitivity,
                "cia_concerns": (SecurityProperty.CONFIDENTIALITY.value, SecurityProperty.INTEGRITY.value),
                "path": path,
                "component_id": component_id,
                "symbol": symbol,
            },
        ))

    # Domain persistence / model / audit symbols emit high-level ASSET_HINTs (never symbol-level DATA_STORE nodes)
    if toks & {"repository", "dao", "entity", "model", "schema", "migration", "persistence",
               "datastore", "database", "pii", "audit_log", "audit"}:
        if toks & {"audit", "audit_log"}:
            asset_kind = AssetKind.AUDIT_TELEMETRY.value
            sensitivity = AssetSensitivity.INTERNAL.value
        else:
            asset_kind = AssetKind.APPLICATION_DATA.value
            sensitivity = (AssetSensitivity.CONFIDENTIAL.value
                           if toks & {"pii", "personal", "ssn", "email", "billing", "payment", "user"}
                           else AssetSensitivity.INTERNAL.value)
        asset_label = f"{_ASSET_KIND_TITLES[asset_kind]} ({scope_key})"
        out.append(_PendingFact(
            kind=FactKind.ASSET_HINT,
            native_identity=["code_asset", scope_key, asset_kind, sensitivity],
            name=asset_label,
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "name": asset_label,
                "asset_kind": asset_kind,
                "sensitivity": sensitivity,
                "cia_concerns": _map_cia(None, asset_kind),
                "path": path,
                "component_id": component_id,
                "symbol": symbol,
            },
        ))


def _extract_ci_records(observations: Sequence[EvidenceRecord], findings: Sequence[EvidenceRecord],
                        out: list[_PendingFact]) -> None:
    for rec in observations:
        payload = rec.payload
        path = _record_path(rec) or rec.name or rec.entity_id
        workflow = (_text(payload.get("workflow")) or _text(payload.get("workflow_name"))
                    or _text(payload.get("name")) or _text(rec.name) or path)
        runner = _text(payload.get("runner")) or _text(payload.get("platform")) or "ci_runner"
        permissions = _text(payload.get("permissions")) or ""
        privileged = ("write" in permissions.lower() or payload.get("privileged") is True
                      or "pull_request_target" in str(payload.get("triggers") or "").lower())
        trust = TrustLevel.PRIVILEGED.value if privileged else TrustLevel.AUTHENTICATED.value
        ref = cite(rec, Basis.DECLARED, f"declarations.ci_observations.{rec.entity_kind}")

        out.append(_PendingFact(
            kind=FactKind.ROLE_HINT,
            native_identity=["ci_role", path, workflow],
            name=f"CI Automation ({workflow})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "role_name": f"CI Automation ({workflow})",
                "role_kind": RoleKind.BUILD_AUTOMATION.value,
                "role_kind_hint": "ci_automation",
                "trust_level": trust,
                "path": path,
                "component_id": _text(payload.get("component_id")),
                "symbol": workflow,
                "description": f"Automated CI/CD workflow {workflow} in {path}.",
            },
        ))
        ext_target = _text(payload.get("registry")) or _text(payload.get("external_service")) or runner
        out.append(_PendingFact(
            kind=FactKind.EXTERNAL_ENTITY,
            native_identity=["ci_external", path, ext_target],
            name=f"CI Runner / Registry ({ext_target})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "name": ext_target,
                "entity_type": "ci_runner",
                "path": path,
                "workflow": workflow,
            },
        ))
        out.append(_PendingFact(
            kind=FactKind.ASSUMPTION_HINT,
            native_identity=["ci_assumption", path, workflow],
            name=f"CI runner & action integrity ({workflow})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "category": AssumptionCategory.EXTERNAL_DEPENDENCY.value,
                "category_hint": "supply_chain",
                "state": AssumptionState.UNVERIFIED_STATIC_SCOPE.value,
                "statement": f"CI workflow {workflow} executes on trusted runners with immutable action/dependency pins.",
                "rationale": f"Observed CI configuration at {path}.",
                "impact_if_false": "Compromised CI workflow or unpinned action can tamper with build artifacts or secrets.",
                "validation_guidance": f"Verify SHA pinning, token permissions, and trigger isolation in {path}.",
                "path": path,
            },
        ))

    for rec in findings:
        payload = rec.payload
        path = _record_path(rec) or rec.name or rec.entity_id
        rule_id = (_text(payload.get("rule_id")) or _text(payload.get("native_rule_id"))
                   or _text(payload.get("check_id")) or _text(payload.get("tool_id")) or rec.entity_kind)
        summary = (_text(payload.get("summary")) or _text(payload.get("message"))
                   or _text(payload.get("title")) or f"CI security finding ({rule_id}) in {path}")
        ref = cite(rec, Basis.DECLARED, f"declarations.ci_findings.{rule_id}")
        explicit_strides = tuple(dict.fromkeys(
            item.lower() for item in _seq_strs(payload.get("stride_hints")) if item.lower() in _STRIDE_VALUES
        ))
        ci_strides = explicit_strides or (Stride.TAMPERING.value, Stride.ELEVATION_OF_PRIVILEGE.value)
        out.append(_PendingFact(
            kind=FactKind.MITIGATION_HINT,
            native_identity=["ci_finding", path, rule_id, rec.entity_id],
            name=f"CI gap {rule_id} ({path})",
            basis=Basis.DECLARED,
            reference=ref,
            attributes={
                "source": "ci_configuration_analysis",
                "state_hint": MitigationState.GAP_IDENTIFIED.value,
                "mitigation_kind": "ci_pipeline_hardening",
                "rule_id": rule_id,
                "path": path,
                "component_id": _text(payload.get("component_id")),
                "stride_hints": ci_strides,
                "summary": summary,
            },
        ))


def _extract_static_observations(
    records: Sequence[EvidenceRecord],
    out: list[_PendingFact],
    *,
    source_name: str = "static_tool_observations",
    basis: Basis = Basis.OBSERVED_SYNTAX,
    key_hits: Callable[[EvidenceRecord, str | None], KeyHit] = lambda _record, _path: KeyHit.LITERAL,
) -> None:
    """Secret material and control gaps from scanner results.

    ``key_hits`` says what a ``generic-api-key`` hit shows; one that shows an ordinary code name is no secret material.
    """
    for rec in records:
        if _is_gap_entity(rec):
            continue
        payload = rec.payload
        path = _record_path(rec)
        if _is_third_party_path(path):
            continue
        component_id = _text(payload.get("component_id")) or _text(_mapping(payload, "scope").get("component_id"))
        rule_id = (_text(payload.get("rule_id")) or _text(payload.get("native_rule_id"))
                   or _text(payload.get("check_id")) or _text(payload.get("detector")) or rec.entity_kind)
        category = (_text(payload.get("category")) or _text(payload.get("kind"))
                    or _text(payload.get("tool")) or _text(payload.get("tool_id")) or "")
        cwe = _text(payload.get("cwe")) or " ".join(_seq_strs(payload.get("cwes") or payload.get("cwe_ids")))
        summary = (_text(payload.get("summary")) or _text(payload.get("message"))
                   or _text(payload.get("title")) or f"Static tool observation {rule_id}")
        combined = f"{rule_id} {category} {cwe} {summary}".lower()
        rule_prefix = "static_observation" if source_name == "static_tool_observations" else source_name
        ref = cite(rec, basis, f"declarations.{rule_prefix}.{rule_id}")
        owner_key = component_id or path or rec.entity_id
        locator_key = rec.span.locator if rec.span is not None else rec.entity_id
        id_prefix = () if source_name == "static_tool_observations" else (source_name,)

        is_secret = any(w in combined for w in ("secret", "credential", "api_key", "apikey", "private_key",
                                                "hardcoded_password", "token_leak", "gitleaks", "trufflehog",
                                                "cwe-798"))
        if is_secret and (rule_id != GENERIC_KEY_RULE or key_hits(rec, path) is not KeyHit.ORDINARY_CODE):
            out.append(_PendingFact(
                kind=FactKind.ASSET_HINT,
                native_identity=["static_secret_asset", *id_prefix, owner_key, rule_id, locator_key],
                name=f"Detected secret material ({path or owner_key})",
                basis=basis,
                reference=ref,
                attributes={
                    "name": f"Secret material ({rule_id})",
                    "asset_kind": AssetKind.CREDENTIAL_SECRET.value,
                    "asset_kind_hint": "secret",
                    "sensitivity": AssetSensitivity.RESTRICTED_SECRET.value,
                    "cia_concerns": (SecurityProperty.CONFIDENTIALITY.value, SecurityProperty.INTEGRITY.value),
                    "path": path,
                    "component_id": component_id,
                    "rule_id": rule_id,
                },
            ))
        stride_hints = ((Stride.INFORMATION_DISCLOSURE.value, Stride.SPOOFING.value) if is_secret
                        else _normalize_strides(payload.get("stride_hints"), combined))

        out.append(_PendingFact(
            kind=FactKind.MITIGATION_HINT,
            native_identity=["static_observation", *id_prefix, owner_key, rule_id, locator_key],
            name=f"Static observation {rule_id} ({path or owner_key})",
            basis=basis,
            reference=ref,
            attributes={
                "source": source_name,
                "state_hint": MitigationState.GAP_IDENTIFIED.value,
                "mitigation_kind": "secret_management" if is_secret else (category or "static_analysis_finding"),
                "rule_id": rule_id,
                "cwe": cwe or None,
                "path": path,
                "component_id": component_id,
                "stride_hints": stride_hints,
                "summary": summary,
            },
        ))


def _http_permission_sites(rec: EvidenceRecord, out: list[_PendingFact]) -> None:
    """Recognised route sites are topology; only a reviewed, satisfied site contributes control evidence."""
    row = rec.payload
    identity = "ASVS:5.0.0:V8.2.1"
    if (row.get("assessment_mode") != "assessment" or row.get("control_identity") != identity
            or not rec.artifact_pointer or not re.fullmatch(r"/records/[0-9]+", rec.artifact_pointer)):
        return
    obligations = row.get("obligations")
    if not isinstance(obligations, (list, tuple)):
        return
    for index, result in enumerate(obligations):
        if not isinstance(result, Mapping):
            continue
        obligation = _mapping(result, "obligation")
        subject = _mapping(obligation, "subject")
        locator = _mapping(subject, "locator")
        scope = _mapping(subject, "scope")
        subject_id = _text(subject.get("subject_id"))
        path = _text(locator.get("path"))
        operation = _mapping(subject, "operation")
        function = _mapping(operation, "locator")
        if (obligation.get("supported") is not True or obligation.get("control_identity") != identity
                or _mapping(obligation, "procedure").get("recognizer") != "python_http_operation/1"
                or not subject_id or not re.fullmatch("[0-9a-f]{64}", subject_id)
                or subject_id != obligation.get("subject_id")
                or not scope.get("component_id") or scope["component_id"] != row.get("component_id")
                or not scope.get("target_snapshot") or scope["target_snapshot"] != row.get("target_snapshot")
                or not path or locator.get("kind") != "source" or function.get("path") != path
                or not re.fullmatch("[0-9a-f]{64}", str(locator.get("file_sha256")))
                or function.get("file_sha256") != locator["file_sha256"]
                or not _text(obligation.get("obligation_id"))):
            continue
        pointer = f"{rec.artifact_pointer}/obligations/{index}"
        site = cite_artifact(rec, Basis.OBSERVED_SYNTAX, "owasp.recognized_route",
                             locator=pointer + "/obligation/subject")
        attrs = {"interaction": "http_request_handle", "path": path, "component_id": scope["component_id"],
                 "build_unit_id": scope.get("build_unit_id"), "enclosing_symbol": subject.get("name")}
        out.append(_PendingFact(FactKind.INTERACTION, ["owasp_route", subject_id], f"HTTP operation in {path}",
                                Basis.OBSERVED_SYNTAX, site, attrs))
        reviewer = _mapping(result, "independent_assessment")
        if (result.get("final_outcome") != "satisfied" or result.get("disposition") != "independently_assessed"
                or _mapping(reviewer, "obligation").get("subject_id") != subject_id
                or not _clean_pass(result) or not _clean_pass(reviewer)):
            continue
        proof = cite_artifact(rec, Basis.VERIFIED_SEMANTIC, "owasp.reviewed_permission",
                              locator=pointer + "/final_outcome")
        out.append(_PendingFact(
            FactKind.MITIGATION_HINT, ["owasp_reviewed_permission", obligation["obligation_id"]],
            "Reviewed function-level permission", Basis.VERIFIED_SEMANTIC, proof, {
                **attrs, "source": "owasp_workbench", "control_id": "V8.2.1", "operation_ref": site.ref,
                "mitigation_kind": "reviewed_function_permission",
                "summary": f"Independent source assessments support explicit function permission for route subject "
                           f"{subject_id}; not object ownership or all entry paths.",
            }))


# A control, a file and the first line of a function in it.
_JudgedAt = tuple[str, str, int]


def _passed_at(item: _PendingFact | Fact) -> set[_JudgedAt]:
    return {(item.attributes["control_id"], place["path"], place["start_line"])
            for place in item.attributes.get("passed_places") or ()}


def _clean_pass(verdict: Mapping[str, Any]) -> bool:
    """Whether one assessment is satisfied, cites the code it is about and leaves nothing open."""
    return (verdict.get("outcome") == "satisfied" and bool(verdict.get("supporting"))
            and any(check.get("subject_binding") is True and check.get("resolution") == "resolved"
                    and not check.get("reason") for check in _seq_maps(verdict.get("citation_checks")))
            and not verdict.get("contradictory") and not verdict.get("gaps"))


def _passed_functions(rec: EvidenceRecord, out: list[_PendingFact], open_places: set[_JudgedAt]) -> None:
    """The functions in which both assessments found the control satisfied, one fact for each answer.

    Every other answer about a function leaves it open, whichever component asked: ``open_places``
    collects those over all rows, and the caller drops the facts about them.
    """
    row = rec.payload
    component, control = _text(row.get("component_id")), _text(row.get("control_identity"))
    if (row.get("assessment_mode") != "assessment" or component is None or control is None
            or not re.fullmatch(r"/records/[0-9]+", rec.artifact_pointer or "")):
        return
    for index, answer in enumerate(row.get("obligations") or ()):
        if (not isinstance(answer, Mapping) or not isinstance(answer.get("obligation"), Mapping)
                or (place := place_of(answer)) is None):
            continue
        at = (control, place["path"].replace("\\", "/"), place["start_line"])
        question, review = _mapping(answer, "obligation"), _mapping(answer, "independent_assessment")
        subject = _mapping(question, "subject")
        function, scope = _mapping(subject, "source_subject"), _mapping(subject, "scope")
        if (answer.get("final_outcome") != "satisfied" or answer.get("disposition") != "independently_assessed"
                or question.get("supported") is not True or question.get("control_identity") != control
                or scope.get("component_id") != component or not _text(question.get("obligation_id"))
                or function.get("kind") != "function" or function.get("complete") is not True
                or _mapping(review, "obligation").get("subject_id") != question.get("subject_id")
                or not _clean_pass(answer) or not _clean_pass(review)):
            open_places.add(at)
            continue
        out.append(_PendingFact(
            FactKind.MITIGATION_HINT, ["owasp_reviewed_function", question["obligation_id"]],
            f"{control} satisfied in one function", Basis.VERIFIED_SEMANTIC,
            cite_artifact(rec, Basis.VERIFIED_SEMANTIC, "owasp.reviewed_function",
                          locator=f"{rec.artifact_pointer}/obligations/{index}/final_outcome"), {
                "source": "owasp_workbench", "control_id": control, "component_id": component,
                "path": place["path"], "mitigation_kind": "reviewed_function",
                "summary": f"Both assessments found {control} satisfied in this function only.",
                "passed_places": ({**place, "path": at[1]},),
            }))


_SATISFIED = frozenset({"pass", "passed", "satisfied", "verified", "compliant", "met"})


def _count_results(records: Sequence[EvidenceRecord], results: dict[str, Counter[str]]) -> None:
    """Count each component's control results by status, leaving out controls that do not apply.

    A result nobody assessed is ``not_assessed``. An assessed control whose questions did not fit the code stays
    counted, so that it never makes the component look verified.
    """
    for rec in records:
        payload = rec.payload
        component = _text(payload.get("component_id")) or _text(_mapping(payload, "component").get("component_id"))
        if component is None:
            continue
        keys = (("control_status",) if "assessment_mode" in payload
                else ("outcome", "status", "verdict", "result", "control_status"))
        status = next((found for key in keys if (found := _text(payload.get(key)))), "not_assessed")
        left_out = payload.get("applicability") == "not_applicable" or (
            status.lower() == "not_applicable" and "assessment_mode" not in payload)
        if not left_out:
            results.setdefault(component, Counter())[status.lower()] += 1


def _component_claim(component: str, profile: str, results: Mapping[str, int]) -> tuple[AssumptionState, str, str]:
    """What the control results allow saying about one classified component."""
    total = sum(results.values())
    assessed = total - results.get("not_assessed", 0)
    if not assessed:
        return (AssumptionState.UNVERIFIED_STATIC_SCOPE, "unverified",
                f"Whether component {component} satisfies the applicable controls for profile {profile} was not "
                f"assessed ({total} control results may apply, none was assessed).")
    if all(status in _SATISFIED for status in results):
        return (AssumptionState.EVIDENCE_SUPPORTED, "verified",
                f"Component {component} satisfies applicable controls for profile: {profile}.")
    counted = ", ".join(f"{count} {status}" for status, count in sorted(results.items()))
    return (AssumptionState.UNVERIFIED_STATIC_SCOPE, "unverified",
            f"{assessed} of {total} control results of component {component} for profile {profile} were assessed "
            f"({counted}); the component is not shown to satisfy its applicable controls.")


def _extract_owasp_records(family: str, records: Sequence[EvidenceRecord], out: list[_PendingFact],
                           results: Mapping[str, Counter[str]], open_places: set[_JudgedAt]) -> None:
    for rec in records:
        payload = rec.payload
        ctrl_obj = _mapping(payload, "control")
        comp_obj = _mapping(payload, "component")
        component_id = _text(payload.get("component_id")) or _text(comp_obj.get("component_id"))
        control_id = (_text(payload.get("control_id")) or _text(payload.get("control_identity"))
                      or _text(ctrl_obj.get("identity")) or _text(ctrl_obj.get("id"))
                      or _text(payload.get("standard_id")) or rec.name)
        summary = (_text(payload.get("summary")) or _text(payload.get("rationale"))
                   or _text(payload.get("title")) or _text(payload.get("description"))
                   or _text(ctrl_obj.get("title")) or _text(ctrl_obj.get("text"))
                   or f"OWASP {family} record {control_id}")
        basis = Basis.DECLARED if family == "component-classification" else Basis.VERIFIED_SEMANTIC
        ref = cite_artifact(rec, basis, f"declarations.owasp.{family}", locator=rec.name)

        if family == "component-classification":
            comp_key = component_id or rec.name
            classes = _seq_strs(payload.get("classifications") or payload.get("profiles")
                                or payload.get("domains") or payload.get("tags"))
            joined = " ".join((*classes, summary, _text(payload.get("role")) or ""))
            asset_kind = _map_asset_kind(_text(payload.get("asset_kind")) or joined)
            sensitivity = _map_sensitivity(_text(payload.get("sensitivity")), asset_kind)
            out.append(_PendingFact(
                kind=FactKind.ASSET_HINT,
                native_identity=[COMPONENT_ASSET, comp_key, asset_kind],
                name=f"Component asset ({comp_key})",
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "name": _text(payload.get("component_name")) or comp_key,
                    "asset_kind": asset_kind,
                    "sensitivity": sensitivity,
                    "cia_concerns": _map_cia(payload.get("cia_concerns"), asset_kind),
                    "component_id": component_id or comp_key,
                    "classifications": classes,
                },
            ))
            raw_role = _text(payload.get("role_kind")) or _text(payload.get("actor_role"))
            if raw_role or any(w in joined.lower() for w in ("auth", "admin", "user", "service", "public", "api")):
                role_kind = _map_role_kind(raw_role or joined)
                out.append(_PendingFact(
                    kind=FactKind.ROLE_HINT,
                    native_identity=["owasp_component_role", comp_key, role_kind],
                    name=f"{role_kind} ({comp_key})",
                    basis=Basis.DECLARED,
                    reference=ref,
                    attributes={
                        "role_name": _text(payload.get("role_name")) or role_kind,
                        "role_kind": role_kind,
                        "trust_level": _map_trust_level(_text(payload.get("trust_level")), role_kind),
                        "component_id": component_id or comp_key,
                        "path": _text(payload.get("path")),
                        "symbol": None,
                        "description": summary,
                    },
                ))
            state, declared_state, statement = _component_claim(
                comp_key, ", ".join(classes) or "classified", results.get(comp_key, {}))
            out.append(_PendingFact(
                kind=FactKind.ASSUMPTION_HINT,
                native_identity=["owasp_component_assumption", comp_key],
                name=f"Component classification scope ({comp_key})",
                basis=Basis.DECLARED,
                reference=ref,
                attributes={
                    "category": _map_assumption_category(joined),
                    "state": state.value,
                    "declared_state": declared_state,
                    "component_id": component_id or comp_key,
                    "statement": statement,
                    "rationale": summary,
                    "impact_if_false": f"Misclassified security profile on {comp_key} omits required security controls.",
                    "validation_guidance": f"Review OWASP applicability and control results for {comp_key}.",
                },
            ))
            continue

        if family == "control-result":
            _http_permission_sites(rec, out)
            _passed_functions(rec, out, open_places)
            if "assessment_mode" in payload:
                # The joined row is a component aggregate, not an enforcement decision on any route.
                if payload.get("control_status") not in {None, "not_assessed"}:
                    out.append(_PendingFact(FactKind.MITIGATION_HINT, ["owasp_result", payload["row_id"]],
                                            f"Component result for {control_id}", basis, ref, {
                        "source": "owasp_workbench", "control_id": control_id, "component_id": component_id,
                        "mitigation_kind": "component_control_result",
                        "summary": f"Component assessment: {payload['control_status']}; not a flow-level result.",
                    }))
                continue
            verdict = (_text(payload.get("outcome")) or _text(payload.get("status"))
                       or _text(payload.get("verdict")) or _text(payload.get("result"))
                       or _text(payload.get("control_status")) or "").lower()
            stride_hints = _normalize_strides(payload.get("stride_hints"), f"{control_id} {summary}")
            if verdict in _SATISFIED:
                out.append(_PendingFact(
                    kind=FactKind.MITIGATION_HINT,
                    native_identity=["owasp_control", control_id, component_id or "global", rec.name],
                    name=f"OWASP {control_id} satisfied",
                    basis=Basis.VERIFIED_SEMANTIC,
                    reference=ref,
                    attributes={
                        "source": "owasp_workbench",
                        "state_hint": MitigationState.EVIDENCE_FOUND.value,
                        "mitigation_kind": "owasp_control",
                        "control_id": control_id,
                        "component_id": component_id,
                        "stride_hints": stride_hints,
                        "summary": summary,
                    },
                ))
                out.append(_PendingFact(
                    kind=FactKind.ASSUMPTION_HINT,
                    native_identity=["owasp_control_assumption", control_id, component_id or "global", rec.name],
                    name=f"OWASP {control_id} verified",
                    basis=Basis.VERIFIED_SEMANTIC,
                    reference=ref,
                    attributes={
                        "category": _map_assumption_category(f"{control_id} {summary}"),
                        "state": AssumptionState.EVIDENCE_SUPPORTED.value,
                        "declared_state": "verified",
                        "control_id": control_id,
                        "component_id": component_id,
                        "statement": f"Control {control_id} is satisfied ({summary}).",
                        "rationale": summary,
                        "impact_if_false": f"Regression in {control_id} re-exposes the mitigated threat surface.",
                        "validation_guidance": f"Re-verify {control_id} evidence on component {component_id or 'global'}.",
                    },
                ))
            elif verdict in {"partial", "partially_satisfied", "partially_mitigated", "incomplete"}:
                out.append(_PendingFact(
                    kind=FactKind.MITIGATION_HINT,
                    native_identity=["owasp_control", control_id, component_id or "global", rec.name],
                    name=f"OWASP {control_id} partial",
                    basis=Basis.VERIFIED_SEMANTIC,
                    reference=ref,
                    attributes={
                        "source": "owasp_workbench",
                        "state_hint": MitigationState.PARTIALLY_MITIGATED.value,
                        "mitigation_kind": "owasp_control",
                        "control_id": control_id,
                        "component_id": component_id,
                        "stride_hints": stride_hints,
                        "summary": summary,
                    },
                ))
            elif verdict in {"fail", "failed", "gap", "violated", "missing", "absent", "weak", "non_compliant"}:
                out.append(_PendingFact(
                    kind=FactKind.MITIGATION_HINT,
                    native_identity=["owasp_control", control_id, component_id or "global", rec.name],
                    name=f"OWASP {control_id} gap",
                    basis=Basis.VERIFIED_SEMANTIC,
                    reference=ref,
                    attributes={
                        "source": "owasp_workbench",
                        "state_hint": MitigationState.GAP_IDENTIFIED.value,
                        "mitigation_kind": "owasp_control",
                        "control_id": control_id,
                        "component_id": component_id,
                        "stride_hints": stride_hints,
                        "summary": summary,
                    },
                ))
                out.append(_PendingFact(
                    kind=FactKind.ASSUMPTION_HINT,
                    native_identity=["owasp_control_assumption", control_id, component_id or "global", rec.name],
                    name=f"OWASP {control_id} violated",
                    basis=Basis.VERIFIED_SEMANTIC,
                    reference=ref,
                    attributes={
                        "category": _map_assumption_category(f"{control_id} {summary}"),
                        "state": AssumptionState.CONTRADICTED_BY_EVIDENCE.value,
                        "declared_state": "violated",
                        "control_id": control_id,
                        "component_id": component_id,
                        "statement": f"Control {control_id} is expected to hold on {component_id or 'target'}.",
                        "rationale": summary,
                        "impact_if_false": f"Control gap in {control_id}: {summary}",
                        "validation_guidance": f"Implement and verify {control_id} on {component_id or 'target'}.",
                    },
                ))
            continue

        if family == "finding-package":
            # appsec-review/finding-package/1 in owasp-workbench is an unassessed work-unit bundle, not a finding.
            if payload.get("schema") == "appsec-review/finding-package/1" or "proof_obligations" in payload:
                continue
            stride_hints = _normalize_strides(payload.get("stride_hints"), f"{control_id} {summary}")
            out.append(_PendingFact(
                kind=FactKind.MITIGATION_HINT,
                native_identity=["owasp_finding_package", control_id, component_id or "global", rec.name],
                name=f"OWASP finding {rec.name}",
                basis=Basis.VERIFIED_SEMANTIC,
                reference=ref,
                attributes={
                    "source": "owasp_workbench",
                    "state_hint": MitigationState.GAP_IDENTIFIED.value,
                    "mitigation_kind": "owasp_finding_package",
                    "control_id": control_id,
                    "component_id": component_id,
                    "stride_hints": stride_hints,
                    "summary": summary,
                },
            ))


def _failed_places(item: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    """The functions in which both assessments saw the control fail; none when the row does not name them."""
    if item.get("verification_status") != "independently_assessed":
        return ()
    places = []
    for failure in _seq_maps(item.get("failures")):
        path, start, end = _text(failure.get("path")), failure.get("start_line"), failure.get("end_line")
        if path and type(start) is int and type(end) is int and 0 < start <= end:
            places.append({"path": path.replace("\\", "/"), "start_line": start, "end_line": end,
                           "function": _text(failure.get("function"))})
    return tuple(places)


def _extract_owasp_gap_artifacts(records: Sequence[EvidenceRecord], out: list[_PendingFact]) -> None:
    for rec in records:
        payload = rec.payload
        raw_gaps: Sequence[Mapping[str, Any]]
        if isinstance(payload.get("gaps"), (list, tuple)):
            raw_gaps = _seq_maps(payload.get("gaps"))
        elif isinstance(payload.get("records"), (list, tuple)):
            raw_gaps = _seq_maps(payload.get("records"))
        elif isinstance(payload.get("items"), (list, tuple)):
            raw_gaps = _seq_maps(payload.get("items"))
        elif payload.get("control_id") or payload.get("id") or payload.get("summary"):
            raw_gaps = (payload,)
        else:
            raw_gaps = ()
        for idx, item in enumerate(raw_gaps):
            gap_id = (_text(item.get("id")) or _text(item.get("gap_id"))
                      or _text(item.get("control_id")) or f"{rec.name}#{idx}")
            control_id = _text(item.get("control_id")) or _text(item.get("control_identity")) or gap_id
            component_id = _text(item.get("component_id"))
            summary = (_text(item.get("summary")) or _text(item.get("description"))
                       or _text(item.get("message")) or f"OWASP control gap {control_id}")
            ref = cite_artifact(rec, Basis.VERIFIED_SEMANTIC, "declarations.owasp_control_gaps", locator=gap_id)
            places = _failed_places(item)
            out.append(_PendingFact(
                kind=FactKind.MITIGATION_HINT,
                native_identity=["owasp_control_gap", control_id, component_id or "global", gap_id],
                name=f"OWASP control gap {control_id}",
                basis=Basis.VERIFIED_SEMANTIC,
                reference=ref,
                attributes={
                    "source": "owasp_control_gaps",
                    "state_hint": MitigationState.GAP_IDENTIFIED.value,
                    "mitigation_kind": "owasp_control_gap",
                    "control_id": control_id,
                    "component_id": component_id,
                    "path": _text(item.get("path")),
                    "stride_hints": _normalize_strides(item.get("stride_hints"), f"{control_id} {summary}"),
                    "summary": summary,
                    **({"failed_places": places} if places else {}),
                },
            ))


def extract_declarations(
    view: EvidenceView,
    reference: Reference,
    limits: Limits,
    *,
    unit_id: str = "facts.declarations",
    require_deployment_inventory: bool = False,
) -> LaneResult:
    """Extract deterministic declaration, dependency, tagging, CI, static-tool and OWASP facts."""
    _ = reference  # Reserved for deterministic catalog lookups without changing caller signature.
    pending: list[_PendingFact] = []
    places = _AssetPlaces()
    gaps: list[Mapping[str, Any]] = []
    ledger: list[InputLedgerRow] = []

    if require_deployment_inventory:
        gaps.append(producer_gap(
            GapCode.INPUT_UNAVAILABLE,
            "deployment_inventory_unavailable: job_deployment_inventory is not registered or supplied",
            unit_id=unit_id,
            scope_id="deployment_inventory_unavailable",
        ))

    def read_entities(source: tuple[str, str], kinds: Sequence[str],
                      extract: Callable[[Sequence[EvidenceRecord], list[_PendingFact]], None], *,
                      rolled_up: bool = False) -> None:
        """Extract from every record, ``max_query_rows`` at a time; the setting cuts nothing here."""
        readable, row, in_gaps = _open_optional_input(view, *source, unit_id=unit_id)
        gaps.extend(in_gaps)
        seen_ids: set[str] = set()
        found: list[_PendingFact] = []
        for kind in kinds if readable else ():
            for batch in view.entity_batches(*source, kind, batch=limits.max_query_rows):
                fresh = [item for item in batch if item.entity_id not in seen_ids]
                seen_ids.update(item.entity_id for item in fresh)
                extract(fresh, found)
                if rolled_up:
                    found = _compact(found, limits, places)
        pending.extend(found)
        ledger.append(views.with_count(row, len(seen_ids)))
        gaps.extend(views.no_records_gap(ledger[-1], unit_id=unit_id))

    def query_artifacts(producer: str, output_kind: str) -> list[EvidenceRecord]:
        readable, row, in_gaps = _open_optional_input(view, producer, output_kind, unit_id=unit_id)
        gaps.extend(in_gaps)
        if not readable:
            ledger.append(views.with_count(row, 0))
            return []
        page = view.artifacts(producer, output_kind, limit=limits.max_query_rows)
        if page.truncated:
            gaps.append(views.truncated_gap(
                f"declarations.artifacts.{output_kind}", limits.max_query_rows, unit_id=unit_id))
        ledger.append(views.with_count(row, len(page.records)))
        gaps.extend(views.no_records_gap(ledger[-1], unit_id=unit_id))
        return list(page.records)

    # 1. Declaration symbols & security tagging
    read_entities(SYMBOLS_INPUT, ("symbol", "declaration_symbol"),
                  lambda records, out: _extract_symbols_and_tags(records, "declaration_symbols", out), rolled_up=True)

    # 2. Target documents (STRICT: Basis.DECLARED + supplied_document only)
    read_entities(DOCUMENTS_INPUT, ("document_record", "document", "api_operation", "section", "api_spec"),
                  _extract_target_documents)

    # 3. Dependency intelligence & SPDX fallback/enrichment
    read_entities(DEPENDENCY_INPUT, ("dependency_package", "package", "tool_observation", "review_signal"),
                  _extract_dependency_records)
    spdx_records = query_artifacts(*SPDX_INPUT)
    _extract_spdx_artifacts(spdx_records, pending)

    # 4. Security tagging
    read_entities(TAGS_INPUT, ("tag_assignment", "security_tag", "tag"),
                  lambda records, out: _extract_symbols_and_tags(records, "tag_assignments", out), rolled_up=True)

    # 5. CI configuration analysis
    read_entities(CI_OBSERVATIONS_INPUT, ("tool_observation", "ci_observation", "workflow", "observation"),
                  lambda records, out: _extract_ci_records(records, (), out))
    read_entities(CI_FINDINGS_INPUT, ("finding_package", "ci_finding", "finding", "observation"),
                  lambda records, out: _extract_ci_records((), records, out))

    # 6. Static & semantic SAST tool observations
    key_counts: Counter[KeyHit] = Counter()

    def key_hits(record: EvidenceRecord, path: str | None) -> KeyHit:
        found = key_hit(path, view.native_results(record))
        key_counts[found] += 1
        return found

    for source, kinds, name, basis in (
            (STATIC_OBS_INPUT, ("tool_observation", "observation", "static_observation", "finding"),
             "static_tool_observations", Basis.OBSERVED_SYNTAX),
            (CODEQL_OBS_INPUT, ("tool_observation",), "codeql_observations", Basis.VERIFIED_SEMANTIC),
            (CLANG_STATIC_OBS_INPUT, ("tool_observation",), "clang_static_observations", Basis.VERIFIED_SEMANTIC),
            (INFER_OBS_INPUT, ("tool_observation",), "infer_observations", Basis.VERIFIED_SEMANTIC)):
        read_entities(source, kinds, lambda records, out, name=name, basis=basis: _extract_static_observations(
            records, out, source_name=name, basis=basis, key_hits=key_hits))
    if key_counts[KeyHit.ORDINARY_CODE]:
        gaps.append(producer_gap(
            GapCode.PRODUCER_REPORTED_GAP,
            f"{key_counts[KeyHit.ORDINARY_CODE]} of {key_counts.total()} {GENERIC_KEY_RULE} hits are not counted as "
            f"secret material: {ORDINARY_CODE_REASON}; the scanner findings themselves are kept",
            unit_id=unit_id, scope_id="declarations.generic_key.ordinary_code"))
    if key_counts[KeyHit.UNCHECKED]:
        gaps.append(producer_gap(
            GapCode.INPUT_UNAVAILABLE,
            f"{key_counts[KeyHit.UNCHECKED]} {GENERIC_KEY_RULE} hits in program source are counted as secret material "
            "without a check for ordinary code, because the scanner's own result could not be read",
            unit_id=unit_id, scope_id="declarations.generic_key.unchecked"))

    # 7. OWASP workbench shards & control gaps (when declared on the view; omitted in midstream pre-OWASP DFD runs)
    declared_view_inputs = getattr(view, "_inputs", None)
    if declared_view_inputs is None or OWASP_WORKBENCH_INPUT in declared_view_inputs:
        readable_owasp, owasp_row, owasp_gaps = _open_optional_input(view, *OWASP_WORKBENCH_INPUT, unit_id=unit_id)
        gaps.extend(owasp_gaps)
        owasp_read = 0
        if readable_owasp:
            results: dict[str, Counter[str]] = {}
            open_places: set[_JudgedAt] = set()
            for family in OWASP_FAMILIES:  # control results first: they decide what a classification may claim
                for records in view.owasp_batches(family, batch=limits.max_owasp_records):
                    owasp_read += len(records)
                    if family == "control-result":
                        _count_results(records, results)
                    _extract_owasp_records(family, records, pending, results, open_places)
            pending = [item for item in pending if _passed_at(item).isdisjoint(open_places)]
        ledger.append(views.with_count(owasp_row, owasp_read))
        gaps.extend(views.no_records_gap(ledger[-1], unit_id=unit_id))

    if declared_view_inputs is None or OWASP_GAPS_INPUT in declared_view_inputs:
        owasp_gap_artifacts = query_artifacts(*OWASP_GAPS_INPUT)
        _extract_owasp_gap_artifacts(owasp_gap_artifacts, pending)
        if unconfirmed := sum(int(item.payload.get("unconfirmed_gap_count") or 0) for item in owasp_gap_artifacts):
            gaps.append(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"{unconfirmed} OWASP control failure(s) are not in this model: two models agree on them, but no accepted "
                "fact shows that outside input reaches the failing code; they stay leads of the review",
                unit_id=unit_id, scope_id="declarations.owasp_control_gaps.unconfirmed"))

    facts = _merge_pending(pending, limits, places)
    facts.sort(key=lambda fact: (
        bool(_passed_at(fact)),  # a satisfied function changes no priority: it never pushes out another record
        BASIS_PRECEDENCE.index(fact.basis),
        fact.kind.value,
        canonical_sha256(fact.native_identity),
    ))
    if len(facts) > limits.max_declaration_records:
        lost = facts[limits.max_declaration_records:]
        gaps.append(views.truncated_gap(
            DECLARATION_BOUND, limits.max_declaration_records, unit_id=unit_id, dropped=len(lost),
            kinds=Counter("verified control failures" if fact.attributes.get("failed_places")
                          else "functions with a satisfied control" if _passed_at(fact) else "other records"
                          for fact in lost)))
        facts = facts[:limits.max_declaration_records]
    facts.sort(key=lambda fact: (fact.kind.value, canonical_sha256(fact.native_identity)))
    facts = _with_component_sources(view, _with_places(view, facts, places), limits.max_query_rows)
    return LaneResult(tuple(facts), tuple(gaps), tuple(ledger))
