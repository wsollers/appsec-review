"""Run-scoped indexing and bounded retrieval contracts."""

from .interfaces import (
    ArtifactQueryBackend, ArtifactQueryRequest, RunIndexBackend, SearchBackend, SearchHit,
    SearchPage, SearchRequest,
)
from .core import MAX_POOLED_SHARDS_PER_THREAD, RetrievalCore, RetrievalGap, RetrievalLimits, close_current_thread_retrieval_pools
from .index import (
    ENTITIES_IDENTITY_INDEX_SQL, INDEX_SCHEMA, MANIFEST_SCHEMA, IndexBuilder, IndexIdentity,
    index_fingerprint, write_manifest,
)
from .model import (
    EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord, SourceLocation,
    sanitize_producer_data,
)
from .router import BoundedQueryCache, ShardRouteProfile, ShardRouter

__all__ = [
    "ArtifactQueryBackend", "ArtifactQueryRequest", "BoundedQueryCache", "ENTITIES_IDENTITY_INDEX_SQL",
    "EntityKind", "EntityRecord", "INDEX_SCHEMA", "IndexBuilder", "IndexIdentity", "LogicalIdentity",
    "MANIFEST_SCHEMA", "MAX_POOLED_SHARDS_PER_THREAD", "RelationKind", "RelationRecord", "RetrievalCore",
    "RetrievalGap", "RetrievalLimits", "RunIndexBackend", "SearchBackend", "SearchHit", "SearchPage",
    "SearchRequest", "ShardRouteProfile", "ShardRouter", "SourceLocation",
    "close_current_thread_retrieval_pools", "index_fingerprint", "sanitize_producer_data", "write_manifest",
]
