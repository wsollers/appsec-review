"""Run-scoped indexing and bounded retrieval contracts."""

from .interfaces import (
    ArtifactQueryBackend, ArtifactQueryRequest, RunIndexBackend, SearchBackend, SearchHit,
    SearchPage, SearchRequest,
)
from .core import MAX_POOLED_SHARDS_PER_THREAD, RetrievalCore, RetrievalGap, RetrievalLimits, close_current_thread_retrieval_pools
from .index import INDEX_SCHEMA, MANIFEST_SCHEMA, IndexBuilder, IndexIdentity, index_fingerprint, write_manifest
from .model import (
    EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord, SourceLocation,
    sanitize_producer_data,
)

__all__ = [
    "ArtifactQueryBackend", "ArtifactQueryRequest", "EntityKind", "EntityRecord", "INDEX_SCHEMA", "IndexBuilder", "IndexIdentity", "LogicalIdentity",
    "MANIFEST_SCHEMA", "MAX_POOLED_SHARDS_PER_THREAD", "RelationKind", "RelationRecord", "RetrievalCore", "RetrievalGap", "close_current_thread_retrieval_pools",
    "RetrievalLimits", "RunIndexBackend", "SearchBackend", "SearchHit", "SearchPage", "SearchRequest",
    "SourceLocation", "index_fingerprint", "sanitize_producer_data", "write_manifest",
]
