"""Job-neutral seeding: finding locations that bound every seeded producer's neighborhood."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .ledger import (
    CLANG_STATIC_JOB, CODEQL_JOB, COMPILED_JOB, CPG_JOB, CPP_HEADER_SUFFIXES,
    CPP_SEED_SUFFIXES, CPP_SOURCE_SUFFIXES, EMPTY_NEIGHBORHOOD_GAP,
    FILE_NOT_IN_DATABASE, LEDGER_STATUSES, MAX_FUNCTIONS_PER_SEED, MAX_SOURCES_PER_SEED,
    NO_SEEDS_GAP, OBSERVATION_INDEX, OVER_LIMIT, PATH_TIER_FIRST_PARTY, PATH_TIER_TEST,
    PATH_TIER_VENDORED, PreparedSeeds, RESOLVED, SEEDED_PRODUCER_JOBS, SEEDED_PRODUCER_SCANNERS,
    ScopeSeeds, Seed, SeedIntegrityError, SeedPlan, SeedScope, SeedSource, UNRESOLVED,
    bounded_seed_accounting, bounded_seed_sources, completeness_gaps, database_path,
    extract_seeds, identity_fragment, observation_shards, prepare_seeds, scope_csv,
    seed_path_tier, seeded_section, seeds_csv, skipped_section, unresolved_seed_gap,
    whole_program_section,
)
from .flows import (
    FLOW_STEP_TIER, MAX_FLOW_PLACES, ReportedFlow, count_flow_ends, flow_end_seeds, merge_sources, reported_flows,
    select_flow_seeds, starts_outside,
)
from .plan import project_scope, seed_plan, source_reader
from .record import (
    ProjectScope, compact_record, coverage_gap, resolved_keys, with_reasons,
)
from .selection import folder_counts, selection_order

if TYPE_CHECKING:
    from pathlib import Path


def implementation_sources() -> tuple[Path, ...]:
    """Every source file of this package, for a producer job's implementation identity."""
    from pathlib import Path

    return tuple(sorted(Path(__file__).parent.glob("*.py")))
