---
title: "Documentation"
kind: "generated"
subsystem: "overview"
status: "current"
jobs: []
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---
<!-- generated from: document frontmatter by scripts/generate-docs.py; do not edit -->
# Documentation

- [How an appsec-review run works](overview.md) — one-page executive overview of the six pipeline stages and trust boundaries.
- [**User guide**](user-guide.md) — complete operator and engineering guide covering architecture, all 51 semantic jobs, analyzer and language matrices, the 12 model profiles, Day-1 setup, Day-2 operations and recovery, and deliverable triage.

## Indexes

- [Architecture](architecture/README.md)
- [Generated](generated/README.md)
- [History](generated/history-index.md)
- [Operations](operations/README.md)
- [Process](processes/README.md)
- [Review](reviews/README.md)
- [Schema](schemas/README.md)
- [Task](tasks/README.md)
- [Walk](generated/walk-index.md)

## Generated contracts

[Machine-readable inventory](generated/inventory.json) and [model guidance](generated/guidance.md).

The inventory describes the checked-in dev recipe, not host bindings or a completed run.
Undeclared task bindings are named under [T-147](TODO.md).

## Intelligence buckets

[Bucket definitions and assignments](intelligence-buckets.json), [tool matrix](generated/matrix-tool-bucket.md), and [availability matrix](generated/matrix-bucket-availability.md).
These are declaration inventories, not evidence that a review ran or achieved coverage.
