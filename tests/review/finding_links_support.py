"""Links for tests of what follows the link lookup, without the accepted indexes it reads."""
from __future__ import annotations

from collections.abc import Collection
from itertools import permutations

from appsec_review.review.attack_chains import Link, plausible_predicate_pair
from appsec_review.review.finding_links import Finding, FindingLinks


def link_plausible(findings: Collection[Finding]) -> FindingLinks:
    """Links every two findings whose predicates can chain, unless they are known to be in different executables."""
    return FindingLinks({
        (left.claim_id, right.claim_id): (Link("call_path", f"{left.claim_id} calls {right.claim_id}"),)
        for left, right in permutations(findings, 2) if plausible_predicate_pair(left.predicate, right.predicate)
        and not (left.executables and right.executables and left.executables.isdisjoint(right.executables))})
