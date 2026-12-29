from appsec_review.interchange import bounded_gap_messages
from appsec_review.jobs.job_inference_security_review.job import _lane_assembly_gaps
from appsec_review.review.models import Lane
from appsec_review.review.scope import ScopeGap


def test_a_model_over_the_read_limit_stays_named_in_the_bounded_hunt_result():
    others = [ScopeGap("behavior", f"file-{number}", "truncated", "bound") for number in range(300)]
    model = ScopeGap("behavior_model", "run", "truncated", "model exceeds the limit: 9 bytes, limit 8")
    unit = ScopeGap("behavior_model", "unit-1", "ambiguous", "two matches")
    recorded = _lane_assembly_gaps(Lane.HUNT, (*others, unit, model), None, 0)
    assert bounded_gap_messages(recorded, 200)[0] == \
        "behavior_model:run: truncated: model exceeds the limit: 9 bytes, limit 8"
    assert len(recorded) == 302 and "behavior_model:unit-1: ambiguous" in recorded
