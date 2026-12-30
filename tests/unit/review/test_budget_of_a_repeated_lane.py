"""A lane that starts over after a fault has the packages of its first try to launch again."""
from appsec_review.config.inference_review import BudgetSettings
from appsec_review.review.budget import JobBudget
from appsec_review.review.models import Lane


def test_launches_of_a_failed_try_are_given_back_and_those_of_other_lanes_stay(tmp_path):
    limits = BudgetSettings(3, 5, 500_000, 100_000, 1_000, 600)
    earlier = JobBudget(tmp_path / "budget", limits)
    assert earlier.reserve(Lane.HUNT)                       # by another process
    budget = JobBudget(tmp_path / "budget", limits)
    assert budget.reserve(Lane.LEAD) and budget.reserve(Lane.HUNT)
    assert not budget.reserve(Lane.HUNT) and not budget.can_launch()

    budget.take_back_launches(Lane.HUNT)
    budget.take_back_launches(Lane.HUNT)                    # nothing is left to give back
    assert budget.reserve(Lane.HUNT)
    assert not budget.reserve(Lane.HUNT) and not earlier.reserve(Lane.LEAD)
