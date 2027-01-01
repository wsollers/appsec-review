"""A component without a project file is a folder; the project that lists a file keeps it."""
from __future__ import annotations

from appsec_review.jobs.file_owners import decide_ownership
from appsec_review.jobs.project_sources import ProjectListing

APP = {"component_id": "app", "root": "app", "manifest": "app/app.vcxproj", "ecosystem": "native"}
FOUND = {"component_id": "found", "root": "tool", "manifest": None, "ecosystem": None}
LISTING = ProjectListing({"tool/shared.cpp": ("app",)}, frozenset({"app"}))


def test_a_listed_file_keeps_its_owner_below_a_component_without_a_project_file():
    for path in ("tool/shared.cpp", "app/a.cpp"):
        assert decide_ownership(path, (APP, FOUND), LISTING) == decide_ownership(path, (APP,), LISTING)
    assert decide_ownership("tool/main.cpp", (APP, FOUND), LISTING)[1].component_ids == ("found",)


def test_the_folder_of_another_project_keeps_its_claim():
    other = {**FOUND, "manifest": "tool/CMakeLists.txt"}
    assert decide_ownership("tool/shared.cpp", (APP, other), LISTING)[1].component_ids == ("app", "found")
