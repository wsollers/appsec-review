from __future__ import annotations

from pathlib import Path

from appsec_review.jobs.cataloging import LANGUAGES, SOURCE_ECOSYSTEMS, inventory, source_ecosystem
from appsec_review.jobs.job_code_graph_index.alternate_cpg import canonical_cpg_language
from appsec_review.jobs.job_codeql_analysis.planning import codeql_language_for_path
from appsec_review.tool_inputs import C_CPP_SOURCE


def test_every_c_and_cpp_suffix_the_scanners_read_has_a_catalog_language() -> None:
    # Catalog-driven jobs (history symbols, Tree-sitter scopes) skip a file without a language, so a
    # header the scanners read must not reach them as "Other".
    assert C_CPP_SOURCE <= set(LANGUAGES)
    assert {SOURCE_ECOSYSTEMS[suffix] for suffix in C_CPP_SOURCE} == {"native"}


def test_cpp_headers_are_catalogued_as_cpp(tmp_path: Path) -> None:
    for name in ("api.hpp", "detail.hh", "inline.hxx", "impl.cxx", "legacy.h", "vector.inl", "vector.ipp",
                 "vector.tpp", "vector.tcc", "vector.txx", "net.ixx", "net.cppm", "Upper.INL", "shared.inc"):
        (tmp_path / name).write_text("int value;\n", encoding="utf-8")

    languages = {item["path"]: item["language"] for item in inventory(tmp_path)["files"]}
    assert languages == {"api.hpp": "C++", "detail.hh": "C++", "inline.hxx": "C++", "impl.cxx": "C++",
                         "legacy.h": "C/C++", "vector.inl": "C++", "vector.ipp": "C++", "vector.tpp": "C++",
                         "vector.tcc": "C++", "vector.txx": "C++", "net.ixx": "C++", "net.cppm": "C++",
                         "Upper.INL": "C++", "shared.inc": None}


def test_every_catalogued_cpp_file_reaches_codeql_the_graph_and_its_native_component() -> None:
    for suffix in sorted(suffix for suffix, language in LANGUAGES.items() if language in {"C", "C++", "C/C++"}):
        path = f"engine/core{suffix}"
        assert codeql_language_for_path(path) == "cpp", suffix
        assert canonical_cpg_language(None, path) == "cpp", suffix
        assert source_ecosystem(path) == "native", suffix
