"""Focused unit tests for Stream 5 (Monitor-2 lessons learned):
1. Syntax-safe, span-preserving secret redaction in ``secret_redaction.py`` (no clobbering of
   identifiers, subscript/lookup keys, HTTP auth schemes, or JWT/JWS algorithms; exact line count
   and trailing-newline preservation).
2. Two-lane ``job_review_prioritization`` scoring: ``Python``/``JavaScript``/``TypeScript`` in
   ``SCORED_LANGUAGES``, ``third_party/`` & ``vendor/`` exclusion from first-party pools, and
   ``sast_silence_hunt_boost`` restricted strictly to ``hunt_queue`` so SAST/CodeQL/ClangSA/taint
   and dangerous-sink functions always rank ahead of 0-SAST helpers in ``top_functions``.
3. Vendored C/C++ dependency intelligence: split ``*_VERSION_{MAJOR,MINOR,PATCH|RELEASE|REVISION|SUB}``
   macro reconstruction, co-vendored ``lz4`` + ``xxhash`` disambiguation & ``ambiguous_root`` routing
   into ``investigate_native_metadata``, and vendored header ``#include`` reachability (``bzlib.h``).
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from appsec_review.jobs.job_dependency_intelligence.curation import curate_native_components
from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA,
    METADATA_SCHEMA,
    PLAN_SCHEMA,
    NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import NativeBounds
from appsec_review.jobs.job_dependency_intelligence.reachability import (
    DependencyIntelligenceSettings,
    REACHABILITY_IMPORTED,
    REACHABILITY_UNKNOWN,
    evaluate_sca_reachability,
)
from appsec_review.jobs.job_dependency_intelligence.resolution import normalize_dependencies
from appsec_review.jobs.job_review_prioritization import SCORED_LANGUAGES, is_third_party_path
from appsec_review.jobs.job_review_prioritization.composite import (
    HUNT_PRIORITY_REASON_ZERO_SAST,
    apply_composite_prioritization,
)
from appsec_review.jobs.job_review_prioritization.languages import SPECS, resolve_grammar
from appsec_review.jobs.job_review_prioritization.scoring import FILE_FEATURES, FUNCTION_FEATURES, rank as rank_items
from appsec_review.review.secret_redaction import (
    redact_code_secrets,
    redact_prose_for_people,
    redact_prose_for_request,
    redact_source_line,
    redact_source_text,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SIGNALS_SCHEMA = json.loads(
    (REPO_ROOT / "docs" / "schemas" / "review-prioritization" / "prioritization-signals.schema.json").read_text(
        encoding="utf-8"
    )
)
SNAPSHOT = "a" * 64
NATIVE_BOUNDS = NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512)
INFERENCE_BOUNDS = NativeInferenceBounds()


# ---------------------------------------------------------------------------
# 1. Syntax-Safe & Span-Preserving Secret Redaction
# ---------------------------------------------------------------------------


def test_secret_redaction_preserves_identifiers_lookup_keys_schemes_and_jws_algs() -> None:
    storage_service_py = (
        '"""Storage service with JWT/Bearer auth."""\n'
        "import jwt\n\n"
        'ALGORITHMS = ["RS256", "HS256", "ES256"]\n'
        'PKCE_METHOD = "S256"\n\n'
        "class StorageService:\n"
        "    def __init__(self, config: dict, _provider_token: str | None = None) -> None:\n"
        '        self.authorization_endpoint = config["authorization_endpoint"]\n'
        "        self._provider_token = _provider_token\n"
        '        self.scheme = "Bearer"\n'
        '        self.basic_scheme = "Basic"\n\n'
        "    def authenticate(self, req: dict, headers: dict, obj: dict) -> dict:\n"
        '        auth = headers.get("Authorization", "")\n'
        '        if not auth.startswith("Bearer "):\n'
        '            raise ValueError("Missing Bearer authorization header")\n'
        '        ticket_token = req["ticket"]\n'
        '        fallback = obj["ticket"] or req["token"]\n'
        '        sql = "SELECT password_hash FROM users WHERE token_id = ?"\n'
        '        return jwt.decode(ticket_token or fallback, algorithms=["RS256"], options={"sql": sql})\n'
    )
    redacted_py, was_redacted = redact_source_text(storage_service_py)
    assert was_redacted is False
    assert redacted_py == storage_service_py
    assert redact_code_secrets(storage_service_py) == storage_service_py

    orig_tree = ast.parse(storage_service_py)
    red_tree = ast.parse(redacted_py)
    orig_spans = [
        (type(n).__name__, getattr(n, "lineno", None), getattr(n, "col_offset", None))
        for n in ast.walk(orig_tree)
    ]
    red_spans = [
        (type(n).__name__, getattr(n, "lineno", None), getattr(n, "col_offset", None))
        for n in ast.walk(red_tree)
    ]
    assert red_spans == orig_spans

    udp_server_cpp = (
        "void UdpServer::on_ticket_join(const Packet& pkt, const Json& req) {\n"
        '    const std::string ticket_token = req["ticket"];\n'
        '    const std::string bearer_scheme = "Bearer";\n'
        '    const std::string alg = "RS256";\n'
        "    const std::string endpoint = authorization_endpoint;\n"
        "    if (ticket_token.empty() || _provider_token.empty()) {\n"
        "        return;\n"
        "    }\n"
        "    verify_session_ticket(ticket_token, _provider_token);\n"
        "}\n"
    )
    assert redact_code_secrets(udp_server_cpp) == udp_server_cpp
    assert redact_source_line(udp_server_cpp) == udp_server_cpp


def test_secret_redaction_redacts_genuine_secrets_while_keeping_lhs_and_syntax() -> None:
    stripe_key = "sk_" + "live_9876543210abcdefghijklmnop"
    jwt_val = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    source = (
        f'api_key = "{stripe_key}"\n'
        'client_secret = "superSecretTokenValue9876543210"\n'
        f'auth_header = "Bearer {jwt_val}"\n'
        'db_url = "https://svc_user:s3cr3tPassw0rd!@db.internal.example/app"\n'
        'pem_key = """-----BEGIN RSA PRIVATE KEY-----\n'
        "MIIEowIBAAKCAQEA0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78L\n"
        '-----END RSA PRIVATE KEY-----"""\n'
    )
    redacted, changed = redact_source_text(source)
    assert changed is True
    ast.parse(redacted)
    assert "api_key = " in redacted and stripe_key not in redacted
    assert "client_secret = " in redacted and "superSecretTokenValue9876543210" not in redacted
    assert 'auth_header = "Bearer <redacted:' in redacted and jwt_val not in redacted
    assert "https://svc_user:<redacted:" in redacted and "s3cr3tPassw0rd!" not in redacted
    assert 'pem_key = """<redacted:' in redacted
    assert "BEGIN RSA PRIVATE KEY" not in redacted
    assert "MIIEowIBAAKCAQEA" not in redacted

    short_flagged = 'db_password = "hunter2"\n'
    assert redact_code_secrets(short_flagged) == short_flagged
    explicitly_flagged = redact_code_secrets(short_flagged, scanner_secrets=["hunter2"])
    assert explicitly_flagged == 'db_password = "<redacted:7 chars>"\n'


@pytest.mark.parametrize(
    "ending",
    ["\n", "", "\r\n", "   \n"],
    ids=["lf-trailing", "no-trailing-nl", "crlf-trailing", "trailing-spaces-lf"],
)
def test_secret_redaction_preserves_exact_line_counts_and_trailing_newlines(ending: str) -> None:
    sep = "\r\n" if ending == "\r\n" else "\n"
    stripe_key = "sk_" + "live_9876543210abcdefghijklmnop"
    clean_text = sep.join(["def f(x):", "    return x + 1"]) + ending
    secret_text = sep.join([f'API_KEY = "{stripe_key}"', "def f(x):", "    return x + 1"]) + ending

    for fn in (redact_code_secrets, redact_source_line, redact_prose_for_request, redact_prose_for_people):
        out_clean = fn(clean_text)
        assert out_clean == clean_text
        assert len(out_clean.splitlines()) == len(clean_text.splitlines())
        assert len(out_clean.splitlines(keepends=True)) == len(clean_text.splitlines(keepends=True))
        assert out_clean.endswith("\n") is clean_text.endswith("\n")

        out_secret = fn(secret_text)
        assert stripe_key not in out_secret
        assert len(out_secret.splitlines()) == len(secret_text.splitlines())
        assert len(out_secret.splitlines(keepends=True)) == len(secret_text.splitlines(keepends=True))
        assert out_secret.endswith("\n") is secret_text.endswith("\n")


# ---------------------------------------------------------------------------
# 2. Two-Lane job_review_prioritization + Python/JS/TS + Vendor Exclusion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw_lang,expected_canonical,expected_grammar",
    [
        ("C", "C", "c"),
        ("C++", "C++", "cpp"),
        ("JavaScript", "JavaScript", "javascript"),
        ("Python", "Python", "python"),
        ("TypeScript", "TypeScript", "typescript"),
        ("javascript", "JavaScript", "javascript"),
        ("js", "JavaScript", "javascript"),
        ("py", "Python", "python"),
        ("python", "Python", "python"),
        ("ts", "TypeScript", "typescript"),
        ("tsx", "TSX", "tsx"),
        ("typescript", "TypeScript", "typescript"),
    ],
)
def test_scored_languages_normalize_python_js_ts_case_insensitively(
    raw_lang: str, expected_canonical: str, expected_grammar: str
) -> None:
    assert raw_lang in SCORED_LANGUAGES
    assert SCORED_LANGUAGES[raw_lang] == expected_grammar
    assert SPECS[SCORED_LANGUAGES[raw_lang]].language == expected_canonical
    assert resolve_grammar(raw_lang) == expected_grammar


def test_prioritization_excludes_third_party_and_scopes_hunt_boost_to_hunt_queue(tmp_path: Path) -> None:
    assert is_third_party_path("third_party/lz4/lib/lz4.c") is True
    assert is_third_party_path("vendor/bzip2/bzlib.c") is True
    assert is_third_party_path("web/node_modules/pkg/index.js") is True
    assert is_third_party_path("src/storage/service.py") is False
    assert is_third_party_path("src/net/udp_server.cpp") is False

    weights = {name: 1.0 for name in set((*FILE_FEATURES, *FUNCTION_FEATURES))}
    weights["semantic_path"] = 3.0
    weights["sink"] = 2.5
    weights["ingress"] = 2.0

    def _fn_item(
        item_id: str,
        path: str,
        name: str,
        language: str,
        start_line: int,
        end_line: int,
        overrides: dict[str, int | float],
    ) -> dict[str, Any]:
        feats: dict[str, int | float] = {k: 0 for k in FUNCTION_FEATURES}
        feats.update(overrides)
        return {
            "item_id": item_id,
            "scope": "function",
            "path": path,
            "function_id": f"fn:{item_id}",
            "name": name,
            "language": SPECS[SCORED_LANGUAGES[language]].language,
            "start_line": start_line,
            "end_line": end_line,
            "features": feats,
        }

    raw_functions = [
        _fn_item(
            "fn:tp_py_taint",
            "src/storage/service.py",
            "query_archive",
            "python",
            10,
            30,
            {"cyclomatic": 4, "cognitive": 3, "semantic_path": 1, "sink": 1, "ingress": 1},
        ),
        _fn_item(
            "fn:tp_cpp_sast",
            "src/net/udp_server.cpp",
            "on_ticket_join",
            "C++",
            420,
            460,
            {"cyclomatic": 5, "cognitive": 4, "sast_hits": 1, "ingress": 1},
        ),
        _fn_item(
            "fn:tp_ts_sink",
            "src/web/handler.ts",
            "execPreview",
            "typescript",
            15,
            40,
            {"cyclomatic": 6, "cognitive": 6, "sink": 1, "ingress": 1},
        ),
        _fn_item(
            "fn:fp_studio_grid",
            "src/studio/grid_helper.cpp",
            "render_studio_grid",
            "C++",
            100,
            220,
            {"cyclomatic": 18, "cognitive": 22, "custom_parsing": 2, "state_mutation": 2, "history_hotspot": 5},
        ),
        _fn_item(
            "fn:vendored_lz4",
            "third_party/lz4/lib/lz4.c",
            "LZ4_decompress_fast",
            "C",
            1200,
            1350,
            {"cyclomatic": 25, "cognitive": 30, "semantic_path": 2, "sink": 3, "ingress": 2},
        ),
        _fn_item(
            "fn:vendor_py",
            "vendor/legacy/helper.py",
            "unsafe_eval",
            "Python",
            1,
            25,
            {"cyclomatic": 12, "cognitive": 14, "sink": 2, "sast_hits": 2},
        ),
    ]
    base_ranked = rank_items(raw_functions, weights, FUNCTION_FEATURES, population="all")

    file_feats: dict[str, int | float] = {k: 0 for k in FILE_FEATURES}
    file_feats.update({"cyclomatic": 10, "cognitive": 10, "sink": 1, "ingress": 1})
    raw_files = [
        {
            "item_id": "file:src/storage/service.py",
            "scope": "file",
            "path": "src/storage/service.py",
            "name": "service.py",
            "language": "Python",
            "start_line": 1,
            "end_line": 60,
            "features": dict(file_feats),
        },
        {
            "item_id": "file:third_party/lz4/lib/lz4.c",
            "scope": "file",
            "path": "third_party/lz4/lib/lz4.c",
            "name": "lz4.c",
            "language": "C",
            "start_line": 1,
            "end_line": 2000,
            "features": dict(file_feats),
        },
    ]
    base_files = rank_items(raw_files, weights, FILE_FEATURES, population="all")

    reranked_files, reranked_functions, signals_doc = apply_composite_prioritization(
        tmp_path,
        target_snapshot=SNAPSHOT,
        settings={"sast_silence_min_complexity": 5},
        semantic_doc={},
        ranked_files=base_files,
        ranked_functions=base_ranked,
    )

    jsonschema.validate(signals_doc, SIGNALS_SCHEMA)

    assert [f["path"] for f in reranked_files] == ["src/storage/service.py"]
    fn_ids = [fn["item_id"] for fn in reranked_functions]
    assert "fn:vendored_lz4" not in fn_ids
    assert "fn:vendor_py" not in fn_ids
    hunt_ids = [hc["item_id"] for hc in signals_doc["hunt_queue"]]
    assert "fn:vendored_lz4" not in hunt_ids
    assert "fn:vendor_py" not in hunt_ids

    for item in (*reranked_files, *reranked_functions):
        assert item["composite_modifiers"]["sast_silence_hunt_boost"] == 0.0
        assert "hunt_priority_reason" not in item

    assert len(signals_doc["hunt_queue"]) >= 1
    for hc in signals_doc["hunt_queue"]:
        assert hc["sast_silence_hunt_boost"] > 0.0
        assert hc["composite_modifiers"]["sast_silence_hunt_boost"] == hc["sast_silence_hunt_boost"]
        assert hc["hunt_priority_reason"] == HUNT_PRIORITY_REASON_ZERO_SAST

    assert fn_ids.index("fn:tp_py_taint") < fn_ids.index("fn:fp_studio_grid")
    assert fn_ids.index("fn:tp_cpp_sast") < fn_ids.index("fn:fp_studio_grid")
    assert fn_ids.index("fn:tp_ts_sink") < fn_ids.index("fn:fp_studio_grid")

    assert "fn:tp_ts_sink" in hunt_ids
    assert "fn:fp_studio_grid" in hunt_ids
    assert hunt_ids.index("fn:tp_ts_sink") < hunt_ids.index("fn:fp_studio_grid")
    assert "fn:tp_py_taint" not in hunt_ids
    assert "fn:tp_cpp_sast" not in hunt_ids


# ---------------------------------------------------------------------------
# 3. Vendored C/C++ Split-Macro Versions, Co-Vendored Disambiguation & Reachability
# ---------------------------------------------------------------------------


def _native_catalog(sources: dict[str, str]) -> tuple[list[dict[str, Any]], Any]:
    upstream = {"path": "data/catalog.json", "sha256": "1" * 64, "size_bytes": 64}
    encoded = {rel: text.encode("utf-8") for rel, text in sorted(sources.items())}
    files = [
        {
            "domain": "target",
            "root_id": "target",
            "path": rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "upstream": dict(upstream),
            "backing": None,
        }
        for rel, raw in sorted(encoded.items())
    ]
    return files, lambda rec, limit: encoded[rec["path"]][:limit]


def _every_candidate_uncertain(stage, payload):
    assert stage == "curate"
    return {
        "schema": CURATION_SCHEMA,
        "input_records": payload["input_records"],
        "libraries": [],
        "sdk_groups": [],
        "rejected_candidate_ids": [],
        "uncertain_candidate_ids": sorted(row["candidate_id"] for row in payload["candidates"]),
    }


@pytest.mark.parametrize("propose", [None, _every_candidate_uncertain], ids=["no_model", "model_uncertain"])
def test_covendored_lz4_and_xxhash_split_macros_resolve_without_ambiguous_root_drop(propose) -> None:
    sources = {
        "third_party/lz4/lib/lz4.h": (
            "#ifndef LZ4_H_2983827168210\n"
            "#define LZ4_H_2983827168210\n"
            "#define LZ4_VERSION_MAJOR    1    /* for breaking interface changes  */\n"
            "#define LZ4_VERSION_MINOR    ((9)) /* for new (non-breaking) interface capabilities */\n"
            "#define LZ4_VERSION_RELEASE  1U   /* for tweaks, bug-fixes, or development */\n"
            "int LZ4_decompress_safe(const char* src, char* dst, int compressedSize, int dstCapacity);\n"
            "#endif\n"
        ),
        "third_party/lz4/lib/lz4.c": (
            '#include "lz4.h"\n'
            '#include "xxhash.h"\n'
            "int LZ4_decompress_safe(const char* s, char* d, int c, int cap) { return 0; }\n"
        ),
        "third_party/lz4/lib/lz4frame.h": (
            "#ifndef LZ4F_H_09782039843\n"
            "#define LZ4F_H_09782039843\n"
            "#define LZ4F_VERSION 100\n"
            "#endif\n"
        ),
        "third_party/lz4/lib/xxhash.h": (
            "#ifndef XXHASH_H_5627135585666179\n"
            "#define XXHASH_H_5627135585666179\n"
            "/* Bundled with LZ4 framing */\n"
            "#define XXH_VERSION_MAJOR    0\n"
            "#define XXH_VERSION_MINOR    7\n"
            "#define XXH_VERSION_RELEASE  0\n"
            "#endif\n"
        ),
        "third_party/lz4/lib/xxhash.c": (
            '#include "xxhash.h"\n'
            "unsigned int XXH32(const void* input, unsigned long len, unsigned int seed) { return 0; }\n"
        ),
    }
    files, reader = _native_catalog(sources)
    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    curated = curate_native_components(
        discovered,
        files,
        propose=propose,
        bounds=INFERENCE_BOUNDS,
    )
    # The versions alone would also be right without the split; the files of each library show it.
    lib = "third_party/lz4/lib/"
    assert {row["native_name"]: row["metadata"]["curation"]["supporting_paths"]
            for row in curated["discovery"]["candidates"]} == {
        "lz4": [lib + "lz4.c", lib + "lz4.h", lib + "lz4frame.h"],
        "xxhash": [lib + "xxhash.c", lib + "xxhash.h"],
    }
    investigated = investigate_native_metadata(
        curated["discovery"],
        files,
        read_file=reader,
        propose=None,
        bounds=INFERENCE_BOUNDS,
    )
    assert not any(g["kind"] == "ambiguous_root" for g in investigated["gaps"])

    deps, norm_gaps = normalize_dependencies(
        [],
        [],
        investigated["discovery"]["candidates"],
        supported_hosts=("github.com",),
        max_dependencies=16,
    )
    assert norm_gaps == []
    by_name = {d["name"]: d["version"] for d in deps}
    assert by_name["lz4"] == "1.9.1"
    assert by_name["xxhash"] == "0.7.0"


def test_genuinely_ambiguous_covendored_root_routes_into_investigate_components() -> None:
    shared_header = (
        "#ifndef COMBO_SHARED_H\n"
        "#define COMBO_SHARED_H\n"
        "#define ALPHA_VERSION_MAJOR 2\n"
        "#define ALPHA_VERSION_MINOR 4\n"
        "#define ALPHA_VERSION_PATCH 1\n"
        "#define BETA_VERSION_MAJOR 3\n"
        "#define BETA_VERSION_MINOR 1\n"
        "#define BETA_VERSION_SUB 5\n"
        "#endif\n"
    )
    sources = {
        "third_party/combo/shared.h": shared_header,
        "third_party/combo/combined.c": '#include "shared.h"\nint combo_init(void) { return 0; }\n',
    }
    files, reader = _native_catalog(sources)
    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    calls: list[tuple[str, str]] = []

    def fake_propose(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
        cid = str(payload["candidate_id"])
        cname = str(payload.get("candidate", {}).get("name") or payload.get("candidate", {}).get("native_name") or "")
        calls.append((stage, cname))
        if stage == "plan":
            return {
                "schema": PLAN_SCHEMA,
                "candidate_id": cid,
                "files": ["third_party/combo/shared.h"],
                "version_patterns": ["VERSION"],
            }
        if stage == "metadata":
            is_alpha = "alpha" in cname.lower()
            ver = "2.4.1" if is_alpha else "3.1.5"
            start_ln, end_ln = (3, 5) if is_alpha else (6, 8)
            quote_lines = "\n".join(shared_header.splitlines()[start_ln - 1 : end_ln])
            return {
                "schema": METADATA_SCHEMA,
                "candidate_id": cid,
                "claims": [
                    {
                        "field": "version",
                        "value": ver,
                        "citations": [
                            {
                                "path": "third_party/combo/shared.h",
                                "start_line": start_ln,
                                "end_line": end_ln,
                                "quote": quote_lines,
                            }
                        ],
                    }
                ],
            }
        raise AssertionError(f"unexpected stage: {stage}")

    investigated = investigate_native_metadata(
        discovered,
        files,
        read_file=reader,
        propose=fake_propose,
        bounds=INFERENCE_BOUNDS,
    )
    assert ("plan", "alpha") in calls and ("metadata", "alpha") in calls
    assert ("plan", "beta") in calls and ("metadata", "beta") in calls
    inv_by_name = {c["native_name"]: c for c in investigated["discovery"]["candidates"]}
    assert inv_by_name["alpha"]["release"]["value"] == "2.4.1"
    assert inv_by_name["alpha"]["release"]["status"] == "corroborated"
    assert inv_by_name["beta"]["release"]["value"] == "3.1.5"
    assert inv_by_name["beta"]["release"]["status"] == "corroborated"
    assert not any(g["kind"] == "ambiguous_root" for g in investigated["gaps"])


def test_vendored_bzip2_header_include_reachability(tmp_path: Path) -> None:
    target = tmp_path / "target"
    run_root = tmp_path / "run"
    run_root.mkdir(parents=True)
    (target / "third_party" / "bzip2").mkdir(parents=True)
    (target / "third_party" / "otherlib").mkdir(parents=True)
    (target / "src" / "archive").mkdir(parents=True)
    (target / "src" / "local_mod").mkdir(parents=True)

    bzlib_h = (
        "#ifndef _BZLIB_H\n"
        "#define _BZLIB_H\n"
        '#define BZ_VERSION "1.0.6"\n'
        "int BZ2_bzBuffToBuffDecompress(char* dest, unsigned int* destLen, char* source, unsigned int sourceLen, int small, int verbosity);\n"
        "#endif\n"
    )
    decompress_cpp = (
        "#include <vector>\n"
        '/* #include "local_only.h" */\n'
        '#include "bzlib.h"\n'
        "int unpack_payload(char* dst, unsigned int* dst_len, char* src, unsigned int src_len) {\n"
        "    return BZ2_bzBuffToBuffDecompress(dst, dst_len, src, src_len, 0, 0);\n"
        "}\n"
    )

    (target / "third_party" / "bzip2" / "bzlib.h").write_text(bzlib_h, encoding="utf-8")
    (target / "third_party" / "bzip2" / "bzlib.c").write_text('#include "bzlib.h"\n', encoding="utf-8")
    (target / "third_party" / "otherlib" / "local_only.h").write_text('#define OTHERLIB_VERSION "0.1.0"\n', encoding="utf-8")
    (target / "third_party" / "otherlib" / "otherlib.c").write_text('#include "local_only.h"\n', encoding="utf-8")
    (target / "src" / "archive" / "decompress.cpp").write_text(decompress_cpp, encoding="utf-8")
    (target / "src" / "local_mod" / "local_only.h").write_text("#pragma once\n", encoding="utf-8")
    (target / "src" / "local_mod" / "consumer.cpp").write_text('#include "local_only.h"\n', encoding="utf-8")

    rel_paths = (
        "src/archive/decompress.cpp",
        "src/local_mod/consumer.cpp",
        "src/local_mod/local_only.h",
        "third_party/bzip2/bzlib.c",
        "third_party/bzip2/bzlib.h",
        "third_party/otherlib/local_only.h",
        "third_party/otherlib/otherlib.c",
    )
    sources = {rel: (target / rel).read_text(encoding="utf-8") for rel in rel_paths}
    cat_files, reader = _native_catalog(sources)
    partition_files = [
        {
            **rec,
            "disposition": "THIRD_PARTY" if rec["path"].startswith("third_party/") else "FIRST_PARTY",
        }
        for rec in cat_files
    ]

    discovered = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=cat_files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    investigated = investigate_native_metadata(
        discovered,
        cat_files,
        read_file=reader,
        propose=None,
        bounds=INFERENCE_BOUNDS,
    )
    deps, _ = normalize_dependencies(
        [],
        [],
        investigated["discovery"]["candidates"],
        supported_hosts=("github.com",),
        max_dependencies=16,
    )
    deps_by_name = {d["name"]: d for d in deps}
    assert "bzip2" in deps_by_name

    native_matches = [
        {
            "cve_id": "CVE-2019-12900",
            "name": "bzip2",
            "version": "1.0.6",
            "purl": deps_by_name["bzip2"]["purl"],
            "severity": "critical",
            "dependency_ids": [deps_by_name["bzip2"]["dependency_id"]],
        },
        {
            "cve_id": "CVE-2099-00001",
            "name": "otherlib",
            "version": "0.1.0",
            "purl": deps_by_name["otherlib"]["purl"],
            "severity": "low",
            "dependency_ids": [deps_by_name["otherlib"]["dependency_id"]],
        },
    ]

    result = evaluate_sca_reachability(
        source_fingerprint=SNAPSHOT,
        repository_root=REPO_ROOT,
        run_root=run_root,
        target_root=target,
        dependencies=deps,
        native_advisory_matches=native_matches,
        partition_files=partition_files,
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )
    records = {rec["package_name"]: rec for rec in result["advisories"]}

    bzip2_rec = records["bzip2"]
    assert bzip2_rec["reachability"] == REACHABILITY_IMPORTED
    assert "direct_include" in bzip2_rec["ffi_mechanisms"]
    assert any(
        cs["path"] == "src/archive/decompress.cpp" and cs["line"] == 3
        for cs in bzip2_rec["call_sites"]
    )

    other_rec = records["otherlib"]
    assert other_rec["reachability"] == REACHABILITY_UNKNOWN
