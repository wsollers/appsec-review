"""Focused unit tests for B3 C/C++ HTTP/UDP/crypto/mul and Python BaseHTTPRequestHandler graph facts."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.graph.contract import (
    Family,
    GraphFact,
    SinkClass,
    SourceClass,
    admissibility,
    validate_payload,
)
from appsec_review.graph.normalize import export_columns
from appsec_review.indexing.store import ShardSet, accepted_handoff
from appsec_review.jobs.job_code_graph_index import (
    JOB_ID,
    build_job,
    extract_file_model_facts,
)
from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
    classify_syntactic_sink,
    is_syntactic_entrypoint,
)
from appsec_review.jobs.job_code_graph_index.job import CONSUMES, PRODUCES
from appsec_review.observability import EventLog
from appsec_review.retrieval import EntityKind, RelationKind, RetrievalCore
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    unseal_tree,
    write_instance_status,
)
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.fixtures.graph.job.builder import CODEQL, ROOT, SNAPSHOT, stage_run


def _assert_all_facts_schema_valid(facts: tuple[GraphFact, ...]) -> None:
    assert facts
    for fact in facts:
        validate_payload(fact.payload)
        entity = fact.to_entity()
        assert entity.identity == fact.identity
        assert fact.payload["admissibility"] == admissibility(fact.payload)
        assert fact.payload["admissibility"]["direct_eligible"] is True
        assert fact.payload["admissibility"]["ineligibility_reasons"] == []


def test_cpp_http_route_lambda_one_hop_memcpy_and_client_get_ssrf() -> None:
    cpp_src = """\
#include <cstring>
#include <string>

void parse_save(const std::string& body) {
    char dst[128];
    memcpy(dst, body.data(), body.size());
    httplib::Client cli("http://internal-backend:8080");
    cli.Get(body.c_str());
}

void register_routes(httplib::Server& svr) {
    svr.Post("/api/save", [&](const Request& req, Response& res) {
        parse_save(req.body);
    });
}
"""
    res = extract_file_model_facts(path="services/save_api.cpp", source=cpp_src)
    _assert_all_facts_schema_valid(res.facts)

    entries = [f for f in res.facts if f.family is Family.ENTRY_POINT]
    sinks = [f for f in res.facts if f.family is Family.SINK_SITE]
    paths = [f for f in res.facts if f.family is Family.DATAFLOW_PATH]

    assert len(entries) == 1
    assert entries[0].payload["result"]["source_class"] == SourceClass.REMOTE.value

    sink_classes = {f.payload["result"]["sink_class"] for f in sinks}
    assert {SinkClass.MEMORY_WRITE.value, SinkClass.SERVER_SIDE_REQUEST.value} <= sink_classes

    path_sink_classes = {p.payload["result"]["sink"]["sink_class"] for p in paths}
    assert {SinkClass.MEMORY_WRITE.value, SinkClass.SERVER_SIDE_REQUEST.value} <= path_sink_classes
    for p in paths:
        assert p.payload["result"]["source"]["entry_point"] == entries[0].identity.value
        assert p.payload["result"]["source"]["source_class"] == SourceClass.REMOTE.value
        assert p.payload["result"]["call_depth"] == 1
        assert p.payload["result"]["hop_count"] >= 2

    contains_targets = {r.target_id for r in res.relations if r.kind is RelationKind.CONTAINS}
    assert entries[0].identity.value in contains_targets
    assert {s.identity.value for s in sinks} <= contains_targets

    flows_to_pairs = {(r.source_id, r.target_id) for r in res.relations if r.kind is RelationKind.FLOWS_TO}
    for s in sinks:
        assert (entries[0].identity.value, s.identity.value) in flows_to_pairs


def test_cpp_crow_pistache_drogon_and_beast_handlers_emit_remote_entrypoints() -> None:
    cpp_frameworks = """\
#include <cstring>

void crow_app() {
    crow::SimpleApp app;
    CROW_ROUTE(app, "/crow").methods("POST"_method)([&](const crow::request& req) {
        char out[64];
        strcpy(out, req.body.c_str());
    });
}

void on_pistache(const Pistache::Rest::Request& req, Pistache::Http::ResponseWriter response) {
    char buf[32];
    strcpy(buf, req.body().c_str());
}

void setup_pistache(Pistache::Rest::Router& router) {
    Pistache::Rest::Routes::Post(router, "/pistache", Pistache::Rest::Routes::bind(&on_pistache));
}

void beast_handler(const boost::beast::http::request<boost::beast::http::string_body>& req) {
    char cmd[64];
    strcpy(cmd, req.body().c_str());
}
"""
    res = extract_file_model_facts(path="services/frameworks.cpp", source=cpp_frameworks)
    _assert_all_facts_schema_valid(res.facts)
    entries = [f for f in res.facts if f.family is Family.ENTRY_POINT]
    paths = [f for f in res.facts if f.family is Family.DATAFLOW_PATH]
    assert len(entries) == 3
    assert all(e.payload["result"]["source_class"] == SourceClass.REMOTE.value for e in entries)
    assert len(paths) == 3


def _remote_entries(source: str, path: str = "net/service.cpp") -> list[str]:
    facts = extract_file_model_facts(path=path, source=source).facts
    return [f.payload["result"]["api_or_parameter"]["display"] for f in facts if f.family is Family.ENTRY_POINT]


@pytest.mark.parametrize("source", [
    pytest.param("void send(const myHttpRequestPtr& req) { use(req); }", id="own-type-with-the-suffix"),
    pytest.param("#include <drogon/drogon.h>\nvoid send(const myHttpRequestPtr& req) { use(req); }", id="suffix-beside-drogon"),
    pytest.param("void send(net::HttpRequestPtr req) { use(req); }", id="own-namespace"),
    pytest.param("void send(HttpRequestPtr req) { use(req); }", id="no-framework"),
    pytest.param("void send(myhttp::request& req) { use(req); }", id="http-suffix"),
    pytest.param("int Limit() { return 4; }\nvoid f(Settings* x) { x->Get(\"name\", Limit()); }", id="call-result"),
    pytest.param("void changed(int v) {}\nvoid f(Settings* x) { x->Get(\"name\", changed); }", id="callback"),
    pytest.param("#include <httplib.h>\nvoid changed(int v) {}\nvoid f(Settings* x) { x->Get(\"name\", changed); }",
                 id="callback-beside-httplib"),
    pytest.param("void changed(int v) {}\nvoid f(ChatServer& s) { s.Get(\"name\", changed); }", id="own-server-suffix"),
    pytest.param("void changed(int v) {}\nvoid f(Bus* b) { b->registerHandler(\"name\", changed); }", id="own-register"),
    pytest.param("void f(S& s) { myhttp::read(s, buffer); }", id="own-read"),
])
def test_own_types_and_ordinary_getters_are_not_remote_http_entry_points(source: str) -> None:
    assert _remote_entries(source) == []


@pytest.mark.parametrize("source, expected", [
    pytest.param("void on(const drogon::HttpRequestPtr& req) { use(req); }", "const drogon::HttpRequestPtr& req", id="drogon"),
    pytest.param("using namespace drogon;\nvoid on(const HttpRequestPtr& req) { use(req); }",
                 "const HttpRequestPtr& req", id="drogon-using"),
    pytest.param("namespace http = boost::beast::http;\nvoid on(http::request<Body>& req) { use(req); }",
                 "http::request<Body>& req", id="beast-alias"),
    pytest.param("void on(Req in) {}\nvoid f() { httplib::Server svr; svr.Get(\"/a\", on); }", "Req in", id="local"),
    pytest.param("void on(Req in) {}\nvoid f() { auto s = std::make_unique<httplib::Server>(); s->Get(\"/a\", on); }",
                 "Req in", id="constructed"),
    pytest.param("void on(Req in) {}\nvoid f() { httplib::Server s; s.Get(\"/z\", none).Post(\"/a\", on); }",
                 "Req in", id="chained"),
    pytest.param("static httplib::Server g_http;\nvoid on(Req in) {}\nvoid f() { g_http.Get(\"/a\", on); }", "Req in", id="global"),
    pytest.param("struct Api { std::unique_ptr<httplib::Server> svr_;\n  void f() { this->svr_->Get(\"/a\", [](Req in) {}); } };",
                 "Req in", id="member"),
    pytest.param("void f() { uWS::App().get(\"/a\", [](auto* res, uWS::HttpRequest* in) {}); }",
                 "uWS::HttpRequest* in", id="temporary"),
    pytest.param("void f(Holder& h) { h.http().Get(\"/a\", [](const httplib::Request& in, httplib::Response& res) {}); }",
                 "const httplib::Request& in", id="handler-signature"),
])
def test_real_http_servers_are_remote_entry_points(source: str, expected: str) -> None:
    assert _remote_entries(source) == [expected]


def test_cpp_udp_recvfrom_one_and_two_hop_helpers_to_strcpy_and_exec() -> None:
    cpp_udp = """\
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

void ensure_session(const char* user) {
    char session_name[32];
    strcpy(session_name, user);
}

void handle_pkt(const char* pkt, size_t len) {
    char local_copy[48];
    strcpy(local_copy, pkt);
    ensure_session(pkt);
    execl("/bin/sh", "sh", "-c", pkt, nullptr);
}

void udp_dispatch(int sock) {
    char buf[1024];
    ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, nullptr, nullptr);
    if (n > 0) {
        handle_pkt(buf, static_cast<size_t>(n));
    }
}
"""
    res = extract_file_model_facts(path="net/udp_server.cpp", source=cpp_udp)
    _assert_all_facts_schema_valid(res.facts)

    entries = [f for f in res.facts if f.family is Family.ENTRY_POINT]
    sinks = [f for f in res.facts if f.family is Family.SINK_SITE]
    paths = [f for f in res.facts if f.family is Family.DATAFLOW_PATH]

    assert len(entries) == 1
    assert entries[0].payload["result"]["source_class"] == SourceClass.REMOTE.value
    assert "recvfrom" in entries[0].name

    by_api = {(s.payload["result"]["api"]["display"], s.payload["result"]["sink_class"]) for s in sinks}
    assert ("strcpy", SinkClass.MEMORY_WRITE.value) in by_api
    assert ("execl", SinkClass.COMMAND_EXECUTION.value) in by_api
    assert len([s for s in sinks if s.payload["result"]["api"]["display"] == "strcpy"]) == 2

    depths = sorted(p.payload["result"]["call_depth"] for p in paths)
    # 1-hop handle_pkt(strcpy + execl) and 2-hop handle_pkt -> ensure_session(strcpy)
    assert depths == [1, 1, 2]
    flows_to = {(r.source_id, r.target_id) for r in res.relations if r.kind is RelationKind.FLOWS_TO}
    assert len(flows_to) == 3


def test_cpp_weak_digest_prng_mac_timing_curl_and_narrowing_mul_sinks() -> None:
    cpp_crypto = """\
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <random>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <curl/curl.h>

void crypto_and_alloc(uint32_t count, uint32_t stride, const char* computed_mac, const char* expected_mac, const char* url) {
    const EVP_MD* md = EVP_md5();
    unsigned char digest_out[20];
    SHA1(reinterpret_cast<const unsigned char*>(url), 4, digest_out);
    srand(1234);
    int token = rand();
    std::mt19937 rng;
    if (memcmp(computed_mac, expected_mac, 16) == 0) {
        uint32_t bytes = count * stride;
        void* block = malloc(bytes);
        (void)block;
    }
    if (CRYPTO_memcmp(computed_mac, expected_mac, 16) == 0) {
        (void)md;
        (void)token;
    }
    CURL* curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_perform(curl);
}
"""
    res = extract_file_model_facts(path="crypto/legacy.cpp", source=cpp_crypto)
    _assert_all_facts_schema_valid(res.facts)

    sinks = [f for f in res.facts if f.family is Family.SINK_SITE]
    apis_and_classes = {
        (s.payload["result"]["api"]["display"], s.payload["result"]["sink_class"])
        for s in sinks
    }
    assert ("EVP_md5", SinkClass.CRYPTO_MISUSE.value) in apis_and_classes
    assert ("SHA1", SinkClass.CRYPTO_MISUSE.value) in apis_and_classes
    assert ("srand", SinkClass.CRYPTO_MISUSE.value) in apis_and_classes
    assert ("rand", SinkClass.CRYPTO_MISUSE.value) in apis_and_classes
    assert ("mt19937", SinkClass.CRYPTO_MISUSE.value) in apis_and_classes
    assert ("memcmp", SinkClass.CRYPTO_MISUSE.value) in apis_and_classes
    assert all(api != "CRYPTO_memcmp" for api, _ in apis_and_classes)
    assert ("operator*", SinkClass.INTEGER_CONVERSION.value) in apis_and_classes
    assert ("malloc", SinkClass.ALLOCATION_SIZE.value) in apis_and_classes
    assert ("curl_easy_setopt", SinkClass.SERVER_SIDE_REQUEST.value) in apis_and_classes
    assert ("curl_easy_perform", SinkClass.SERVER_SIDE_REQUEST.value) in apis_and_classes

    # Also verify Alternate CPG syntactic classifier parity
    assert classify_syntactic_sink("EVP_md5", "cpp") == "crypto_misuse"
    assert classify_syntactic_sink("rand", "cpp") == "crypto_misuse"
    assert classify_syntactic_sink("httplib::Client::Get", "cpp") == "ssrf"
    assert classify_syntactic_sink("curl_easy_setopt", "cpp") == "ssrf"
    assert classify_syntactic_sink("execv", "cpp") == "command_injection"
    assert is_syntactic_entrypoint("do_POST", "ApiHandler.do_POST", "server.py") is True


def test_python_base_http_request_handler_do_post_sql_ssrf_and_crypto() -> None:
    py_src = """\
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import hashlib
import hmac
import httpx
import requests
import urllib.request


def run_outbound(target_url: str) -> None:
    urllib.request.urlopen(target_url)
    requests.post(target_url, data=b"x")
    httpx.get(target_url)


class ApiHandler(BaseHTTPRequestHandler):
    def _query_db(self, body: str) -> None:
        cursor.execute(f"SELECT * FROM records WHERE payload = '{body}'")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        cursor.execute(f"SELECT * FROM items WHERE id = '{body}'")
        self._query_db(body)
        run_outbound(body)
        conn = HTTPConnection("127.0.0.1", 8080)
        conn.request("GET", self.path)
        sig = hmac.new(b"secret", body.encode("utf-8"), hashlib.sha1).hexdigest()
        if sig == self.headers["X-Signature"]:
            pass
"""
    res = extract_file_model_facts(path="app/http_handler.py", source=py_src)
    _assert_all_facts_schema_valid(res.facts)

    entries = [f for f in res.facts if f.family is Family.ENTRY_POINT]
    sinks = [f for f in res.facts if f.family is Family.SINK_SITE]
    paths = [f for f in res.facts if f.family is Family.DATAFLOW_PATH]

    assert len(entries) >= 3
    assert all(e.payload["result"]["source_class"] == SourceClass.REMOTE.value for e in entries)
    entry_displays = {e.payload["result"]["api_or_parameter"]["display"] for e in entries}
    assert any("self.rfile.read" in d for d in entry_displays)
    assert any("self.headers" in d for d in entry_displays)
    assert any("self.path" in d for d in entry_displays)

    sink_apis = {
        (s.payload["result"]["api"]["display"], s.payload["result"]["sink_class"])
        for s in sinks
    }
    assert ("cursor.execute", SinkClass.SQL_QUERY.value) in sink_apis
    assert ("urllib.request.urlopen", SinkClass.SERVER_SIDE_REQUEST.value) in sink_apis
    assert ("requests.post", SinkClass.SERVER_SIDE_REQUEST.value) in sink_apis
    assert ("httpx.get", SinkClass.SERVER_SIDE_REQUEST.value) in sink_apis
    assert ("HTTPConnection.request", SinkClass.SERVER_SIDE_REQUEST.value) in sink_apis
    assert ("hmac.new", SinkClass.CRYPTO_MISUSE.value) in sink_apis
    assert ("operator==", SinkClass.CRYPTO_MISUSE.value) in sink_apis

    # Direct do_POST -> cursor.execute AND 1-hop helper do_POST -> _query_db -> cursor.execute
    sql_paths = [p for p in paths if p.payload["result"]["sink"]["sink_class"] == SinkClass.SQL_QUERY.value]
    assert {p.payload["result"]["call_depth"] for p in sql_paths} >= {0, 1}
    ssrf_paths = [p for p in paths if p.payload["result"]["sink"]["sink_class"] == SinkClass.SERVER_SIDE_REQUEST.value]
    assert {p.payload["result"]["call_depth"] for p in ssrf_paths} >= {0, 1}

    contains_targets = {r.target_id for r in res.relations if r.kind is RelationKind.CONTAINS}
    assert {e.identity.value for e in entries} <= contains_targets
    assert {s.identity.value for s in sinks} <= contains_targets
    flows_to = {(r.source_id, r.target_id) for r in res.relations if r.kind is RelationKind.FLOWS_TO}
    assert len(flows_to) >= 6


def _write_zero_row_export_dir(export_dir: Path, language: str) -> dict[str, Any]:
    export_dir.mkdir(parents=True, exist_ok=True)
    cols_map = export_columns(language)
    export_entries = []
    for query_id in sorted(cols_map):
        doc = {
            "schema": "appsec-review/codeql-graph-export/1",
            "query_id": query_id,
            "columns": list(cols_map[query_id]),
            "rows": [],
            "row_count": 0,
            "truncated": False,
            "bqrs_sha256": hashlib.sha256(f"{language}:{query_id}".encode("utf-8")).hexdigest(),
        }
        qpath = export_dir / f"{query_id}.json"
        atomic_json(qpath, doc)
        export_entries.append(
            {
                "query_id": query_id,
                "query_file": f"{query_id}.ql",
                "path": f"{query_id}.json",
                "sha256": file_sha256(qpath),
                "bytes": qpath.stat().st_size,
                "bqrs_sha256": doc["bqrs_sha256"],
                "row_count": 0,
                "exported_rows": 0,
                "truncated": False,
            }
        )
    pack = {
        "query_id": f"graph-export-{language}",
        "query_pack": f"appsec-review/graph-export-{language}",
        "query_pack_version": "1.0.0",
        "tree_sha256": hashlib.sha256(f"pack:{language}".encode("utf-8")).hexdigest(),
        "columns_sha256": hashlib.sha256(canonical_json(dict(cols_map))).hexdigest(),
        "file_count": len(export_entries),
    }
    manifest_doc = {
        "schema": "appsec-review/codeql-graph-export-manifest/1",
        "export_schema": "appsec-review/codeql-graph-export/1",
        "language": language,
        "pack": pack,
        "scope": {"mode": "whole_program", "depth": 0, "seed_count": 0},
        "row_limit": 200000,
        "max_bytes": 268435456,
        "exports": export_entries,
    }
    atomic_json(export_dir / "export-manifest.json", manifest_doc)
    return manifest_doc


def test_end_to_end_job_populates_graph_and_cpg_when_codeql_exports_zero_rows(tmp_path: Path) -> None:
    staged = stage_run(tmp_path, with_priority=False)
    run_root = staged.run_root
    target = staged.target

    cpp_rel = "cpp_svc/server.cpp"
    py_rel = "py_svc/handler.py"
    (target / "cpp_svc").mkdir(parents=True, exist_ok=True)
    (target / "py_svc").mkdir(parents=True, exist_ok=True)
    (target / cpp_rel).write_text(
        "#include <cstring>\n"
        "#include <cstdlib>\n"
        "#include <string>\n"
        "#include <sys/socket.h>\n"
        "#include <openssl/evp.h>\n"
        "void parse_save(const std::string& body) {\n"
        "    char dst[64];\n"
        "    memcpy(dst, body.data(), body.size());\n"
        "    httplib::Client cli(\"http://upstream:8080\");\n"
        "    cli.Get(body.c_str());\n"
        "}\n"
        "void handle_pkt(const char* pkt) {\n"
        "    char out[32];\n"
        "    strcpy(out, pkt);\n"
        "}\n"
        "void run_service(httplib::Server& svr, int sock) {\n"
        "    const EVP_MD* md = EVP_md5();\n"
        "    int r = rand();\n"
        "    (void)md; (void)r;\n"
        "    svr.Post(\"/api/save\", [&](const Request& req, Response& res) {\n"
        "        parse_save(req.body);\n"
        "    });\n"
        "    char buf[256];\n"
        "    if (recvfrom(sock, buf, sizeof(buf), 0, nullptr, nullptr) > 0) {\n"
        "        handle_pkt(buf);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (target / py_rel).write_text(
        "from http.server import BaseHTTPRequestHandler\n"
        "class SvcHandler(BaseHTTPRequestHandler):\n"
        "    def do_POST(self):\n"
        "        n = int(self.headers.get('Content-Length', '0'))\n"
        "        body = self.rfile.read(n).decode('utf-8')\n"
        "        cursor.execute(f\"SELECT * FROM items WHERE name = '{body}'\")\n",
        encoding="utf-8",
    )

    cpp_scope = "codeql-b3-cpp-zero"
    py_scope = "codeql-b3-py-zero"
    cql_attempt = run_root / "jobs" / CODEQL / "default" / "attempt_0001"
    unseal_tree(run_root / "jobs" / CODEQL)

    def _ref(p: Path) -> dict[str, Any]:
        return {"path": p.relative_to(run_root).as_posix(), "sha256": file_sha256(p), "size_bytes": p.stat().st_size}

    plan_scopes = [
        {
            "scope_id": cpp_scope,
            "language": "cpp",
            "root": "cpp_svc",
            "build_unit_id": "bu-cpp-b3",
            "files": [{"path": cpp_rel, "sha256": file_sha256(target / cpp_rel), "size_bytes": (target / cpp_rel).stat().st_size}],
        },
        {
            "scope_id": py_scope,
            "language": "python",
            "root": "py_svc",
            "build_unit_id": "bu-py-b3",
            "files": [{"path": py_rel, "sha256": file_sha256(target / py_rel), "size_bytes": (target / py_rel).stat().st_size}],
        },
    ]
    summary_dir = cql_attempt / "out" / "codeql_plan_and_summary"
    plan_path = summary_dir / "plan.json"
    atomic_json(plan_path, {"schema": "appsec-review/codeql-plan/1", "source_fingerprint": SNAPSHOT, "scopes": plan_scopes})

    export_records = []
    for sc in plan_scopes:
        exp_dir = staged.export_dir(sc["scope_id"])
        man = _write_zero_row_export_dir(exp_dir, sc["language"])
        export_records.append(
            {
                "scope_id": sc["scope_id"],
                "language": sc["language"],
                "root": sc["root"],
                "build_unit_id": sc["build_unit_id"],
                "database_identity": hashlib.sha256(sc["scope_id"].encode("utf-8")).hexdigest(),
                "export_identity": "e" * 64,
                "export_reused": False,
                "export_status": "SUCCEEDED",
                "export_pack": man["pack"],
                "export_manifest": _ref(exp_dir / "export-manifest.json"),
                "export_files": [{"query_id": it["query_id"], **_ref(exp_dir / it["path"])} for it in man["exports"]],
                "export_count": len(man["exports"]),
                "truncated_queries": [],
                "gaps": [],
            }
        )
    idx_doc = {"schema": "appsec-review/codeql-graph-exports/1", "settings": {}, "exports": export_records}
    idx_path = summary_dir / "graph-exports.json"
    atomic_json(idx_path, idx_doc)
    atomic_json(cql_attempt / "out" / "codeql_graph_export" / "graph-exports.json", idx_doc)
    atomic_json(
        cql_attempt / "result.json",
        {
            "schema": "appsec-review/unit-execution/2",
            "status": "SUCCEEDED",
            "outputs": {
                "plan.inventory": {"plan": _ref(plan_path)},
                "execution.scopes": {"graph_export_artifact": _ref(idx_path)},
            },
        },
    )

    # Remove staged synthetic observations/clangd from accepted manifest so only source catalog remains
    acc_doc = json.loads((run_root / "data" / "indices" / "accepted.json").read_text(encoding="utf-8"))
    man_path = run_root / acc_doc["manifest_path"]
    from appsec_review.retrieval import write_manifest

    write_manifest(man_path, run_id=staged.run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=[])
    acc_doc["manifest_sha256"] = file_sha256(man_path)
    atomic_json(run_root / "data" / "indices" / "accepted.json", acc_doc)

    attempt_id = "attempt_0001"
    attempt_root = run_root / "jobs" / JOB_ID / "default" / attempt_id
    attempt_root.mkdir(parents=True, exist_ok=True)
    metadata_root = run_root / "metadata"
    metadata_root.mkdir(parents=True, exist_ok=True)
    ctx = JobContext(
        run_id=staged.run_id,
        attempt_id=attempt_id,
        trigger="unit_test",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=metadata_root,
        orchestration=MappingProxyType({"driver": "unit"}),
        config=staged.config.job(JOB_ID),
        events=EventLog(metadata_root / f"{attempt_id}.events.jsonl"),
        target_root=target,
        source_fingerprint=SNAPSHOT,
        review_policy=staged.config.review_policy,
        resolved_config_sha256=staged.config.resolved_sha256,
        produces=PRODUCES,
        consumes=CONSUMES,
    )
    job = build_job()
    for validator in job.input_validators:
        validator(ctx, None)
    outcome = dict(job.handler(ctx))
    ctx.close_gap_streams()
    assert outcome["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}

    # Bind handoff & query via RetrievalCore.query_code_graph!
    GapStreamWriter(attempt_root / "gaps.jsonl", job_id=JOB_ID).close()
    atomic_json(attempt_root / "result.json", outcome)
    st_payload = write_instance_status(
        attempt_root,
        run_id=staged.run_id,
        job_id=JOB_ID,
        instance="default",
        attempt_id=attempt_id,
        terminal_status=str(outcome["status"]),
        source_fingerprint=SNAPSHOT,
        job_config_sha256="0" * 64,
        resolved_config_sha256=staged.config.resolved_sha256,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:01Z",
        duration_ms=50,
    )
    atomic_json(attempt_root / "status.json", {**st_payload, "state": "completed"})
    flip_current_symlink(run_root / "jobs" / JOB_ID / "default", attempt_id)

    pub = outcome["outputs"]["acceptance.publish_handoff"]
    acc_ho = accepted_handoff(run_root, JOB_ID)
    assert acc_ho is not None
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": staged.run_id,
            "target_snapshot": SNAPSHOT,
            "handoff_path": acc_ho.path,
            "handoff_sha256": acc_ho.sha256,
            "manifest_path": pub["index_manifest"]["path"],
            "manifest_sha256": pub["index_manifest"]["sha256"],
        },
    )

    assert pub["counts"]["paths_eligible"] >= 4
    assert pub["counts"]["entrypoints_linked"] >= 3
    assert pub["counts"]["reachable_sink_paths_precomputed"] >= 3

    pub_man, _ = load_verified_manifest(
        run_root, run_root / pub["index_manifest"]["path"], pub["index_manifest"]["sha256"]
    )
    graph_shards = [s for s in pub_man["indexes"] if s["name"] == "graph" and "family" in s["producer"]]
    g_set = ShardSet(run_root, graph_shards)
    syms = {
        (row["location"]["path"], row["name"]): row["identity"]
        for row in g_set.entities(graph_shards, kinds=(EntityKind.SYMBOL.value,))
        if row.get("location")
    }

    core = RetrievalCore(staged.runs, staged.run_id)
    py_sinks = core.query_code_graph(mode="sinks", subject=syms[(py_rel, "do_POST")])["results"]
    assert any(r["payload"]["result"]["sink_class"] == SinkClass.SQL_QUERY.value for r in py_sinks)
    py_paths = core.query_code_graph(mode="paths", subject=py_sinks[0]["identity"])["results"]
    assert len(py_paths) >= 1

    cpp_sinks = core.query_code_graph(mode="sinks", subject=syms[(cpp_rel, "parse_save")])["results"]
    assert {r["payload"]["result"]["sink_class"] for r in cpp_sinks} == {
        SinkClass.MEMORY_WRITE.value,
        SinkClass.SERVER_SIDE_REQUEST.value,
    }
    for sink_row in cpp_sinks:
        assert core.query_code_graph(mode="paths", subject=sink_row["identity"])["results"]


@pytest.mark.parametrize("with_plain", [False, True], ids=["alone", "beside-utf-8"])
def test_a_utf_16_file_gets_no_syntactic_facts_but_a_named_gap(with_plain) -> None:
    from appsec_review.graph.crosscheck import SourceFile
    from appsec_review.jobs.job_code_graph_index import supplement_scope_graph_facts

    text = "#include <cstring>\nvoid copy(char* out, const char* in) {\n    memcpy(out, in, 8);\n}\n"
    sources = {"svc/wide.cpp": SourceFile.from_bytes(text.encode("utf-16"))}
    if with_plain:
        sources["svc/plain.cpp"] = SourceFile.from_bytes(text.encode())
    result = supplement_scope_graph_facts(
        facts=(), symbols=(), relations=(), sources=sources,
        scope={"scope_id": "s1", "language": "cpp", "build_unit_id": "bu-1", "component_id": None},
        target_snapshot=SNAPSHOT)
    assert {fact.location.path for fact in result.facts} == ({"svc/plain.cpp"} if with_plain else set())
    assert [gap for gap in result.summary["gaps"] if gap.startswith("syntactic_models:")] == [
        "syntactic_models: svc/wide.cpp: utf_16_source_not_parsed"]


def test_drogon_asio_receive_from_sslclient_and_codeql_sink_reuse() -> None:
    from appsec_review.graph.crosscheck import SourceFile
    from appsec_review.jobs.job_code_graph_index import supplement_scope_graph_facts

    cpp_src = """\
#include <cstring>
#include <string>

void forward_payload(const std::string& payload) {
    char local[64];
    memcpy(local, payload.data(), payload.size());
    httplib::SSLClient ssl_cli("internal.corp", 443);
    ssl_cli.Post("/ingest", payload, "application/json");
}

void setup_drogon_and_asio(boost::asio::ip::udp::socket& sock) {
    drogon::app().registerHandler("/drogon", [&](const drogon::HttpRequestPtr& req) {
        forward_payload(req->body());
    });
    char pkt[256];
    sock.receive_from(boost::asio::buffer(pkt, sizeof(pkt)), sender_ep);
    forward_payload(pkt);
}
"""
    source = SourceFile.from_bytes(cpp_src.encode("utf-8"))
    scope = {"scope_id": "cpp-reuse-s1", "language": "cpp", "build_unit_id": "bu-1", "component_id": None}
    first = supplement_scope_graph_facts(
        facts=(),
        symbols=(),
        relations=(),
        sources={"svc/bridge.cpp": source},
        scope=scope,
        target_snapshot=SNAPSHOT,
    )
    _assert_all_facts_schema_valid(first.facts)
    existing_memcpy = next(
        f for f in first.facts if f.family is Family.SINK_SITE and f.payload["result"]["sink_class"] == SinkClass.MEMORY_WRITE.value
    )
    ssl_sinks = [
        f for f in first.facts if f.family is Family.SINK_SITE and f.payload["result"]["sink_class"] == SinkClass.SERVER_SIDE_REQUEST.value
    ]
    assert len(ssl_sinks) == 1

    # Re-run when CodeQL already exported the `memcpy` sink_site -> must reuse existing_memcpy without duplicating it!
    second = supplement_scope_graph_facts(
        facts=(existing_memcpy,),
        symbols=(),
        relations=(),
        sources={"svc/bridge.cpp": source},
        scope=scope,
        target_snapshot=SNAPSHOT,
    )
    _assert_all_facts_schema_valid(second.facts)
    mem_sinks_after = [
        f for f in second.facts if f.family is Family.SINK_SITE and f.payload["result"]["sink_class"] == SinkClass.MEMORY_WRITE.value
    ]
    assert len(mem_sinks_after) == 1
    assert mem_sinks_after[0].identity == existing_memcpy.identity
    paths_to_memcpy = [
        f for f in second.facts
        if f.family is Family.DATAFLOW_PATH and f.payload["result"]["sink"]["sink_site"] == existing_memcpy.identity.value
    ]
    # Connected from BOTH drogon::registerHandler AND sock.receive_from!
    assert len(paths_to_memcpy) == 2
