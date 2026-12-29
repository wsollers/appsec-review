"""Focused unit regressions for OWASP WireCodec ground-truth eligibility and hybrid direct flow."""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256 as hash_bytes
from pathlib import Path
from types import SimpleNamespace

from appsec_review.config import load_config
from appsec_review.config.owasp import AssessmentMode, OwaspSettings, ReviewFlow
from appsec_review.inference.request import ReviewModelRequest
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench import evidence as wb_evidence
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA, accept_obligations, validate_final
from appsec_review.owasp_workbench.batching import assemble
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile

ROOT = Path(__file__).resolve().parents[3]


def _make_boundary(monkeypatch, tmp_path: Path, sources: dict[str, str], *, languages: dict[str, str] | None = None):
    snapshot, run_id = "target-sha256:" + ("1" * 64), "unit-run"
    component = Component("api", ".", "component")
    rows, entities, files = [], {}, []
    data = {path: text.encode("utf-8") for path, text in sources.items()}
    for path, raw in data.items():
        sha = hash_bytes(raw).hexdigest()
        lang = (languages or {}).get(path, "Python")
        identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": path, "sha": sha}).value
        location = {
            "path": path,
            "file_sha256": sha,
            "start_byte": 0,
            "end_byte": len(raw),
            "start_line": 1,
            "end_line": len(raw.splitlines()),
            "producer_location": {},
        }
        row = {
            "identity": identity,
            "kind": "source_file",
            "index": "source",
            "shard_id": "default",
            "payload": {"language": lang},
            "location": location,
        }
        rows.append(row)
        entities[identity] = row
        files.append(SourceFile(path, identity, lang))

    entities["component"] = {
        "identity": "component",
        "kind": "component",
        "index": "components",
        "shard_id": "default",
        "payload": {"root": ".", "component_id": "api"},
        "location": None,
    }
    rows.append(entities["component"])
    shards = tuple(
        {"name": name, "shard_id": "default", "sha256": "2" * 64, "producer": {"job": "job_target_catalog"}}
        for name in ("source", "analysis", "components")
    )

    def indexed(req_shards, *, kinds=(), limit=1000):
        allowed = {(item["name"], str(item.get("shard_id", "default"))) for item in req_shards}
        selected = [
            row
            for row in rows
            if (row["index"], str(row.get("shard_id", "default"))) in allowed
            and (not kinds or row["kind"] in kinds)
        ]
        selected.sort(key=lambda r: (r["index"], str(r.get("shard_id", "default")), r["identity"]))
        return iter(selected[:limit])

    scope = SimpleNamespace(
        run_id=run_id,
        run_root=tmp_path,
        manifest_sha256="3" * 64,
        target_snapshot=snapshot,
        components=(component,),
        build_units=(),
        shards=shards,
        source_files=tuple(files),
        store=SimpleNamespace(entities=indexed),
        verify=lambda: None,
        manifest_path=tmp_path / "manifest.json",
    )
    core = SimpleNamespace(
        run_id=run_id,
        run_root=tmp_path,
        target_root=tmp_path / "target",
        manifest_sha256=scope.manifest_sha256,
        manifest={"target_snapshot": snapshot},
    )
    resolver = wb_evidence.EvidenceResolver(core, scope)

    def _get_entity(identity: str):
        if identity not in entities:
            raise ValueError("outside accepted original records")
        return deepcopy(entities[identity])

    def _read_bytes(root, target, *, target_snapshot, path, sha256: str, native, limit):
        assert root == core.run_root and target == core.target_root and target_snapshot == snapshot
        raw = data[path]
        if hash_bytes(raw).hexdigest() != sha256:
            raise ValueError("target source changed after indexing")
        return raw

    monkeypatch.setattr(resolver, "_entity", _get_entity)
    monkeypatch.setattr(wb_evidence, "read_source_bytes", _read_bytes)
    return SimpleNamespace(resolver=resolver, files=files, scope=scope)


def _build_review_request(packages: list[dict], *, transcript: tuple[dict, ...] = ()) -> ReviewModelRequest:
    view = assemble(packages)
    expected = {
        pkg["row_id"]: [ob["obligation_id"] for ob in pkg["proof_obligations"] if ob.get("supported")]
        for pkg in packages
    }
    task_input = {
        "mode": "assessment",
        **view,
        "contract": {
            "schema": TURN_SCHEMA,
            "expected_supported_obligations": expected,
            "citation": "Copy a complete typed reference from accepted evidence.",
            "final": {"schema": TURN_SCHEMA},
            "retrieve": {"schema": TURN_SCHEMA},
        },
    }
    return ReviewModelRequest(
        schema=TURN_SCHEMA,
        role="control_assessor",
        persona="api_web",
        stack_profile="owasp",
        guidance_bundle_sha256="0" * 64,
        guidance_text="Assess OWASP proof obligations.",
        task_input=task_input,
        transcript=transcript,
        provider="copilot-sdk",
        model="gemini-4-carbon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
    )


def test_copilot_prod_hybrid_resolves_owasp_direct_review_flow() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    owasp_job = config.job("job_owasp_control_assessment")
    assert owasp_job.settings["review_flow"] == "direct"
    assert isinstance(owasp_job.typed_settings, OwaspSettings)
    assert owasp_job.typed_settings.review_flow is ReviewFlow.DIRECT


def test_owasp_wirecodec_splits_decisive_context_sibling_and_roundtrips_cleanly(monkeypatch, tmp_path) -> None:
    sql_source = (
        "def lookup(cursor, raw_id):\n"
        "    api_secret = 'sk_live_1234567890abcdef'\n"
        "    return cursor.execute('SELECT id FROM users WHERE id = ' + raw_id)\n"
        "\n"
        "def safe_lookup(cursor, user_id):\n"
        "    return cursor.execute('SELECT id FROM users WHERE id = ?', (user_id,))\n"
        "\n"
        "def sibling_query(cursor, acct_id):\n"
        "    return cursor.execute('SELECT name FROM accounts WHERE id = ?', (acct_id,))\n"
    )
    clean_sql_source = (
        "def unsafe_find(cursor, q):\n"
        "    return cursor.execute('SELECT id FROM items WHERE tag = ' + q)\n"
    )
    settings = OwaspSettings(True, AssessmentMode.ASSESSMENT, "reviewer", 60, 120, 8, 10, 8, 8, review_flow=ReviewFlow.DIRECT)
    boundary = _make_boundary(monkeypatch, tmp_path, {"queries.py": clean_sql_source, "multi.py": sql_source})

    ev_items, _ = wb_evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)
    e1_complete = next(item for item in ev_items if item["reference"]["locator"]["path"] == "queries.py")
    ev_by_func = {
        (item.get("source_subject") or {}).get("name"): item
        for item in ev_items
        if item["reference"]["locator"]["path"] == "multi.py"
    }
    q_file = next(f for f in boundary.files if f.path == "queries.py")
    e2_clipped_raw = boundary.resolver.materialize(
        q_file.identity,
        component_id="api",
        locator={**e1_complete["reference"]["locator"], "lines": [2, 2]},
    )
    e2_clipped_redacted = {**e2_clipped_raw, "redaction": {"rule": "test", "applied": True}}
    e3_sibling = ev_by_func["sibling_query"]
    e_o2_full = ev_by_func["safe_lookup"]
    m_file = next(f for f in boundary.files if f.path == "multi.py")
    e4_o2_clipped = boundary.resolver.materialize(
        m_file.identity,
        component_id="api",
        locator={**e_o2_full["reference"]["locator"], "lines": [6, 6]},
    )

    sql_rule = PROCEDURES[0]
    control = {"family": sql_rule.family, "version": sql_rule.version, "id": sql_rule.control, "text": sql_rule.control_text}
    row_meta = {
        "row_id": "f" * 64,
        "control_identity": f"{sql_rule.family}:{sql_rule.version}:{sql_rule.control}",
        "component_id": "api",
        "run_id": boundary.scope.run_id,
        "target_id": boundary.scope.target_snapshot,
        "evidence_mode": "static_source",
    }
    all_obs = instantiate(control, row_meta, [e1_complete, e_o2_full, e3_sibling], max_subjects=8)
    supported_obs = [ob for ob in all_obs if ob.get("supported")]
    q_ob = next(ob for ob in supported_obs if ob["subject"]["locator"]["path"] == "queries.py")
    ob1 = {
        **q_ob,
        "evidence_ids": [e1_complete["evidence_id"], e2_clipped_redacted["evidence_id"]],
    }
    multi_obs = sorted(
        [ob for ob in supported_obs if ob["subject"]["locator"]["path"] == "multi.py"],
        key=lambda ob: ob["subject"]["locator"]["lines"][0],
    )
    ob2_clipped_only = {**multi_obs[0], "evidence_ids": [e4_o2_clipped["evidence_id"]]}
    ob3_sibling = multi_obs[1]

    package = {
        "row_id": row_meta["row_id"],
        "package_id": "pkg-sql",
        "control": control,
        "component": {"component_id": "api", "roles": ["service"]},
        "proof_obligations": [ob1, ob2_clipped_only, ob3_sibling],
        "evidence_references": [e1_complete, e2_clipped_redacted, e3_sibling, e4_o2_clipped],
        "expansion_identities": [
            e1_complete["reference"]["source_identity"],
            e3_sibling["reference"]["source_identity"],
        ],
    }

    req = _build_review_request([package])
    wire_req, codec = encode_request_for_wire(req)
    w_ti = wire_req.task_input

    assert w_ti["evidence"]["E1"]["complete"] is True
    assert w_ti["evidence"]["E1"]["decisive_allowed"] is True
    assert w_ti["evidence"]["E2"]["complete"] is False
    assert w_ti["evidence"]["E2"]["completeness"] == "clipped"
    assert w_ti["evidence"]["E2"]["redacted"] is True
    assert w_ti["evidence"]["E2"]["decisive_allowed"] is False
    assert w_ti["evidence"]["E3"]["complete"] is True
    assert w_ti["evidence"]["E3"]["decisive_allowed"] is True
    assert w_ti["evidence"]["E4"]["complete"] is False
    assert w_ti["evidence"]["E4"]["decisive_allowed"] is False

    r1 = w_ti["packages"][0]
    assert r1["required_obligation_ids"] == ["O1", "O2", "O3"]
    assert "required_obligation_ids" in w_ti["wire_protocol_note"]
    assert "<= 300" in w_ti["wire_protocol_note"]

    w_o1, w_o2, w_o3 = r1["proof_obligations"]
    assert w_o1["decisive_evidence_ids"] == ["E1"]
    assert w_o1["context_only_evidence_ids"] == ["E2"]
    assert "E3" not in w_o1["decisive_evidence_ids"]
    assert "allowed_outcomes" not in w_o1

    assert w_o2["decisive_evidence_ids"] == []
    assert w_o2["context_only_evidence_ids"] == ["E4"]
    assert w_o2["allowed_outcomes"] == ["cannot_verify"]

    assert w_o3["decisive_evidence_ids"] == ["E3"]
    assert "allowed_outcomes" not in w_o3

    compact_reply = {
        "schema": TURN_SCHEMA,
        "action": "final",
        "results": [{
            "row_id": "R1",
            "obligations": [
                {
                    "obligation_id": "O1",
                    "outcome": "not_satisfied",
                    "rationale": "Concatenates untrusted q directly into SQL query string without parameterization.",
                    "supporting": [],
                    "contradictory": ["E1"],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [{"mechanism": "SQL injection via q concatenation.", "severity": "high", "ship_blocking": True}],
                    "limitations": [],
                },
                {
                    "obligation_id": "O2",
                    "outcome": "cannot_verify",
                    "rationale": "Supplied excerpt E4 is clipped to a single statement and cannot establish full control flow.",
                    "supporting": [],
                    "contradictory": [],
                    "assumptions": [],
                    "evidence_requests": ["Retrieve complete safe_lookup function definition."],
                    "hypotheses": [],
                    "limitations": [],
                },
                {
                    "obligation_id": "O3",
                    "outcome": "satisfied",
                    "rationale": "Uses parameterized placeholder binding for acct_id at the driver call site.",
                    "supporting": ["E3"],
                    "contradictory": [],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [],
                    "limitations": [],
                },
            ],
        }],
    }

    reconstituted = codec.reconstitute(compact_reply)
    validate_final(reconstituted, [package], settings)
    accepted = accept_obligations(package, reconstituted["results"][0], boundary.resolver)
    assert [item["outcome"] for item in accepted] == ["not_satisfied", "cannot_verify", "satisfied"]
    for item in accepted:
        assert all(chk.get("reason") is None for chk in item["citation_checks"])
        assert not any("ValueError" in gap for gap in item["gaps"])


def test_owasp_wirecodec_enforces_external_authz_module_rule_and_cpp_prerequisites(monkeypatch, tmp_path) -> None:
    auth_route = "@app.get('/records')\ndef records():\n    return service.records()\n"
    padded_auth = "# external policy\n" * 200 + auth_route
    copy_c = "void copy(char *s) {\n char b[8]; strcpy(b, s);\n}\n"
    caller_c = "void serve(int fd) {\n char in[32]; recv(fd, in, sizeof(in), 0);\n copy(in);\n}\n"
    other_c = "void unrelated(int x) {\n char b[8]; strcpy(b, \"ok\");\n}\n"

    settings = OwaspSettings(True, AssessmentMode.ASSESSMENT, "reviewer", 60, 120, 8, 10, 8, 8, review_flow=ReviewFlow.DIRECT)
    boundary = _make_boundary(
        monkeypatch,
        tmp_path,
        {"routes.py": padded_auth, "short_routes.py": auth_route, "copy.c": copy_c, "caller.c": caller_c, "other.c": other_c},
        languages={"routes.py": "Python", "short_routes.py": "Python", "copy.c": "C", "caller.c": "C", "other.c": "C"},
    )
    ev_items, _ = wb_evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)
    by_path = {item["reference"]["locator"]["path"]: item for item in ev_items}
    files_by_path = {f.path: f for f in boundary.files}
    caller_ev = boundary.resolver.materialize(files_by_path["caller.c"].identity, component_id="api")

    auth_rule = PROCEDURES[2]  # ASVS V8.2.1 python_http_operation/1
    auth_ctrl = {"family": auth_rule.family, "version": auth_rule.version, "id": auth_rule.control, "text": auth_rule.control_text}

    row1_id = "1" * 64
    obs_func = instantiate(
        auth_ctrl,
        {"row_id": row1_id, "control_identity": "ASVS:5.0.0:V8.2.1", "component_id": "api",
         "run_id": boundary.scope.run_id, "target_id": boundary.scope.target_snapshot, "evidence_mode": "static_source"},
        [by_path["routes.py"]],
        max_subjects=8,
    )
    pkg_auth_func = {
        "row_id": row1_id, "package_id": "p1", "control": auth_ctrl,
        "component": {"component_id": "api"}, "proof_obligations": obs_func,
        "evidence_references": [by_path["routes.py"]], "expansion_identities": [],
    }

    row2_id = "2" * 64
    obs_mod = instantiate(
        auth_ctrl,
        {"row_id": row2_id, "control_identity": "ASVS:5.0.0:V8.2.1", "component_id": "api",
         "run_id": boundary.scope.run_id, "target_id": boundary.scope.target_snapshot, "evidence_mode": "static_source"},
        [by_path["short_routes.py"]],
        max_subjects=8,
    )
    pkg_auth_mod = {
        "row_id": row2_id, "package_id": "p2", "control": auth_ctrl,
        "component": {"component_id": "api"}, "proof_obligations": obs_mod,
        "evidence_references": [by_path["short_routes.py"]], "expansion_identities": [],
    }

    c_rule = next(r for r in PROCEDURES if r.control == "V1.4.1")
    c_ctrl = {"family": c_rule.family, "version": c_rule.version, "id": c_rule.control, "text": c_rule.control_text}
    row3_id = "3" * 64
    obs_c = instantiate(
        c_ctrl,
        {"row_id": row3_id, "control_identity": "ASVS:5.0.0:V1.4.1", "component_id": "api",
         "run_id": boundary.scope.run_id, "target_id": boundary.scope.target_snapshot, "evidence_mode": "static_source"},
        [by_path["copy.c"]],
        max_subjects=8,
    )
    pkg_c = {
        "row_id": row3_id, "package_id": "p3", "control": c_ctrl,
        "component": {"component_id": "api"}, "proof_obligations": obs_c,
        "evidence_references": [by_path["copy.c"], caller_ev, by_path["other.c"]],
        "expansion_identities": [
            by_path["copy.c"]["reference"]["source_identity"],
            caller_ev["reference"]["source_identity"],
            by_path["other.c"]["reference"]["source_identity"],
        ],
    }

    req = _build_review_request([pkg_auth_func, pkg_auth_mod, pkg_c])
    wire_req, codec = encode_request_for_wire(req)
    r1_wire, r2_wire, r3_wire = wire_req.task_input["packages"]

    # R1: function-scoped python_http_operation/1 cannot establish external authz policy
    o1_auth_fn = r1_wire["proof_obligations"][0]
    assert o1_auth_fn["procedure"] == "python_http_operation/1"
    assert o1_auth_fn["decisive_evidence_ids"] == []
    assert o1_auth_fn["context_only_evidence_ids"] == ["E1"]
    assert o1_auth_fn["allowed_outcomes"] == ["cannot_verify"]

    # R2: complete module-scoped python_http_operation/1 IS decisive
    o1_auth_mod = r2_wire["proof_obligations"][0]
    assert o1_auth_mod["decisive_evidence_ids"] == ["E2"]
    assert "allowed_outcomes" not in o1_auth_mod

    # R3: copy.c (E3) + caller.c (E4) are decisive, while unrelated other.c (E5) is excluded
    o1_c = r3_wire["proof_obligations"][0]
    assert o1_c["decisive_evidence_ids"] == ["E3", "E4"]
    assert o1_c["primary_evidence_ids"] == ["E3"]
    assert "E5" not in o1_c["decisive_evidence_ids"]

    reply = {
        "schema": TURN_SCHEMA,
        "action": "final",
        "results": [
            {
                "row_id": "R1",
                "obligations": [{
                    "obligation_id": "O1",
                    "outcome": "cannot_verify",
                    "rationale": "Function excerpt alone does not resolve external authorization middleware or policy.",
                    "supporting": [],
                    "contradictory": [],
                    "assumptions": [],
                    "evidence_requests": ["Resolve module-level middleware and permission policy."],
                    "hypotheses": [],
                    "limitations": [],
                }],
            },
            {
                "row_id": "R2",
                "obligations": [{
                    "obligation_id": "O1",
                    "outcome": "satisfied",
                    "rationale": "Complete module establishes service-layer enforcement for /records.",
                    "supporting": ["E2"],
                    "contradictory": [],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [],
                    "limitations": [],
                }],
            },
            {
                "row_id": "R3",
                "obligations": [{
                    "obligation_id": "O1",
                    "outcome": "not_satisfied",
                    "rationale": "serve reads 32 bytes from recv and passes unchecked buffer to strcpy into 8-byte stack array.",
                    "supporting": [],
                    "contradictory": ["E3", "E4"],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [{"mechanism": "Stack buffer overflow in copy via serve.", "severity": "high", "ship_blocking": True}],
                    "limitations": [],
                }],
            },
        ],
    }
    restored = codec.reconstitute(reply)
    validate_final(restored, [pkg_auth_func, pkg_auth_mod, pkg_c], settings)
    acc_r1 = accept_obligations(pkg_auth_func, restored["results"][0], boundary.resolver)
    acc_r2 = accept_obligations(pkg_auth_mod, restored["results"][1], boundary.resolver)
    acc_r3 = accept_obligations(pkg_c, restored["results"][2], boundary.resolver)
    assert acc_r1[0]["outcome"] == "cannot_verify"
    assert not any("ValueError" in gap for gap in acc_r1[0]["gaps"])
    assert acc_r2[0]["outcome"] == "satisfied"
    assert not acc_r2[0]["gaps"]
    assert acc_r3[0]["outcome"] == "not_satisfied"
    assert not acc_r3[0]["gaps"]
    assert all(chk.get("reason") is None for chk in acc_r3[0]["citation_checks"])



def test_owasp_wirecodec_transcript_retrieval_promotes_decisive_evidence_and_preserves_ambiguous_flag() -> None:
    canon_row = "a" * 64
    oid_1 = f"{canon_row}:obl_1"
    oid_2 = f"{canon_row}:obl_2"
    ref_omitted = {
        "schema": "appsec-review/owasp-evidence-reference/1",
        "component_id": "api",
        "source_identity": "asr:source_file:" + ("b" * 64),
        "locator": {"kind": "source", "path": "src/service.py", "lines": [1, 20], "file_sha256": "c" * 64, "source_custody": None},
    }
    ref_ambig = {
        "schema": "appsec-review/owasp-evidence-reference/1",
        "component_id": "api",
        "source_identity": "asr:source_file:" + ("d" * 64),
        "locator": {"kind": "source", "path": "src/ambig.py", "lines": [1, 10], "file_sha256": "e" * 64, "source_custody": None},
    }
    base_task_input = {
        "mode": "assessment",
        "evidence": {
            "ev_omitted": {
                "category": "source",
                "excerpt_omitted": True,
                "source_subject": {"complete": True, "kind": "function", "name": "run_query"},
                "subject_id": "subj_1",
                "reference": ref_omitted,
            },
            "ev_ambig": {
                "category": "source",
                "excerpt": "def check_pw(pw): return len(pw) >= 4\n",
                "source_subject": {"complete": True, "kind": "function", "name": "check_pw"},
                "limitations": ["accepted evidence source mapping is ambiguous"],
                "subject_id": "subj_2",
                "reference": ref_ambig,
            },
        },
        "packages": [{
            "row_id": canon_row,
            "component": {"component_id": "api"},
            "control": {"family": "ASVS", "version": "5.0.0", "id": "V1.2.4"},
            "evidence_ids": ["ev_omitted", "ev_ambig"],
            "expansion_identities": [ref_omitted["source_identity"]],
            "proof_obligations": [
                {
                    "obligation_id": oid_1,
                    "subject_id": "subj_1",
                    "supported": True,
                    "question": "Does run_query parameterize untrusted SQL inputs?",
                    "evidence_ids": ["ev_omitted"],
                },
                {
                    "obligation_id": oid_2,
                    "subject_id": "subj_2",
                    "supported": True,
                    "requirement": "Verify ambiguous evidence cannot establish decisive verdict.",
                    "evidence_ids": ["ev_ambig"],
                },
            ],
        }],
        "contract": {
            "schema": TURN_SCHEMA,
            "expected_supported_obligations": {canon_row: [oid_1, oid_2]},
            "final": {"schema": TURN_SCHEMA},
        },
    }

    # Turn 0: excerpt_omitted on E1 and ambiguous on E2 -> both obligations must be cannot_verify if finalized now
    req_t0 = ReviewModelRequest(
        schema=TURN_SCHEMA, role="control_assessor", persona="api_web", stack_profile="owasp",
        guidance_bundle_sha256="0" * 64, guidance_text="Assess.", task_input=base_task_input, transcript=(),
        provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=200_000, max_output_tokens=32_768,
    )
    w_t0, _ = encode_request_for_wire(req_t0)
    assert w_t0.task_input["evidence"]["E1"]["complete"] is False
    assert w_t0.task_input["evidence"]["E1"]["completeness"] == "omitted"
    assert w_t0.task_input["evidence"]["E1"]["decisive_allowed"] is False
    assert w_t0.task_input["evidence"]["E2"]["ambiguous"] is True
    assert w_t0.task_input["evidence"]["E2"]["decisive_allowed"] is False

    o1_t0, o2_t0 = w_t0.task_input["packages"][0]["proof_obligations"]
    assert o1_t0["question"] == "Does run_query parameterize untrusted SQL inputs?"
    assert o1_t0["allowed_outcomes"] == ["cannot_verify"]
    assert o2_t0["requirement"] == "Verify ambiguous evidence cannot establish decisive verdict."
    assert o2_t0["allowed_outcomes"] == ["cannot_verify"]

    # Turn 1: transcript carries retrieved complete unredacted excerpt for subj_1 -> promoted to E3 decisive!
    gathered_rec = {
        "evidence_id": "ev_retrieved_full",
        "category": "source",
        "excerpt": "def run_query(c, x):\n    return c.execute('SELECT * FROM t WHERE id = ?', (x,))\n",
        "source_subject": {"complete": True, "kind": "function", "name": "run_query"},
        "truncated": False,
        "redaction": {"applied": False},
        "limitations": [],
        "subject_id": "subj_1",
        "reference": ref_omitted,
    }
    req_t1 = ReviewModelRequest(
        schema=TURN_SCHEMA, role="control_assessor", persona="api_web", stack_profile="owasp",
        guidance_bundle_sha256="0" * 64, guidance_text="Assess.", task_input=base_task_input,
        transcript=({"request": {"action": "retrieve"}}, {"evidence": [gathered_rec]}),
        provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=200_000, max_output_tokens=32_768,
    )
    w_t1, codec_t1 = encode_request_for_wire(req_t1)
    o1_t1, o2_t1 = w_t1.task_input["packages"][0]["proof_obligations"]
    assert o1_t1["decisive_evidence_ids"] == ["E3"]
    assert "allowed_outcomes" not in o1_t1
    assert o2_t1["decisive_evidence_ids"] == []
    assert o2_t1["allowed_outcomes"] == ["cannot_verify"]

    restored = codec_t1.reconstitute({
        "schema": TURN_SCHEMA,
        "action": "final",
        "results": [{"row_id": "R1", "obligations": [
            {"obligation_id": "O1", "outcome": "satisfied", "rationale": "Parameterized.", "supporting": ["E3"], "contradictory": []},
            {"obligation_id": "O2", "outcome": "cannot_verify", "rationale": "Ambiguous mapping.", "supporting": [], "contradictory": []},
        ]}],
    })
    assert restored["results"][0]["obligations"][0]["supporting"] == [ref_omitted]


def test_wire_keeps_query_lines_and_the_criteria_of_each_language(monkeypatch, tmp_path) -> None:
    sources = {
        "find.py": "def find(cursor, q):\n    return cursor.execute('SELECT id FROM items WHERE tag = ' + q)\n",
        "items.cpp": (
            "int rename_item(Link *link, const std::string &name) {\n"
            "  std::string query = \"UPDATE items SET name = '\" + name + \"'\";\n"
            "  return link->executeUpdate(query);\n"
            "}\n"
        ),
    }
    settings = OwaspSettings(True, AssessmentMode.ASSESSMENT, "reviewer", 60, 120, 8, 10, 8, 8, review_flow=ReviewFlow.DIRECT)
    boundary = _make_boundary(monkeypatch, tmp_path, sources, languages={"items.cpp": "C++"})
    evidence, _ = wb_evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)
    rules = {rule.language: rule for rule in PROCEDURES if rule.control == "V1.2.4"}
    rule = rules["c-cpp"]
    control = {"family": rule.family, "version": rule.version, "id": rule.control, "text": rule.control_text}
    row = {"row_id": "f" * 64, "control_identity": f"{rule.family}:{rule.version}:{rule.control}",
           "component_id": "api", "run_id": boundary.scope.run_id, "target_id": boundary.scope.target_snapshot,
           "evidence_mode": "static_source"}

    def wire(records, languages):
        package = {"row_id": row["row_id"], "package_id": "pkg-sql", "control": control,
                   "component": {"component_id": "api", "roles": ["service"]},
                   "proof_obligations": instantiate(control, row, records, max_subjects=8, languages=languages),
                   "evidence_references": records, "expansion_identities": []}
        return encode_request_for_wire(_build_review_request([package]))[0].task_input

    mixed = wire(evidence, ["c-cpp", "python"])
    by_path = {item["path"]: item for item in mixed["packages"][0]["proof_obligations"]}
    assert by_path["items.cpp"]["sites"] == {"recognised_lines": [3], "entry_lines": [], "query_lines": [2]}
    assert any("query = " in str(item) for item in mixed["evidence"].values())
    for path, language in (("find.py", "python"), ("items.cpp", "c-cpp")):
        assert by_path[path]["criteria"]["satisfied"] == list(rules[language].satisfied)
        assert by_path[path]["decisive_evidence_ids"] and "allowed_outcomes" not in by_path[path]

    cpp = wire([item for item in evidence if item["reference"]["locator"]["path"] == "items.cpp"], ["c-cpp"])
    [single] = cpp["packages"][0]["proof_obligations"]
    assert "criteria" not in single and cpp["packages"][0]["procedure"]["criteria"]["satisfied"] == list(rule.satisfied)
