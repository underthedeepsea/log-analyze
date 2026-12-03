import json
from functools import partial
from io import BytesIO
from urllib.error import HTTPError

import pytest

from logrisk.approved_rules import ApprovedRuleStore
from logrisk.ai_harness.model_profile import ModelProfileRegistry
from logrisk.ai_harness.prompt_registry import PromptRegistry
from logrisk.ai_harness.trace_logger import AITraceLogger
from logrisk.database import SQLiteDatabase
from logrisk.feature_jobs import FeatureJobError, FeatureJobFileStore, FeatureJobManager, validate_result_document
from logrisk.feature_extractor_ollama import extract_features_for_entity
from logrisk.ai_harness.providers.ollama import OllamaModelClient
from logrisk.ai_harness.providers.openai_compatible import OpenAICompatibleModelClient
from logrisk.operational_ledgers import OperationalLedgerRepository
from logrisk.processing_metrics import ProcessingMetricsStore
from logrisk.sqlite_stores import SQLiteApprovalGroupStore, SQLiteApprovedRuleStore, SQLiteFeatureJobStore


def test_history_cache_restores_without_bulk_load_and_evicts_passive_jobs(tmp_path, monkeypatch):
    store = SQLiteFeatureJobStore(SQLiteDatabase(tmp_path / "history.sqlite3"))
    manager = FeatureJobManager(auto_start=False, persistence=store)
    old_ids = []
    for index in range(4):
        job_id = manager.create_job({"risk_entities": [entity(f"history-{index}", 90)]}, model="fake")
        job = manager._jobs[job_id]
        job["status"] = "completed"
        store.save(job)
        old_ids.append(job_id)
    monkeypatch.setattr(store, "load", lambda: pytest.fail("bulk historical load"))
    restored = FeatureJobManager(auto_start=False, persistence=store, history_cache_bytes=1)
    assert not restored._jobs
    active_id = restored.create_job({"risk_entities": [entity("active", 90)]}, model="fake")
    for job_id in old_ids:
        assert restored._job(job_id)["job_id"] == job_id
        assert active_id not in restored._jobs
    assert len(restored._jobs) == 1
    assert len(restored.list_jobs()) == 5



def entity(entity_id, score, log_count=2, entity_type="node"):
    return {
        "window_start": "2026-06-22T10:00:00+08:00",
        "window_end": "2026-06-22T10:05:00+08:00",
        "cluster": "prod-a",
        "entity_type": entity_type,
        "entity_id": entity_id,
        "risk_score": score,
        "risk_level": "high" if score >= 70 else "medium",
        "top_templates": [{"template_hash": f"hash-{entity_id}", "count": log_count}],
        "affected_entities": [],
    }


def candidate(source, title="候选特征"):
    return {
        "candidate_id": f"feature-{source['entity_id']}",
        "status": "pending",
        "reviewer_note": "",
        "approved_at": None,
        "cluster": source["cluster"],
        "entity": {"type": source["entity_type"], "id": source["entity_id"]},
        "window_start": source["window_start"],
        "window_end": source["window_end"],
        "risk_score": source["risk_score"],
        "risk_level": source["risk_level"],
        "feature_type": "log_pattern",
        "title": title,
        "summary": "摘要",
        "importance": "high",
        "template_hashes": ["hash"],
        "components": ["kernel"],
        "tags": ["oom"],
        "selection_reason": "重要异常模板",
        "occurrence_count": 2,
        "time_range": {"first_seen": source["window_start"], "last_seen": source["window_end"]},
        "affected_entities": [],
        "source_templates": [{"template_hash": "hash", "template": "OOM", "count": 2}],
        "provider": "ollama",
        "model": "qwen3:1.7b",
    }


def document():
    return {
        "summary": {
            "total_raw_logs": 10,
            "total_normalized_logs": 10,
            "total_template_events": 10,
            "total_template_windows": 6,
            "total_risk_entities": 3,
            "drain3_reduced_logs": 4,
            "drain3_compression_ratio_percent": 40.0,
        },
        "risk_entities": [
            entity("node-low", 20, log_count=2),
            entity("node-high", 90, log_count=5),
            entity("node-mid", 50, log_count=3),
        ],
    }



def test_validate_result_document_requires_risk_entities():
    with pytest.raises(FeatureJobError, match="risk_entities"):
        validate_result_document({"summary": {}})


def test_job_processes_eligible_entities_serially_by_score_and_continues_failure():
    calls = []

    def extractor(source, **kwargs):
        calls.append(source["entity_id"])
        if source["entity_id"] == "node-high":
            raise RuntimeError("model failed")
        return [candidate(source)]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(document(), model="qwen3:1.7b", min_score=40)

    initial = manager.get_job(job_id)
    assert initial["log_statistics"] == {
        "original_logs": 10,
        "normalized_logs": 10,
        "template_events": 10,
        "template_windows": 6,
        "drain3_reduced_logs": 4,
        "drain3_compression_ratio_percent": 40.0,
        "eligible_logs": 8,
        "analyzed_logs": 0,
        "pending_logs": 8,
        "skipped_logs": 2,
        "reused_logs": 0,
        "ollama_logs": 0,
        "cache_hit_logs": 0,
    }

    manager.run_job(job_id)
    snapshot = manager.get_job(job_id)

    assert calls == ["node-high", "node-mid"]
    assert snapshot["status"] == "completed_with_errors"
    assert snapshot["progress"] == {
        "total": 2,
        "completed": 1,
        "failed": 1,
        "percent": 100,
        "rule_matched": 0,
        "ollama_completed": 1,
    }

    assert snapshot["log_statistics"]["analyzed_logs"] == 3
    assert snapshot["log_statistics"]["pending_logs"] == 5
    states = {item["entity_id"]: item["status"] for item in snapshot["entities"]}
    assert states == {"node-high": "failed", "node-mid": "completed", "node-low": "skipped"}
    assert snapshot["features"][0]["entity"]["id"] == "node-mid"
    events, cursor = manager.wait_for_events(job_id, 0, timeout=0)
    assert cursor == len(events)
    assert [event["type"] for event in events][-1] == "job_completed"


def test_job_forwards_model_profile_id_to_extractor():
    captured = {}

    def extractor(source, **kwargs):
        captured.update(kwargs)
        return [candidate(source)]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(document(), model="qwen3:1.7b", model_profile_id="qwen3_1_7b_fast")

    manager.run_job(job_id)

    assert captured["model_profile_id"] == "qwen3_1_7b_fast"
    assert manager.get_job(job_id)["model_profile_id"] == "qwen3_1_7b_fast"


def test_candidate_persists_problem_resolution_metadata():
    manager = FeatureJobManager(extractor=lambda source, **kwargs: [candidate(source)], auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )

    manager.run_job(job_id)

    saved = manager.get_job(job_id)["features"][0]
    assert saved["problem_code"] == "linux.memory.oom"
    assert saved["problem_resolution"] == {
        "confidence": "high",
        "semantic_safe": True,
        "ambiguity": False,
        "evidence_source": "selected_template_pattern",
        "matched_rule": "linux_oom_v1",
        "supporting_codes": ["linux.memory.oom"],
        "subtype": None,
        "missing_selected_ids": [],
        "unresolved_selected_ids": [],
    }


def test_candidate_persists_selected_evidence_diagnostics():
    def extractor(source, **kwargs):
        value = candidate(source)
        value["template_hashes"] = ["missing-selected"]
        value["source_templates"] = []
        return [value]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )

    manager.run_job(job_id)

    resolution = manager.get_job(job_id)["features"][0]["problem_resolution"]
    assert resolution["missing_selected_ids"] == ["missing-selected"]
    assert resolution["unresolved_selected_ids"] == []


def test_failed_entity_can_be_retried():
    attempts = {"count": 0}

    def extractor(source, **kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("temporary")
        return [candidate(source)]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    result = {"summary": {}, "risk_entities": [entity("node-a", 90)]}
    job_id = manager.create_job(result, model="qwen3:1.7b")
    manager.run_job(job_id)

    manager.retry_entity(job_id, "node-a", start=False)
    manager.run_job(job_id, only_entity_id="node-a")

    snapshot = manager.get_job(job_id)
    assert snapshot["entities"][0]["status"] == "completed"
    assert snapshot["features"][0]["candidate_id"] == "feature-node-a"


def test_job_retries_transient_extractor_failure_before_marking_failed():
    attempts = {"count": 0}

    def extractor(source, **kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("missing tags")
        return [candidate(source)]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
        retry_count=1,
    )
    manager.run_job(job_id)

    snapshot = manager.get_job(job_id)
    events = manager.list_events(job_id)

    assert attempts["count"] == 2
    assert snapshot["retry_count"] == 1
    assert snapshot["entities"][0]["status"] == "completed"
    assert [event["type"] for event in events if event["type"] == "entity_retrying"] == ["entity_retrying"]


@pytest.mark.parametrize("value", [-1, 11, 50, 0.9, 3.5, True, None, "1.5", "0_2", {}, []])
def test_job_rejects_invalid_retry_count_without_creating_work(value):
    manager = FeatureJobManager(auto_start=False)
    with pytest.raises(FeatureJobError) as problem:
        manager.create_job({"risk_entities": []}, model="test", retry_count=value)
    assert problem.value.code == "invalid_retry_count"
    assert manager.list_jobs() == []


@pytest.mark.parametrize(("value", "expected"), [(0, 0), (1, 1), (3, 3), (4, 4), (10, 10), ("10", 10), (" +02 ", 2), ("03", 3)])
def test_job_preserves_valid_integer_retry_count(value, expected):
    manager = FeatureJobManager(auto_start=False)
    job_id = manager.create_job({"risk_entities": []}, model="test", retry_count=value)
    assert manager.get_job(job_id)["retry_count"] == expected


def test_restored_job_bounds_attempts_without_rewriting_historical_setting(tmp_path):
    store = SQLiteFeatureJobStore(SQLiteDatabase(tmp_path / "history.sqlite"))
    manager = FeatureJobManager(auto_start=False, persistence=store)
    job_id = manager.create_job({"risk_entities": [entity("node-a", 90)]}, model="test", timeout=7)
    saved = store.load_job(job_id)
    saved["retry_count"] = 50
    store.save(saved)
    calls = []

    def fail(source, **kwargs):
        calls.append(kwargs)
        raise RuntimeError("HTTP 401 in unstructured text")

    restored = FeatureJobManager(auto_start=False, interrupt_on_restore=False, persistence=store, extractor=fail)
    restored.run_job(job_id)
    assert len(calls) == 11
    assert all(call == calls[0] for call in calls)
    assert calls[0]["timeout"] == 7 and calls[0]["model"] == "test"
    assert store.load_job(job_id)["retry_count"] == 50
    assert restored.get_job(job_id)["entities"][0]["status"] == "failed"
    retries = [event for event in restored.list_events(job_id) if event["type"] == "entity_retrying"]
    assert [(e["attempt"], e["retry_count"]) for e in retries] == [(i, 10) for i in range(1, 11)]


@pytest.mark.parametrize(("first_response", "recovers"), [
    (400, False), (401, False), (403, False), (404, False), (405, False), (410, False),
    (415, False), (422, False), (408, True), (409, True), (429, True), (500, True),
    (503, True), ("timeout", True), ("bad-json", True), ("missing-field", True),
])
def test_job_classifies_provider_cause_and_preserves_attempt_evidence(tmp_path, monkeypatch, first_response, recovers):
    requests = []

    def opener(request, timeout):
        requests.append((request.full_url, request.data, timeout))
        content = '{"features":[]}'
        if len(requests) == 1:
            if isinstance(first_response, int):
                raise HTTPError(request.full_url, first_response, "fixture", {}, BytesIO(b"offline"))
            if first_response == "timeout":
                raise TimeoutError("fixture")
            content = "not JSON" if first_response == "bad-json" else '{"features":[{}]}'
        return BytesIO(json.dumps({"message": {"content": content}}).encode())

    database = SQLiteDatabase(tmp_path / "job.sqlite")
    client = OllamaModelClient("http://offline.invalid", opener=opener)
    extractor = partial(extract_features_for_entity, model_client=client,
                        ledger_repository=OperationalLedgerRepository(database))
    monkeypatch.setattr("logrisk.feature_extractor_ollama.TRACE_LOGGER", AITraceLogger(tmp_path / "traces.jsonl"))
    manager = FeatureJobManager(extractor=extractor, auto_start=False, persistence=SQLiteFeatureJobStore(database))
    job_id = manager.create_job({"risk_entities": [entity("node-a", 90)]}, model="test", timeout=7,
                                cache_enabled=False, retry_count=3)
    manager.run_job(job_id)
    expected_calls = 2 if recovers else 1
    assert len(requests) == expected_calls
    assert requests == [requests[0]] * expected_calls
    assert requests[0][2] == 7 and json.loads(requests[0][1])["model"] == "test"
    assert manager.get_job(job_id)["entities"][0]["status"] == ("completed" if recovers else "failed")
    events = [e for e in manager.list_events(job_id) if e["type"] == "entity_retrying"]
    assert len(events) == expected_calls - 1
    with database.connect() as connection:
        rows = connection.execute(
            "SELECT logical_call_id, attempt_index FROM operational_physical_calls ORDER BY attempt_index"
        ).fetchall()
    assert len({r["logical_call_id"] for r in rows}) == 1
    assert [r["attempt_index"] for r in rows] == list(range(expected_calls))


def test_missing_provider_credential_finishes_entity_before_http(tmp_path, monkeypatch):
    monkeypatch.delenv("LOGRISK_TEST_MISSING_KEY", raising=False)
    monkeypatch.setattr("logrisk.feature_extractor_ollama.TRACE_LOGGER", AITraceLogger(tmp_path / "traces.jsonl"))
    client = OpenAICompatibleModelClient("http://offline.invalid", api_key_env="LOGRISK_TEST_MISSING_KEY",
                                         opener=lambda *a, **kw: pytest.fail("unexpected HTTP request"))
    manager = FeatureJobManager(extractor=partial(extract_features_for_entity, model_client=client), auto_start=False)
    job_id = manager.create_job({"risk_entities": [entity("a", 90), entity("b", 90)]}, model="test",
                                provider="openai_compatible", cache_enabled=False, retry_count=3)
    manager.run_job(job_id)
    assert [e["status"] for e in manager.get_job(job_id)["entities"]] == ["failed", "failed"]
    assert [e["type"] for e in manager.list_events(job_id)].count("entity_failed") == 2
    assert all(e["type"] != "entity_retrying" for e in manager.list_events(job_id))


def test_job_passes_selected_prompt_and_job_id_to_extractor():
    calls = []

    def extractor(source, **kwargs):
        calls.append(kwargs)
        return [candidate(source)]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
        prompt_id="feature_extract_v2_strict_en",
    )
    manager.run_job(job_id)

    assert calls[0]["prompt_id"] == "feature_extract_v2_strict_en"
    assert calls[0]["job_id"] == job_id
    assert manager.get_job(job_id)["prompt_id"] == "feature_extract_v2_strict_en"


def test_restored_job_locks_profile_default_prompt_content_and_lineage(monkeypatch, tmp_path):
    prompt_dir = tmp_path / "prompts"
    prompt_dir.mkdir()
    (prompt_dir / "feature_extract_v4_atomic_evidence_en.md").write_text("locked v4 content", encoding="utf-8")
    profile_config = tmp_path / "profiles.yaml"
    profile_config.write_text("profiles: {}\n", encoding="utf-8")
    profile_snapshot = {
        "profile_id": "locked-v4",
        "enabled": True,
        "provider": "ollama",
        "connection_id": "ollama-local",
        "model": "qwen3:1.7b",
        "default_prompt_id": "feature_extract_v4_atomic_evidence_en",
        "structured_output_mode": "json_schema",
        "thinking_enabled": False,
        "evidence_budget": {"max_evidence_chars": 2000},
        "options": {"temperature": 0},
    }
    calls = []

    class Client:
        def generate_json(self, messages, schema, *, model, timeout, options=None):
            calls.append(messages[0]["content"])
            return {"features": [{
                "feature_type": "resource_pressure",
                "title": "节点内存耗尽",
                "summary": "内核 OOM 模板在窗口内重复出现",
                "importance": "critical",
                "template_hashes": ["hash-node-a"],
                "components": ["kernel"],
                "tags": ["oom", "memory"],
                "selection_reason": "高风险资源压力信号",
            }]}

    registry = ModelProfileRegistry(profile_config)
    monkeypatch.setattr("logrisk.feature_extractor_ollama.PROMPT_REGISTRY", PromptRegistry(prompt_dir))
    monkeypatch.setattr("logrisk.feature_extractor_ollama.TRACE_LOGGER", AITraceLogger(tmp_path / "traces.jsonl"))

    def configured_extractor(source, **kwargs):
        profile = registry.from_snapshot(kwargs["profile_snapshot"])
        return extract_features_for_entity(
            source,
            model=profile.model,
            prompt_id=kwargs["prompt_id"] or profile.default_prompt_id,
            model_profile=profile,
            model_client=Client(),
            cache_enabled=False,
        )

    source = entity("node-a", 90)
    source["top_templates"] = [{
        "template_hash": "hash-node-a",
        "component": "kernel",
        "template": "Memory cgroup out of memory Killed process <*>",
        "count": 2,
    }]
    store = FeatureJobFileStore(tmp_path / "jobs")
    writer = FeatureJobManager(
        extractor=configured_extractor,
        persistence=store,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = writer.create_job(
        {"summary": {}, "risk_entities": [source]},
        model="qwen3:1.7b",
        profile_snapshot=profile_snapshot,
    )

    restored = FeatureJobManager(
        extractor=configured_extractor,
        persistence=store,
        auto_start=False,
        interrupt_on_restore=False,
    )
    restored.run_job(job_id)

    snapshot = restored.get_job(job_id)
    assert snapshot["prompt_id"] == "feature_extract_v4_atomic_evidence_en"
    assert calls == ["locked v4 content"]
    assert len(snapshot["features"]) == 1
    assert snapshot["features"][0]["prompt_id"] == "feature_extract_v4_atomic_evidence_en"


def test_created_job_persists_and_reuses_immutable_prompt_snapshot_after_restore(tmp_path):
    prompt_dir = tmp_path / "prompts"
    prompt_dir.mkdir()
    prompt_path = prompt_dir / "locked.md"
    prompt_path.write_text("original registered prompt", encoding="utf-8")
    registry = PromptRegistry(prompt_dir)
    observed = []

    def extractor(source, **kwargs):
        observed.append(kwargs["prompt_snapshot"])
        return [candidate(source)]

    store = FeatureJobFileStore(tmp_path / "jobs")
    writer = FeatureJobManager(
        extractor=extractor,
        persistence=store,
        prompt_resolver=lambda prompt_id: dict(registry.load(prompt_id).__dict__),
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = writer.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
        prompt_id="locked",
    )
    created_snapshot = writer.get_job(job_id)["prompt_snapshot"]
    prompt_path.write_text("edited registered prompt", encoding="utf-8")

    restored = FeatureJobManager(
        extractor=extractor,
        persistence=store,
        prompt_resolver=lambda prompt_id: dict(registry.load(prompt_id).__dict__),
        auto_start=False,
        interrupt_on_restore=False,
    )
    restored.run_job(job_id)

    assert observed == [created_snapshot]
    assert created_snapshot == {
        "prompt_id": "locked",
        "sha256": "a2faac09317905ad200bfa234031f128079c37c5e6c3a328f36564aecfb9b85f",
        "content": "original registered prompt",
        "path": str(prompt_path),
        "version": "v1",
    }
    assert restored.get_job(job_id)["prompt_snapshot"] == created_snapshot


def test_rollback_mode_job_persists_empty_selected_evidence_diagnostics(monkeypatch):
    monkeypatch.setenv("LOGRISK_SEMANTIC_RESOLVER_ENABLED", "false")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        auto_start=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )

    manager.run_job(job_id)

    snapshot = manager.get_job(job_id)
    assert snapshot["status"] == "completed"
    resolution = snapshot["features"][0]["problem_resolution"]
    assert resolution["missing_selected_ids"] == []
    assert resolution["unresolved_selected_ids"] == []


def test_default_manager_resolves_locked_prompt_and_profile_snapshots(monkeypatch, tmp_path):
    prompt_path = tmp_path / "locked-prompt.md"
    prompt_path.write_text("locked prompt content", encoding="utf-8")
    prompt = PromptRegistry(tmp_path).load("locked-prompt")
    profile_snapshot = {
        "profile_id": "locked-profile",
        "provider": "ollama",
        "connection_id": "ollama-local",
        "model": "qwen3:1.7b",
        "default_prompt_id": "locked-prompt",
        "options": {"temperature": 0},
        "evidence_budget": {"max_templates": 8, "max_template_chars": 300},
    }
    source = entity("node-a", 90)
    source["top_templates"] = [{
        "template_hash": "hash-node-a",
        "component": "kernel",
        "template": "Memory cgroup out of memory Killed process <*> ",
        "count": 2,
    }]
    captured = {}

    def fake_generate(self, messages, schema, *, model, timeout, options=None):
        captured.update({
            "prompt": messages[0]["content"],
            "model": model,
            "options": options,
        })
        self.last_metadata = {}
        return {"features": [{
            "feature_type": "resource_pressure",
            "title": "节点内存耗尽",
            "summary": "内核 OOM 模板在窗口内重复出现",
            "importance": "critical",
            "template_hashes": ["hash-node-a"],
            "components": ["kernel"],
            "tags": ["oom"],
            "selection_reason": "高风险资源压力信号",
        }]}

    monkeypatch.setattr(
        "logrisk.ai_harness.providers.ollama.OllamaModelClient.generate_json",
        fake_generate,
    )
    monkeypatch.setattr(
        "logrisk.feature_extractor_ollama.TRACE_LOGGER",
        AITraceLogger(tmp_path / "traces.jsonl"),
    )

    manager = FeatureJobManager(
        auto_start=False,
        prompt_resolver=lambda _prompt_id: dict(prompt.__dict__),
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [source]},
        model="qwen3:1.7b",
        model_profile_id="locked-profile",
        profile_snapshot=profile_snapshot,
        cache_enabled=False,
    )

    manager.run_job(job_id)

    snapshot = manager.get_job(job_id)
    assert snapshot["status"] == "completed"
    assert captured["prompt"] == "locked prompt content"
    assert captured["model"] == "qwen3:1.7b"
    assert snapshot["features"][0]["prompt_id"] == "locked-prompt"


def test_custom_extractor_without_snapshot_kwargs_remains_compatible():
    captured = {}

    def legacy_extractor(
        source, *, model, base_url, timeout, prompt_id, job_id, cache_enabled,
        model_profile_id, provider, connection_snapshot,
    ):
        captured.update({"model": model, "prompt_id": prompt_id, "job_id": job_id})
        return [candidate(source)]

    manager = FeatureJobManager(extractor=legacy_extractor, auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
        profile_snapshot={"profile_id": "legacy-profile"},
    )

    manager.run_job(job_id)

    assert manager.get_job(job_id)["status"] == "completed"
    assert captured["job_id"] == job_id


def test_review_edit_and_export_only_approved_features():
    manager = FeatureJobManager(extractor=lambda source, **kwargs: [candidate(source)], auto_start=False)
    result = {"summary": {"total_raw_logs": 1}, "risk_entities": [entity("node-a", 90)]}
    job_id = manager.create_job(result, model="qwen3:1.7b")
    manager.run_job(job_id)

    updated = manager.update_feature(job_id, "feature-node-a", {
        "title": "人工修订标题",
        "summary": "人工确认后的摘要",
        "importance": "critical",
        "tags": ["oom", "approved"],
        "reviewer_note": "已核对模板",
        "status": "approved",
    })
    package = manager.export_approved(job_id)

    assert updated["status"] == "approved"
    assert updated["approved_at"]
    assert package["schema_version"] == "1.0"
    assert package["review_statistics"] == {"total": 1, "approved": 1, "rejected": 0, "pending": 0}
    assert package["approved_features"][0]["title"] == "人工修订标题"
    assert package["approved_features"][0]["reviewer_note"] == "已核对模板"
    assert package["approved_risk_nodes"] == [{
        "node_id": "node-a",
        "cluster": "prod-a",
        "risk_score": 90,
        "risk_level": "high",
        "window_start": "2026-06-22T10:00:00+08:00",
        "window_end": "2026-06-22T10:05:00+08:00",
        "log_count": 2,
        "approved_feature_ids": ["feature-node-a"],
        "affected_entities": [],
    }]
    assert "root_cause_candidate" not in package["approved_features"][0]


def test_export_requires_an_approved_feature():
    manager = FeatureJobManager(extractor=lambda source, **kwargs: [candidate(source)], auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    with pytest.raises(FeatureJobError, match="至少批准"):
        manager.export_approved(job_id)


def test_export_excludes_nodes_without_approved_features_and_non_node_entities():
    manager = FeatureJobManager(extractor=lambda source, **kwargs: [candidate(source)], auto_start=False)
    job_id = manager.create_job(
        {
            "summary": {},
            "risk_entities": [
                entity("node-a", 90),
                entity("node-b", 80),
                entity("pod-a", 70, entity_type="pod"),
            ],
        },
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)
    manager.update_feature(job_id, "feature-node-a", {"status": "approved"})
    manager.update_feature(job_id, "feature-pod-a", {"status": "approved"})

    package = manager.export_approved(job_id)

    assert [node["node_id"] for node in package["approved_risk_nodes"]] == ["node-a"]


def reusable_entity(entity_id="node-a", cluster="prod-a"):
    value = entity(entity_id, 90, log_count=8)
    value["cluster"] = cluster
    value["top_templates"] = [{
        "template_hash": "hash-oom",
        "category": "memory",
        "component": "kernel",
        "template": "Out of memory: Killed process <*>",
        "count": 8,
        "first_seen": value["window_start"],
        "last_seen": value["window_end"],
    }]
    return value


def reusable_candidate(source):
    value = candidate(source, title="已批准的 OOM 特征")
    value["feature_type"] = "resource_pressure"
    value["problem_code"] = "linux.memory.oom"
    value["template_hashes"] = ["hash-oom"]
    value["source_templates"] = [dict(source["top_templates"][0])]
    value["status"] = "approved"
    return value


def test_matching_rule_skips_extractor_and_uses_current_entity_facts(tmp_path):
    calls = []
    reuse_events = []

    class RecordingRuleStore(ApprovedRuleStore):
        def record_reuse(self, rule_id, **metadata):
            reuse_events.append({"rule_id": rule_id, **metadata})
            return super().record_reuse(rule_id, **metadata)

    store = RecordingRuleStore(tmp_path / "rules.json")
    store.upsert_feature(reusable_candidate(reusable_entity("seed-node")))
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: calls.append(source) or [],
        rule_store=store,
        auto_start=False,
    )
    current = reusable_entity("new-node", cluster="another-cluster")

    job_id = manager.create_job(
        {"summary": {"total_raw_logs": 8}, "risk_entities": [current]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)
    snapshot = manager.get_job(job_id)

    assert calls == []
    assert snapshot["status"] == "completed"
    assert snapshot["entities"][0]["status"] == "rule_matched"
    assert snapshot["progress"] == {
        "total": 1,
        "completed": 1,
        "failed": 0,
        "percent": 100,
        "rule_matched": 1,
        "ollama_completed": 0,
    }
    reused = snapshot["features"][0]
    assert reused["status"] == "approved"
    assert reused["origin"] == "approved_rule"
    assert reused["entity"] == {"type": "node", "id": "new-node"}
    assert reused["cluster"] == "another-cluster"
    assert reused["occurrence_count"] == 8
    assert reuse_events == [{
        "rule_id": reused["rule_id"],
        "job_id": job_id,
        "entity_id": "new-node",
        "cluster": "another-cluster",
    }]
    assert reused["source_templates"][0]["template_hash"] == "hash-oom"


def test_late_rule_match_does_not_count_as_pre_llm_reuse(tmp_path):
    reuse_events = []

    class RecordingRuleStore(ApprovedRuleStore):
        def record_reuse(self, rule_id, **metadata):
            reuse_events.append({"rule_id": rule_id, **metadata})
            return super().record_reuse(rule_id, **metadata)

    source = reusable_entity("node-a")
    store = RecordingRuleStore(tmp_path / "rules.json")
    manager = FeatureJobManager(
        extractor=lambda record, **kwargs: [reusable_candidate(record) | {"status": "pending"}],
        rule_store=store,
        auto_start=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [source]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)
    store.upsert_feature(reusable_candidate(source))

    manager.update_feature(job_id, "feature-node-a", {"title": "首次编辑"})
    manager.update_feature(job_id, "feature-node-a", {"title": "再次编辑"})

    assert reuse_events == []


def test_rule_reuse_counts_pre_llm_match_once_but_not_reconciliation(tmp_path):
    reuse_events = []

    class RecordingRuleStore(ApprovedRuleStore):
        def record_reuse(self, rule_id, **metadata):
            reuse_events.append({"rule_id": rule_id, **metadata})
            return super().record_reuse(rule_id, **metadata)

    rules = RecordingRuleStore(tmp_path / "rules.json")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [reusable_candidate(source) | {"status": "pending"}],
        rule_store=rules,
        auto_start=False,
    )
    first = manager.create_job(
        {"summary": {}, "risk_entities": [reusable_entity("node-a")]},
        model="qwen3:1.7b",
    )
    second = manager.create_job(
        {"summary": {}, "risk_entities": [reusable_entity("node-b")]},
        model="qwen3:1.7b",
    )
    manager.run_job(first)
    manager.run_job(second)

    approved = manager.update_feature(first, "feature-node-a", {"status": "approved"})
    assert reuse_events == []

    third = manager.create_job(
        {"summary": {}, "risk_entities": [reusable_entity("node-c")]},
        model="qwen3:1.7b",
    )
    manager.run_job(third)

    assert reuse_events == [{
        "rule_id": approved["rule_id"],
        "job_id": third,
        "entity_id": "node-c",
        "cluster": "prod-a",
    }]
    assert rules.list_rules()[0]["reuse_count"] == 1


def test_approving_ollama_feature_persists_reusable_rule(tmp_path):
    store = ApprovedRuleStore(tmp_path / "rules.json")
    source = reusable_entity("node-a")
    manager = FeatureJobManager(
        extractor=lambda record, **kwargs: [reusable_candidate(record) | {"status": "pending"}],
        rule_store=store,
        auto_start=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [source]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    manager.update_feature(job_id, "feature-node-a", {"status": "approved"})

    rules = store.list_rules()
    assert len(rules) == 1
    assert rules[0]["feature_type"] == "resource_pressure"
    assert rules[0]["template_signatures"] == [
        {"template_hash": "hash-oom", "category": "memory"}
    ]


def test_approving_feature_persists_rule_lineage(tmp_path):
    store = ApprovedRuleStore(tmp_path / "rules.json")
    source = reusable_entity("node-a")

    def extractor(record, **kwargs):
        return [reusable_candidate(record) | {
            "status": "pending",
            "trace_id": "trace-123",
            "prompt_id": "feature_extract_v3_compact_strict_json_en",
            "prompt_hash": "prompt-sha",
            "provider": "ollama",
            "model": "qwen3:1.7b",
            "evidence_hash": "evidence-sha",
        }]

    manager = FeatureJobManager(extractor=extractor, rule_store=store, auto_start=False)
    job_id = manager.create_job({"summary": {}, "risk_entities": [source]}, model="qwen3:1.7b")
    manager.run_job(job_id)

    manager.update_feature(job_id, "feature-node-a", {"status": "approved"})
    package = manager.export_approved(job_id)

    lineage = store.list_rules()[0]["lineage"]
    assert lineage["job_id"] == job_id
    assert lineage["candidate_id"] == "feature-node-a"
    assert lineage["trace_id"] == "trace-123"
    assert lineage["prompt_hash"] == "prompt-sha"
    assert lineage["evidence_hash"] == "evidence-sha"
    assert package["approved_features"][0]["lineage"] == lineage


def test_snapshot_reports_daily_llm_volume_speed_eta_and_reuse_savings(tmp_path):
    current = {"seconds": 100.0}
    metrics = ProcessingMetricsStore(tmp_path / "metrics.json")
    rules = ApprovedRuleStore(tmp_path / "rules.json")
    rules.upsert_feature(reusable_candidate(reusable_entity("seed")))

    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        rule_store=rules,
        metrics_store=metrics,
        monotonic=lambda: current["seconds"],
        auto_start=False,
    )
    unmatched = entity("node-new", 80, log_count=4)
    matched = reusable_entity("node-reused")
    job_id = manager.create_job(
        {"summary": {"total_raw_logs": 12}, "risk_entities": [matched, unmatched]},
        model="qwen3:1.7b",
    )
    current["seconds"] = 104.0
    manager.run_job(job_id)
    current["seconds"] = 108.0

    snapshot = manager.get_job(job_id)
    live = snapshot["live_metrics"]

    assert live["today_llm_logs"] == 4
    assert live["saved_llm_calls"] == 1
    assert live["saved_llm_logs"] == 8
    assert live["processing_logs_per_second"] == 1.5
    assert live["rolling_60s_logs_per_second"] == 1.5
    assert live["eta_seconds"] == 0


def test_job_reports_cache_hit_event_and_savings():
    def extractor(source, **kwargs):
        return [candidate(source) | {"cache_hit": True}]

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90, log_count=7)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    snapshot = manager.get_job(job_id)
    events = manager.list_events(job_id)

    assert [event["type"] for event in events if event["type"] == "entity_cache_hit"] == ["entity_cache_hit"]
    assert snapshot["entities"][0]["cache_hit"] is True
    assert snapshot["live_metrics"]["cache_hit_calls"] == 1
    assert snapshot["live_metrics"]["cache_hit_logs"] == 7
    assert snapshot["live_metrics"]["saved_llm_calls"] == 1
    assert snapshot["live_metrics"]["saved_llm_logs"] == 7


def test_file_store_restores_completed_job_for_review(tmp_path):
    store = FeatureJobFileStore(tmp_path / "feature_jobs")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        persistence=store,
        auto_start=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    restored = FeatureJobManager(persistence=store, auto_start=False)

    assert restored.get_job(job_id)["status"] == "completed"
    assert restored.get_job(job_id)["features"][0]["status"] == "pending"
    assert (tmp_path / "feature_jobs" / job_id / "snapshot.json").exists()
    assert (tmp_path / "feature_jobs" / job_id / "events.jsonl").exists()


def test_sqlite_store_collapses_duplicate_entity_windows_before_persistence(tmp_path):
    first = entity("node-a", 90, log_count=5)
    second = entity("node-a", 70, log_count=3)
    second.update({
        "window_start": "2026-06-22T11:00:00+08:00",
        "window_end": "2026-06-22T11:05:00+08:00",
        "top_templates": [{"template_hash": "hash-node-a-later", "count": 3}],
    })
    store = SQLiteFeatureJobStore(SQLiteDatabase(tmp_path / "state.sqlite3"))
    manager = FeatureJobManager(persistence=store, auto_start=False)

    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [first, second]},
        model="qwen3.5:4b-mlx",
    )

    snapshot = manager.get_job(job_id)
    assert len(snapshot["entities"]) == 1
    assert snapshot["entities"][0]["entity_id"] == "node-a"
    with manager._lock:
        source = manager._job(job_id)["entities"][0]["source"]
    assert source["window_start"] == first["window_start"]
    assert source["window_end"] == second["window_end"]
    assert {item["template_hash"] for item in source["top_templates"]} == {
        "hash-node-a",
        "hash-node-a-later",
    }
    assert sum(item["count"] for item in source["top_templates"]) == 8


def test_group_scope_reject_marks_all_pending_semantic_candidates_without_rule(tmp_path):
    rules = ApprovedRuleStore(tmp_path / "rules.json")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source, f"candidate-{source['entity_id']}")],
        rule_store=rules,
        auto_start=False,
    )
    first = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    second = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-b", 80)]},
        model="qwen3:1.7b",
    )
    manager.run_job(first)
    manager.run_job(second)

    rejected = manager.update_feature(
        first,
        "feature-node-a",
        {"status": "rejected", "review_scope": "approval_identity"},
    )

    assert rejected["status"] == "rejected"
    assert rejected["resolution_type"] == "group_rejected"
    assert manager.get_job(second)["features"][0]["status"] == "rejected"
    assert manager.get_job(second)["features"][0]["resolution_type"] == "group_rejected"
    assert manager.list_approval_groups()[0]["status"] == "rejected"
    assert rules.list_rules() == []


def _cni_entity(entity_id, component, template):
    value = entity(entity_id, 90)
    value["top_templates"] = [{
        "template_hash": f"hash-{entity_id}",
        "template_fingerprint": f"fingerprint-{entity_id}",
        "category": "network",
        "component": component,
        "template": template,
        "count": 3,
        "first_seen": value["window_start"],
        "last_seen": value["window_end"],
    }]
    return value


def _cni_candidate(source, candidate_id, problem_code, feature_type):
    value = candidate(source, "CNI 网络风险")
    value.update({
        "candidate_id": candidate_id,
        "feature_type": feature_type,
        "problem_code": problem_code,
        "components": [source["top_templates"][0]["component"]],
        "template_hashes": [source["top_templates"][0]["template_hash"]],
        "source_templates": [dict(source["top_templates"][0])],
    })
    return value


def test_cross_job_cni_wrappers_share_review_group_and_reuse_rule(tmp_path):
    rules = ApprovedRuleStore(tmp_path / "rules.json")
    calls = []
    specs = [
        ("node-a", "kubelet", "NetworkPlugin cni failed: no enough ips", "runtime_cni_setup_failed", "cni_network_failure"),
        ("node-b", "containerd", "CreatePodSandbox failed: cni no enough ips", "runtime_sandbox_create_failed", "pod_sandbox_network_failure"),
        ("node-c", "kubelet", "RunPodSandbox failed: cni no enough ips", "runtime_cni_setup_failed", "runtime_network_failure"),
        ("node-d", "kubelet", "CNI config syntax error", "CNI config syntax error", "cni_config_failure"),
    ]

    def extractor(source, **kwargs):
        calls.append(source["entity_id"])
        spec = next(item for item in specs if item[0] == source["entity_id"])
        return [_cni_candidate(source, f"candidate-{spec[0]}", spec[3], spec[4])]

    manager = FeatureJobManager(extractor=extractor, rule_store=rules, auto_start=False)
    job_ids = []
    for entity_id, component, template, problem_code, feature_type in specs:
        job_id = manager.create_job(
            {"summary": {}, "risk_entities": [_cni_entity(entity_id, component, template)]},
            model="qwen3.5:4b-mlx",
        )
        manager.run_job(job_id)
        job_ids.append(job_id)

    from logrisk.approval_queue import build_review_groups

    groups = build_review_groups(manager.list_persisted_candidates(status="pending"))
    ip_group = next(item for item in groups if item["problem_code"] == "kubernetes.cni.ip_exhaustion")
    config_group = next(item for item in groups if item["problem_code"] == "kubernetes.cni.config_error")
    assert len(groups) == 2
    assert ip_group["candidate_count"] == 3
    assert config_group["candidate_count"] == 1

    approved = manager.update_feature(
        job_ids[0],
        "candidate-node-a",
        {"status": "approved", "review_scope": "approval_identity"},
    )

    assert len(rules.list_rules()) == 1
    assert approved["problem_code"] == "kubernetes.cni.ip_exhaustion"
    assert all(
        manager.get_job(job_id)["features"][0]["status"] == "approved"
        for job_id in job_ids[:3]
    )
    assert manager.get_job(job_ids[3])["features"][0]["status"] == "pending"
    assert build_review_groups(manager.list_persisted_candidates(status="pending"))[0]["problem_code"] == "kubernetes.cni.config_error"

    follow_up = _cni_entity("node-e", "containerd", "CreatePodSandbox failed: cni no enough ips")
    follow_up_job = manager.create_job({"summary": {}, "risk_entities": [follow_up]}, model="qwen3.5:4b-mlx")
    manager.run_job(follow_up_job)

    assert calls == ["node-a", "node-b", "node-c", "node-d"]
    assert manager.get_job(follow_up_job)["entities"][0]["status"] == "rule_matched"


def test_feature_job_manager_lazy_loads_job_for_persisted_approval(tmp_path):
    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    groups = SQLiteApprovalGroupStore(database)
    rules = SQLiteApprovedRuleStore(database)
    writer = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source, "candidate-node-a")],
        rule_store=rules,
        approval_group_store=groups,
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    reader = FeatureJobManager(
        extractor=lambda source, **kwargs: [],
        rule_store=rules,
        approval_group_store=groups,
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = writer.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    writer.run_job(job_id)

    updated = reader.update_feature(
        job_id,
        "feature-node-a",
        {"status": "rejected", "review_scope": "approval_identity"},
    )

    assert updated["status"] == "rejected"


def test_review_failure_does_not_leave_candidate_approved(tmp_path):
    class FailingRuleStore(ApprovedRuleStore):
        def upsert_feature(self, feature):
            raise RuntimeError("rule write failed")

    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    rules = FailingRuleStore(tmp_path / "rules.json")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        rule_store=rules,
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    with pytest.raises(RuntimeError, match="rule write failed"):
        manager.update_feature(job_id, "feature-node-a", {"status": "approved"})

    assert persistence.load_candidate("feature-node-a")["status"] == "pending"


def test_rule_failure_rolls_back_status_without_clobbering_concurrent_review(tmp_path):
    class FailingRuleStore(ApprovedRuleStore):
        def upsert_feature(self, feature):
            raise RuntimeError("rule write failed")

    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        rule_store=FailingRuleStore(tmp_path / "rules.json"),
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    SQLiteFeatureJobStore(database).update_candidate_review_state(
        "feature-node-a", {"title": "并发审核标题", "reviewer_note": "并发审核备注", "tags": ["并发审核"]},
        expected_status="pending",
    )
    with pytest.raises(RuntimeError, match="rule write failed"):
        manager.update_feature(job_id, "feature-node-a", {"status": "approved"})

    persisted = persistence.load_candidate("feature-node-a")
    assert persisted["status"] == "pending"
    assert persisted["title"] == "并发审核标题"
    assert persisted["reviewer_note"] == "并发审核备注"
    assert persisted["tags"] == ["并发审核"]


def test_review_preserves_previous_independent_connection_edits(tmp_path):
    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    SQLiteFeatureJobStore(database).update_candidate_review_state(
        "feature-node-a", {"title": "并发审核标题", "reviewer_note": "并发审核备注", "tags": ["并发审核"]},
        expected_status="pending",
    )
    manager.update_feature(
        job_id,
        "feature-node-a",
        {"status": "approved"},
    )

    persisted = persistence.load_candidate("feature-node-a")
    assert persisted["status"] == "approved"
    assert persisted["title"] == "并发审核标题"
    assert persisted["reviewer_note"] == "并发审核备注"
    assert persisted["tags"] == ["并发审核"]


def test_losing_review_cannot_leave_rule_or_sibling_group_side_effect(tmp_path):
    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    rules = SQLiteApprovedRuleStore(database)
    groups = SQLiteApprovalGroupStore(database)
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        rule_store=rules,
        approval_group_store=groups,
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    first = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    second = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-b", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(first)
    manager.run_job(second)

    stale_version = persistence.load_candidate("feature-node-a")["updated_at"]
    SQLiteFeatureJobStore(database).update_candidate_review_state(
        "feature-node-a", {'status': 'rejected'}, expected_status="pending", expected_updated_at=stale_version,
    )

    with pytest.raises(FeatureJobError) as conflict:
        manager.update_feature(first, "feature-node-a", {"status": "approved"}, expected_updated_at=stale_version)

    assert (conflict.value.code, conflict.value.status_code) == ("candidate_state_conflict", 409)
    assert rules.list_rules() == []
    assert persistence.load_candidate("feature-node-a")["status"] == "rejected"
    assert persistence.load_candidate("feature-node-b")["status"] == "pending"
    assert groups.list_groups()[0]["status"] == "pending"
    assert groups.list_groups()[0]["rule_id"] is None


def test_stale_idempotent_approval_cannot_run_or_rollback_winner_side_effects(tmp_path):
    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    rules = SQLiteApprovedRuleStore(database)
    groups = SQLiteApprovalGroupStore(database)
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        rule_store=rules,
        approval_group_store=groups,
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)

    stale_version = persistence.load_candidate("feature-node-a")["updated_at"]
    SQLiteFeatureJobStore(database).update_candidate_review_state(
        "feature-node-a", {'status': 'approved', 'reviewer_note': '并发审核胜者'}, expected_status="pending", expected_updated_at=stale_version,
    )

    with pytest.raises(FeatureJobError) as conflict:
        manager.update_feature(job_id, "feature-node-a", {"status": "approved"}, expected_updated_at=stale_version)

    assert (conflict.value.code, conflict.value.status_code) == ("candidate_state_conflict", 409)
    assert rules.list_rules() == []
    persisted = persistence.load_candidate("feature-node-a")
    assert persisted["status"] == "approved"
    assert persisted["reviewer_note"] == "并发审核胜者"
    assert groups.list_groups()[0]["status"] == "pending"
    assert groups.list_groups()[0]["rule_id"] is None


def test_refresh_does_not_replace_live_job_with_older_persisted_snapshot(tmp_path):
    store = FeatureJobFileStore(tmp_path / "feature_jobs")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [],
        persistence=store,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    with manager._lock:
        manager._job(job_id)["status"] = "running"
    persisted = store.load_job(job_id)
    persisted["status"] = "queued"
    store.save(persisted)

    manager.refresh_from_persistence(job_id)

    assert manager.get_job(job_id)["status"] == "running"


def test_refresh_imports_review_state_when_persistence_has_no_new_job_event(tmp_path):
    database = SQLiteDatabase(tmp_path / "state.sqlite3")
    persistence = SQLiteFeatureJobStore(database)
    groups = SQLiteApprovalGroupStore(database)
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source, "candidate-node-a")],
        persistence=persistence,
        approval_group_store=groups,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)
    before = manager.get_job(job_id)
    before_events = persistence.load_job(job_id)["events"]
    persistence.update_candidate_review_state(
        "feature-node-a",
        {"status": "approved"},
        expected_status="pending",
    )

    assert persistence.load_job(job_id)["events"] == before_events
    manager.refresh_from_persistence(job_id)

    assert next(item for item in manager.get_job(job_id)["features"] if item["candidate_id"] == "feature-node-a")["status"] == "approved"
    assert manager.get_job(job_id)["status"] == before["status"]


def test_job_state_and_extractor_input_drop_raw_payloads(tmp_path):
    captured_sources = []

    def extractor(source, **kwargs):
        captured_sources.append(source)
        return [candidate(source)]

    persistence = SQLiteFeatureJobStore(SQLiteDatabase(tmp_path / "state.sqlite3"))
    manager = FeatureJobManager(
        extractor=extractor,
        persistence=persistence,
        auto_start=False,
        interrupt_on_restore=False,
    )
    source = entity("node-a", 90)
    source.update({
        "raw_logs": ["secret raw line"],
        "samples": ["secret sample"],
        "nested": {"api_key": "secret-key"},
    })
    job_id = manager.create_job(
        {
            "summary": {"raw_logs": ["secret summary line"]},
            "risk_entities": [source],
        },
        model="qwen3:1.7b",
        connection_snapshot={"dsn": "postgresql://secret"},
        profile_snapshot={"token": "secret-token"},
    )

    manager.run_job(job_id)

    assert captured_sources
    assert all("secret" not in json.dumps(value, ensure_ascii=False) for value in captured_sources)
    serialized = json.dumps(persistence.load_job(job_id), ensure_ascii=False)
    assert "secret" not in serialized
    assert "raw_logs" not in serialized
    assert '"samples"' not in serialized


def test_refresh_keeps_live_review_fields_for_equal_progress_snapshot(tmp_path):
    store = FeatureJobFileStore(tmp_path / "feature_jobs")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: [candidate(source)],
        persistence=store,
        auto_start=False,
        interrupt_on_restore=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    manager.run_job(job_id)
    with manager._lock:
        live = manager._job(job_id)["features"]["feature-node-a"]
        live["title"] = "实时审核标题"
        live["reviewer_note"] = "实时审核备注"
        live["tags"] = ["实时审核"]

    persisted = store.load_job(job_id)
    store.save(persisted)
    manager.refresh_from_persistence(job_id)

    live = manager.get_job(job_id)["features"][0]
    assert live["title"] == "实时审核标题"
    assert live["reviewer_note"] == "实时审核备注"
    assert live["tags"] == ["实时审核"]


def test_file_store_marks_running_job_interrupted_without_model_retry(tmp_path):
    calls = []
    store = FeatureJobFileStore(tmp_path / "feature_jobs")
    manager = FeatureJobManager(
        extractor=lambda source, **kwargs: calls.append(source),
        persistence=store,
        auto_start=False,
    )
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="qwen3:1.7b",
    )
    with manager._lock:
        job = manager._job(job_id)
        job["status"] = "running"
        job["entities"][0]["status"] = "running"
        manager._emit_locked(job, "entity_started", entity_id="node-a")

    restored = FeatureJobManager(
        extractor=lambda source, **kwargs: calls.append(source),
        persistence=store,
        auto_start=True,
    )

    snapshot = restored.get_job(job_id)
    assert snapshot["status"] == "interrupted"
    assert snapshot["entities"][0]["status"] == "interrupted"
    assert calls == []


def test_job_locks_provider_connection_and_profile_snapshots():
    captured = {}

    def extractor(source, **kwargs):
        captured.update(kwargs)
        return []

    manager = FeatureJobManager(extractor=extractor, auto_start=False)
    job_id = manager.create_job(
        {"summary": {}, "risk_entities": [entity("node-a", 90)]},
        model="remote-model",
        model_profile_id="remote-profile",
        provider="openai_compatible",
        connection_snapshot={"connection_id": "remote", "provider": "openai_compatible", "base_url": "https://example/v1"},
        profile_snapshot={"profile_id": "remote-profile", "model": "remote-model"},
    )

    manager.run_job(job_id)
    snapshot = manager.get_job(job_id)

    assert snapshot["provider"] == "openai_compatible"
    assert snapshot["connection_snapshot"]["connection_id"] == "remote"
    assert captured["connection_snapshot"]["base_url"] == "https://example/v1"
    assert captured["profile_snapshot"]["profile_id"] == "remote-profile"
