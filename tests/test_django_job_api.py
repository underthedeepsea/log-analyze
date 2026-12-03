from __future__ import annotations

import json
import os
from io import BytesIO
from pathlib import Path

import django
import pytest
from django.test import Client, override_settings
from django.core.management import call_command


os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.django_test_project.settings")
django.setup()


def _result() -> dict[str, object]:
    return {
        "summary": {"total_raw_logs": 1},
        "risk_entities": [{
            "entity_id": "node-1",
            "entity_type": "node",
            "cluster": "prod-a",
            "risk_score": 80,
            "risk_level": "high",
            "window_start": "2026-08-03T00:00:00+00:00",
            "window_end": "2026-08-03T00:05:00+00:00",
            "top_templates": [{"template_hash": "hash-1", "count": 1}],
            "affected_entities": [],
        }],
    }


def test_django_expert_opinions_route_delegates_read_to_facade(monkeypatch) -> None:
    from logrisk.application.api import ApiResult
    from logrisk_django.views import jobs

    class Facade:
        def feature_expert_opinions(self, job_id, candidate_id):
            assert (job_id, candidate_id) == ("job-a", "candidate-a")
            return ApiResult(200, {"candidate_id": candidate_id, "opinions": []})

    monkeypatch.setattr(jobs, "get_facade", lambda: Facade())
    response = Client().get("/api/jobs/job-a/features/candidate-a/expert-opinions")
    assert response.status_code == 200
    assert response.json()["candidate_id"] == "candidate-a"


def _config(tmp_path: Path, resolver: str) -> dict[str, object]:
    return {
        "project_root": str(Path(__file__).resolve().parents[1]),
        "state_root": str(tmp_path / "state"),
        "output_root": str(tmp_path / "output"),
        "database_provider": "sqlite",
        "shared_root": str(tmp_path / "shared"),
        "airflow_base_url": "http://127.0.0.1:18080",
        "airflow_dag_id": "logrisk_analysis",
        "identity_resolver": resolver,
        "write_roles": ["logrisk:operator"],
    }


def test_django_job_is_durable_when_airflow_trigger_fails(tmp_path, monkeypatch) -> None:
    from logrisk.orchestration.airflow import AirflowOrchestratorError
    from logrisk_django.service_factory import clear_cached_container, get_container
    from logrisk_django.views import jobs

    class FailingAirflow:
        def trigger(self, *_args: object):
            raise AirflowOrchestratorError("Airflow 不可用", code="airflow_unavailable", status_code=503)

    monkeypatch.setattr(jobs, "get_airflow_orchestrator", lambda: FailingAirflow())
    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        response = Client().post("/api/jobs", data={"result": _result(), "model_profile_id": "qwen3_1_7b_fast"}, content_type="application/json")
        container = get_container()
        run = container.orchestration.for_job(response.json()["job_id"])
        clear_cached_container()

    assert response.status_code == 503
    assert run and run["status"] == "dispatch_failed"
    assert run["error_code"] == "airflow_unavailable"


def test_django_job_dispatches_after_persisting_with_authenticated_pacas_identity(tmp_path, monkeypatch) -> None:
    import logrisk.feature_extractor_ollama as feature_extractor
    from logrisk.orchestration.airflow import AirflowRun
    from logrisk_django.service_factory import clear_cached_container, get_container
    from logrisk_django.views import jobs

    requests = []

    def opener(request, timeout):
        requests.append((request.full_url, request.data, timeout))
        if len(requests) == 1:
            raise TimeoutError("fixture")
        return BytesIO(json.dumps({"message": {"content": json.dumps({"features": []})}}).encode())

    monkeypatch.setattr("logrisk.ai_harness.providers.ollama.urlopen", opener)
    # The configured worker installs its container's stores in the extractor module.
    for key in ("PROMPT_REGISTRY", "TRACE_LOGGER", "AI_CACHE"):
        monkeypatch.setattr(feature_extractor, key, getattr(feature_extractor, key))

    class ReadyAirflow:
        dag_id = "logrisk_analysis"

        def trigger(self, job_id: str, orchestration_run_id: str, request_id: str) -> AirflowRun:
            assert orchestration_run_id.startswith("orchestration-")
            assert request_id == "request-django-test"
            return AirflowRun("logrisk__" + job_id, "queued", job_id, orchestration_run_id, request_id)

    monkeypatch.setattr(jobs, "get_airflow_orchestrator", lambda: ReadyAirflow())
    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        response = Client().post(
            "/api/jobs", data={"result": _result(), "model_profile_id": "qwen3_1_7b_fast",
                               "retry_count": "10", "cache_enabled": False}, content_type="application/json",
        )
        run = get_container().orchestration.for_job(response.json()["job_id"])
        manager = get_container().feature_jobs
        manager.run_job(response.json()["job_id"])
        snapshot = manager.get_job(response.json()["job_id"])
        clear_cached_container()

    assert len(requests) == 2 and requests[0] == requests[1]
    assert snapshot["retry_count"] == 10 and snapshot["status"] == "completed"
    assert response.status_code == 202
    assert run and run["status"] == "dispatched"
    assert run["actor"] == "pacas-alice"


def test_django_rejects_invalid_retries_before_creating_or_dispatching_job(tmp_path, monkeypatch):
    from logrisk_django.service_factory import clear_cached_container, get_container
    from logrisk_django.views import jobs

    monkeypatch.setattr(jobs, "get_airflow_orchestrator", lambda: pytest.fail("unexpected dispatch"))
    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        for invalid in [11, 50, 1.5, True]:
            response = Client().post("/api/jobs", data={"result": _result(), "retry_count": invalid},
                                     content_type="application/json")
            assert response.status_code == 422
            assert response.json()["code"] == "invalid_retry_count"
        assert get_container().feature_jobs.list_jobs() == []
        clear_cached_container()


def test_configured_worker_stops_on_invalid_locked_profile_before_model(tmp_path, monkeypatch):
    from logrisk_django.service_factory import clear_cached_container, get_container

    monkeypatch.setattr("logrisk.application.container.create_model_client", lambda *_: pytest.fail("unexpected provider"))
    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        manager = get_container().feature_jobs
        job_id = manager.create_job(_result(), model="test", profile_snapshot={"profile_id": "broken"}, retry_count=3)
        manager.run_job(job_id)
        record = manager.get_job(job_id)["entities"][0]
        assert record["status"] == "failed" and "Profile 快照" in record["error"]
        assert all(e["type"] != "entity_retrying" for e in manager.list_events(job_id))
        clear_cached_container()


def test_django_job_write_fails_closed_without_authenticated_identity(tmp_path) -> None:
    from logrisk_django.service_factory import clear_cached_container

    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.AnonymousIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        response = Client().post("/api/jobs", data={"result": _result(), "model_profile_id": "qwen3_1_7b_fast"}, content_type="application/json")
        clear_cached_container()

    assert response.status_code == 403
    assert response.json()["code"] == "runtime_identity_required"


def test_django_job_detail_reads_the_latest_persisted_job_state(tmp_path) -> None:
    from logrisk_django.service_factory import clear_cached_container, get_container

    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        job_id = get_container().feature_jobs.create_job(_result(), model="test-model")
        response = Client().get(f"/api/jobs/{job_id}")
        clear_cached_container()

    assert response.status_code == 200
    assert response.json()["job_id"] == job_id
    assert response.json()["status"] == "queued"


def test_django_job_events_replay_persisted_events_as_sse(tmp_path) -> None:
    from logrisk_django.service_factory import clear_cached_container, get_container

    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        call_command("logrisk_migrate", "--json")
        job_id = get_container().feature_jobs.create_job(_result(), model="test-model")
        response = Client().get(f"/api/jobs/{job_id}/events?cursor=0")
        body = b"".join(response.streaming_content).decode("utf-8")
        clear_cached_container()

    assert response.status_code == 200
    assert response["Content-Type"].startswith("text/event-stream")
    assert "event: job_created" in body
    assert "data:" in body


@pytest.mark.parametrize("fixed_configuration", ["disabled-profile", "missing-connection"])
def test_real_worker_does_not_retry_fixed_legacy_configuration(tmp_path, monkeypatch, fixed_configuration):
    from logrisk_django.service_factory import clear_cached_container, get_container

    monkeypatch.setattr("logrisk.application.container.create_model_client", lambda *_: pytest.fail("unexpected provider"))
    with override_settings(LOGRISK=_config(tmp_path, "tests.django_test_project.resolver.OperatorIdentityResolver")):
        clear_cached_container()
        try:
            call_command("logrisk_migrate", "--json")
            container = get_container()
            manager = container.feature_jobs
            profile_id = container.model_profiles.default_profile_id
            overrides = {"model_profile_id": profile_id}
            expected = profile_id
            if fixed_configuration == "missing-connection":
                profile = container.model_profiles.get().public_dict()
                profile["connection_id"] = "retired-review-connection"
                overrides = {"profile_snapshot": profile}
                expected = "retired-review-connection"
            job_id = manager.create_job(_result(), model="fixture", retry_count=10, **overrides)
            if fixed_configuration == "disabled-profile":
                profile = container.model_profiles.get(profile_id).public_dict()
                profile["enabled"] = False
                with pytest.raises(ValueError, match="Model profile is disabled"):
                    container.model_profiles.save(profile)
            clear_cached_container()
            new_manager = get_container().feature_jobs
            new_manager.run_job(job_id)
            record = new_manager.get_job(job_id)["entities"][0]
            retries = [item for item in new_manager.list_events(job_id) if item["type"] == "entity_retrying"]
            assert record["status"] == "failed" and expected in record["error"], record
            assert not retries, (fixed_configuration, record["error"], [(item["attempt"], item["error"]) for item in retries])
        finally:
            clear_cached_container()
