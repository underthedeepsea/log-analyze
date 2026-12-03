from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Mapping

from logrisk.ai_harness.cache import AICache, cache_signature, safe_generation_options
from logrisk.approval_dedup import approval_identity
from logrisk.ai_harness.evidence_builder import (
    build_feature_evidence,
    evidence_hash,
    sanitized_templates,
)
from logrisk.ai_harness.evaluator import evaluate_feature_output
from logrisk.ai_harness.model_client import ModelClient, ModelClientError
from logrisk.ai_harness.model_profile import ModelProfile, ModelProfileRegistry
from logrisk.ai_harness.prompt_registry import PromptRegistry, PromptTemplate
from logrisk.ai_harness.providers.ollama import OllamaModelClient
from logrisk.ai_harness.trace_logger import AITraceLogger
from logrisk.ai_harness.usage_accounting import mark_model_validation, public_usage, reset_client_metadata, run_model_attempt
from logrisk.feature_semantic_partition import partition_feature_by_semantics


DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
FEATURE_PROMPT_ID = "feature_extract_v3_compact_strict_json_en"
ROOT = Path(__file__).resolve().parents[2]
PROMPT_REGISTRY = PromptRegistry(ROOT / "prompts", ROOT / "configs" / "ai_harness.yaml")
MODEL_PROFILES = ModelProfileRegistry(ROOT / "configs" / "model_profiles.yaml")
TRACE_LOGGER = AITraceLogger()
AI_CACHE = AICache(ROOT / "state" / "ai_cache.json")
IMPORTANCE_LEVELS = {"critical", "high", "medium", "low"}

FEATURE_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "features": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "feature_type": {"type": "string"},
                    "title": {"type": "string"},
                    "summary": {"type": "string"},
                    "importance": {"type": "string", "enum": sorted(IMPORTANCE_LEVELS)},
                    "template_hashes": {"type": "array", "items": {"type": "string"}},
                    "components": {"type": "array", "items": {"type": "string"}},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "selection_reason": {"type": "string"},
                },
                "required": [
                    "feature_type",
                    "title",
                    "summary",
                    "importance",
                    "template_hashes",
                    "components",
                    "tags",
                    "selection_reason",
                ],
                "additionalProperties": False,
            },
        },
    },
    "required": ["features"],
    "additionalProperties": False,
}
FEATURE_RESPONSE_SCHEMA_DIGEST = hashlib.sha256(
    json.dumps(FEATURE_RESPONSE_SCHEMA, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()


class FeatureExtractionError(RuntimeError):
    """Raised when a model provider cannot return valid feature candidates."""


class FeatureConfigurationError(FeatureExtractionError):
    """A fixed extraction setting prevents the job from using this request."""


def resolve_feature_profile(
    registry: ModelProfileRegistry, profile_id: str | None, snapshot: Mapping[str, Any] | None,
) -> ModelProfile:
    if snapshot is None:
        try:
            return registry.get(profile_id)
        except (KeyError, ValueError) as exc:
            raise FeatureConfigurationError(str(exc)) from exc
    if not isinstance(snapshot, Mapping):
        raise FeatureConfigurationError("模型 Profile 快照无效")
    try:
        return registry.from_snapshot(dict(snapshot))
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise FeatureConfigurationError("模型 Profile 快照无效") from exc


def _validate_base_url(base_url: str) -> str:
    try:
        return OllamaModelClient._validate_base_url(base_url)
    except ModelClientError as exc:
        raise FeatureExtractionError(str(exc)) from exc


def _write_trace(
    *,
    prompt: PromptTemplate,
    evidence: Dict[str, Any],
    provider: str,
    model: str,
    job_id: str | None,
    raw_output: str,
    parsed_output: Dict[str, Any] | None,
    validation_result: Dict[str, Any],
    evaluator_result: Dict[str, Any] | None = None,
    latency_ms: int,
    status: str,
    model_profile: ModelProfile | None = None,
    evidence_meta: Any | None = None,
    model_options: dict[str, Any] | None = None,
    usage: dict[str, Any] | None = None,
    connection_snapshot: dict[str, Any] | None = None,
) -> str | None:
    trace_id = str(uuid.uuid4())
    try:
        TRACE_LOGGER.append({
            "trace_id": trace_id,
            "job_id": job_id,
            "candidate_id": None,
            "entity_type": evidence.get("entity", {}).get("type"),
            "entity_id": evidence.get("entity", {}).get("id"),
            "prompt_id": prompt.prompt_id,
            "prompt_hash": prompt.sha256,
            "prompt_path": prompt.path,
            "provider": provider,
            "model": model,
            "model_profile_id": model_profile.profile_id if model_profile else None,
            "parameter_size": model_profile.parameter_size if model_profile else None,
            "context_window_tokens": model_profile.context_window_tokens if model_profile else None,
            "recommended_input_tokens": model_profile.recommended_input_tokens if model_profile else None,
            "max_output_tokens": model_profile.max_output_tokens if model_profile else None,
            "thinking_enabled": model_profile.thinking.enabled if model_profile else None,
            "model_options": model_options or {},
            "context_budget": model_profile.evidence_budget.__dict__ if model_profile else {},
            "evidence_build_meta": evidence_meta.__dict__ if evidence_meta else {},
            "input_evidence_hash": evidence_hash(evidence),
            "input_evidence": evidence,
            "raw_output": raw_output,
            "parsed_output": parsed_output or {},
            "validation_result": validation_result,
            "evaluator_result": evaluator_result or {"passed": False, "errors": [], "warnings": [], "score": 0.0, "rule_results": []},
            "usage": usage or {},
            "estimated_cost": model_profile.estimate_cost(usage or {}) if model_profile else None,
            "connection_snapshot": connection_snapshot or {},
            "latency_ms": latency_ms,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": status,
        })
        return trace_id
    except Exception:
        return None


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FeatureExtractionError(f"特征字段 {field} 必须是非空字符串")
    return value.strip()


def _string_list(value: Any, field: str, allow_empty: bool = True) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise FeatureExtractionError(f"特征字段 {field} 必须是字符串数组")
    result = list(dict.fromkeys(item.strip() for item in value))
    if not allow_empty and not result:
        raise FeatureExtractionError(f"特征字段 {field} 不能为空")
    return result


def _validate_model_feature(value: Any, known_hashes: set[str]) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise FeatureExtractionError("候选特征必须是 JSON object")
    required = (
        "feature_type",
        "title",
        "summary",
        "importance",
        "template_hashes",
        "components",
        "tags",
        "selection_reason",
    )
    for field in required:
        if field not in value:
            raise FeatureExtractionError(f"候选特征缺少字段 {field}")

    importance = _string(value["importance"], "importance")
    if importance not in IMPORTANCE_LEVELS:
        raise FeatureExtractionError("特征字段 importance 无效")
    template_hashes = _string_list(value["template_hashes"], "template_hashes", allow_empty=False)
    unknown = set(template_hashes) - known_hashes
    if unknown:
        raise FeatureExtractionError(f"候选特征引用未知 template_hash: {sorted(unknown)}")

    return {
        "feature_type": _string(value["feature_type"], "feature_type"),
        "title": _string(value["title"], "title"),
        "summary": _string(value["summary"], "summary"),
        "importance": importance,
        "template_hashes": template_hashes,
        "components": _string_list(value["components"], "components"),
        "tags": _string_list(value["tags"], "tags"),
        "selection_reason": _string(value["selection_reason"], "selection_reason"),
    }


def _validate_unique_template_assignments(features: list[Dict[str, Any]]) -> None:
    owners: dict[str, int] = {}
    duplicates: set[str] = set()
    for index, feature in enumerate(features):
        for template_hash in feature["template_hashes"]:
            if template_hash in owners:
                duplicates.add(template_hash)
            else:
                owners[template_hash] = index
    if duplicates:
        raise FeatureExtractionError(
            "同一次模型输出重复分配 template_hash: " + ", ".join(sorted(duplicates))
        )


def _candidate_id(entity: Dict[str, Any], feature: Dict[str, Any]) -> str:
    material = "|".join([
        str(entity.get("cluster") or ""),
        str(entity.get("entity_type") or ""),
        str(entity.get("entity_id") or ""),
        str(entity.get("window_start") or ""),
        feature["feature_type"],
        ",".join(sorted(feature["template_hashes"])),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


def _attach_source_facts(
    entity: Dict[str, Any],
    feature: Dict[str, Any],
    model: str,
    provider: str = "ollama",
) -> Dict[str, Any]:
    source_by_hash = {
        str(template.get("template_hash")): template
        for template in sanitized_templates(entity)
    }
    sources = [source_by_hash[template_hash] for template_hash in feature["template_hashes"]]
    first_seen = [source.get("first_seen") for source in sources if source.get("first_seen")]
    last_seen = [source.get("last_seen") for source in sources if source.get("last_seen")]
    attached = {
        "candidate_id": _candidate_id(entity, feature),
        "status": "pending",
        "reviewer_note": "",
        "approved_at": None,
        "cluster": entity.get("cluster"),
        "entity": {"type": entity.get("entity_type"), "id": entity.get("entity_id")},
        "window_start": entity.get("window_start"),
        "window_end": entity.get("window_end"),
        "risk_score": entity.get("risk_score"),
        "risk_level": entity.get("risk_level"),
        "affected_entities": entity.get("affected_entities") or [],
        **feature,
        "occurrence_count": sum(int(source.get("count") or 0) for source in sources),
        "time_range": {
            "first_seen": min(first_seen) if first_seen else entity.get("window_start"),
            "last_seen": max(last_seen) if last_seen else entity.get("window_end"),
        },
        "source_templates": sources,
        "provider": provider,
        "model": model,
    }
    identity = approval_identity(attached, entity)
    attached.update(identity)
    attached["problem_resolution"] = {
        "confidence": identity["resolution_confidence"],
        "semantic_safe": bool(identity["semantic_safe"]),
        "ambiguity": bool(identity["ambiguity"]),
        "evidence_source": identity["resolution_source"],
        "matched_rule": identity["matched_rule"],
        "supporting_codes": list(identity["supporting_codes"]),
        "subtype": identity["subtype"],
        "missing_selected_ids": identity.get("missing_selected_ids") or [],
        "unresolved_selected_ids": identity.get("unresolved_selected_ids") or [],
    }
    return attached


def _request_features(
    entity: Dict[str, Any],
    model: str,
    base_url: str,
    timeout: float,
    model_client: ModelClient | None = None,
    prompt_id: str | None = None,
    job_id: str | None = None,
    cache_enabled: bool = True,
    model_profile: ModelProfile | None = None,
    provider: str = "ollama",
    prompt_template: PromptTemplate | None = None,
    connection_snapshot: dict[str, Any] | None = None,
    ledger_repository: Any | None = None,
    analysis_run_id: str | None = None,
    analysis_member_id: str | None = None,
    environment: str = "production",
    scope_key: str = "default",
) -> tuple[list[Dict[str, Any]], list[Dict[str, Any]], str | None, Dict[str, Any], bool, Dict[str, Any]]:
    prompt = prompt_template or PROMPT_REGISTRY.load(prompt_id)
    if model_profile:
        evidence, evidence_meta = build_feature_evidence(
            entity,
            budget=model_profile.evidence_budget,
            model_profile_id=model_profile.profile_id,
            return_meta=True,
        )
        model_options = safe_generation_options(model_profile.build_model_options())
    else:
        evidence, evidence_meta = build_feature_evidence(entity, return_meta=True)
        model_options = {"temperature": 0}
    signature = cache_signature(
        evidence_hash(evidence),
        prompt.sha256,
        provider,
        model,
        model_profile.thinking.enabled if model_profile else None,
        generation_options=model_options,
        schema_digest=FEATURE_RESPONSE_SCHEMA_DIGEST,
    )
    messages = [
        {"role": "system", "content": prompt.content},
        {"role": "user", "content": json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))},
    ]
    start = time.perf_counter()
    cache_hit = False
    client = model_client or OllamaModelClient(base_url)
    model_output = AI_CACHE.get(signature) if cache_enabled else None
    call_usage: dict[str, Any] = {}
    if model_output is None:
        try:
            caller_id = analysis_member_id or job_id or str(entity.get("entity_id") or "unknown")
            request_id = hashlib.sha256(
                json.dumps(
                    {
                        "caller": caller_id,
                        "entity": entity.get("entity_id"),
                        "entity_type": entity.get("entity_type"),
                        "evidence_hash": evidence_hash(evidence),
                        "provider": provider,
                        "model": model,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            model_output = run_model_attempt(
                client,
                messages,
                FEATURE_RESPONSE_SCHEMA,
                model=model,
                timeout=timeout,
                options=model_options,
                ledger_repository=ledger_repository,
                analysis_run_id=analysis_run_id,
                environment=environment,
                scope_key=scope_key,
                provider=provider,
                caller_kind="feature_extractor",
                caller_id=caller_id,
                logical_call_id=f"feature_extractor:{request_id}",
            )
            call_usage = public_usage(client)
        except ModelClientError as exc:
            _write_trace(
                prompt=prompt,
                evidence=evidence,
                provider=provider,
                model=model,
                job_id=job_id,
                raw_output=exc.raw_output,
                parsed_output=None,
                validation_result={"valid": False, "errors": [str(exc)], "warnings": []},
                latency_ms=int((time.perf_counter() - start) * 1000),
                status=exc.status,
                model_profile=model_profile,
                evidence_meta=evidence_meta,
                model_options=model_options,
                usage=public_usage(client),
                connection_snapshot=connection_snapshot,
            )
            raise FeatureExtractionError(str(exc)) from exc
    else:
        cache_hit = True
        # The cache stores model JSON only; validation/evaluator still run below.

    if not isinstance(model_output, dict) or not isinstance(model_output.get("features"), list):
        if not cache_hit:
            mark_model_validation("invalid")
        _write_trace(
            prompt=prompt,
            evidence=evidence,
            provider=provider,
            model=model,
            job_id=job_id,
            raw_output=json.dumps(model_output, ensure_ascii=False),
            parsed_output=model_output if isinstance(model_output, dict) else {},
            validation_result={"valid": False, "errors": ["missing_features"], "warnings": []},
            latency_ms=int((time.perf_counter() - start) * 1000),
            status="validation_failed",
            model_profile=model_profile,
            evidence_meta=evidence_meta,
            model_options=model_options,
            usage=call_usage,
            connection_snapshot=connection_snapshot,
        )
        raise FeatureExtractionError("模型特征响应缺少 features 数组")

    known_hashes = {
        str(template.get("template_hash"))
        for template in evidence["templates"]
        if template.get("template_hash")
    }
    try:
        features = [_validate_model_feature(feature, known_hashes) for feature in model_output["features"]]
        _validate_unique_template_assignments(features)
    except FeatureExtractionError as exc:
        if not cache_hit:
            mark_model_validation("invalid")
        _write_trace(
            prompt=prompt,
            evidence=evidence,
            provider=provider,
            model=model,
            job_id=job_id,
            raw_output=json.dumps(model_output, ensure_ascii=False),
            parsed_output=model_output,
            validation_result={"valid": False, "errors": [str(exc)], "warnings": []},
            latency_ms=int((time.perf_counter() - start) * 1000),
            status="validation_failed",
            model_profile=model_profile,
            evidence_meta=evidence_meta,
            model_options=model_options,
            usage=call_usage,
            connection_snapshot=connection_snapshot,
        )
        raise
    evaluator_results = [
        evaluate_feature_output(feature=feature, entity=entity, evidence=evidence)
        for feature in features
    ]
    failed_evaluations = [result for result in evaluator_results if not result.get("passed")]
    evaluator_summary = {
        "passed": not failed_evaluations,
        "errors": [error for result in failed_evaluations for error in result.get("errors", [])],
        "warnings": [warning for result in evaluator_results for warning in result.get("warnings", [])],
        "score": min((float(result.get("score") or 0.0) for result in evaluator_results), default=1.0),
        "rule_results": [rule for result in evaluator_results for rule in result.get("rule_results", [])],
    }
    if failed_evaluations:
        if not cache_hit:
            mark_model_validation("evaluator_failed")
        _write_trace(
            prompt=prompt,
            evidence=evidence,
            provider=provider,
            model=model,
            job_id=job_id,
            raw_output=json.dumps(model_output, ensure_ascii=False),
            parsed_output=model_output,
            validation_result={"valid": True, "errors": [], "warnings": []},
            evaluator_result=evaluator_summary,
            latency_ms=int((time.perf_counter() - start) * 1000),
            status="evaluator_failed",
            model_profile=model_profile,
            evidence_meta=evidence_meta,
            model_options=model_options,
            usage=call_usage,
            connection_snapshot=connection_snapshot,
        )
        raise FeatureExtractionError("Evaluator 拦截模型输出: " + (evaluator_summary["errors"][0] if evaluator_summary["errors"] else "质量门禁未通过"))
    if not cache_hit:
        mark_model_validation("valid")
    trace_id = _write_trace(
        prompt=prompt,
        evidence=evidence,
        provider=provider,
        model=model,
        job_id=job_id,
        raw_output=json.dumps(model_output, ensure_ascii=False),
        parsed_output=model_output,
        validation_result={"valid": True, "errors": [], "warnings": []},
        evaluator_result=evaluator_summary,
        latency_ms=int((time.perf_counter() - start) * 1000),
        status="cache_hit" if cache_hit else "success",
        model_profile=model_profile,
        evidence_meta=evidence_meta,
        model_options=model_options,
        usage=call_usage,
        connection_snapshot=connection_snapshot,
    )
    if cache_enabled and not cache_hit:
        AI_CACHE.set(signature, model_output)
    return features, evaluator_results, trace_id, evaluator_summary, cache_hit, {
        "prompt_id": prompt.prompt_id,
        "prompt_hash": prompt.sha256,
        "evidence_hash": evidence_hash(evidence),
        "latency_ms": int((time.perf_counter() - start) * 1000),
    }


def extract_features_for_entity(
    entity: Dict[str, Any],
    model: str | None = None,
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 120,
    model_client: ModelClient | None = None,
    prompt_id: str | None = None,
    job_id: str | None = None,
    cache_enabled: bool = True,
    model_profile_id: str | None = None,
    profile_config_path: str | Path | None = None,
    provider: str = "ollama",
    model_profile: ModelProfile | None = None,
    prompt_template: PromptTemplate | None = None,
    connection_snapshot: dict[str, Any] | None = None,
    prompt_snapshot: Mapping[str, Any] | None = None,
    profile_snapshot: Mapping[str, Any] | None = None,
    ledger_repository: Any | None = None,
    analysis_run_id: str | None = None,
    analysis_member_id: str | None = None,
    environment: str = "production",
    scope_key: str = "default",
) -> list[Dict[str, Any]]:
    if profile_snapshot is not None or model_profile is None:
        registry = ModelProfileRegistry(profile_config_path) if profile_config_path else MODEL_PROFILES
        profile = resolve_feature_profile(registry, model_profile_id, profile_snapshot)
    else:
        profile = model_profile
    if prompt_snapshot is not None:
        if not isinstance(prompt_snapshot, Mapping):
            raise FeatureConfigurationError("Prompt 快照无效")
        try:
            locked_prompt = PromptTemplate(**dict(prompt_snapshot))
        except (TypeError, ValueError) as exc:
            raise FeatureConfigurationError("Prompt 快照无效") from exc
        expected_prompt_id = prompt_id or profile.default_prompt_id or FEATURE_PROMPT_ID
        if locked_prompt.prompt_id != expected_prompt_id:
            raise FeatureConfigurationError("Prompt 快照 ID 不匹配")
        if not isinstance(locked_prompt.content, str):
            raise FeatureConfigurationError("Prompt 快照无效")
        if hashlib.sha256(locked_prompt.content.encode("utf-8")).hexdigest() != locked_prompt.sha256:
            raise FeatureConfigurationError("Prompt 快照哈希不匹配")
        prompt_template = locked_prompt
    resolved_model = profile.model if profile_snapshot is not None else (model or profile.model)
    if not resolved_model or not resolved_model.strip():
        raise FeatureConfigurationError("必须指定模型")
    if timeout <= 0:
        raise FeatureConfigurationError("模型 timeout 必须大于 0")
    normalized_url = _validate_base_url(base_url)
    model_name = resolved_model.strip()
    selected_prompt = prompt_id or profile.default_prompt_id or FEATURE_PROMPT_ID
    features, request_evaluator_results, trace_id, evaluator_summary, cache_hit, request_meta = _request_features(
        entity,
        model_name,
        normalized_url,
        timeout,
        model_client,
        selected_prompt,
        job_id,
        cache_enabled,
        profile,
        provider,
        prompt_template,
        connection_snapshot,
        ledger_repository,
        analysis_run_id,
        analysis_member_id,
        environment,
        scope_key,
    )
    attached = [
        (_attach_source_facts(entity, child, model_name, provider), request_evaluator_result)
        for feature, request_evaluator_result in zip(features, request_evaluator_results)
        for child in partition_feature_by_semantics(entity, feature)
    ]
    final_evidence = {
        "entity": {"type": entity.get("entity_type"), "id": entity.get("entity_id")},
        "affected_entities": entity.get("affected_entities") or [],
        "templates": sanitized_templates(entity),
    }
    for feature, request_evaluator_result in attached:
        final_evaluator_result = evaluate_feature_output(
            feature=feature,
            entity=entity,
            evidence=final_evidence,
            final_candidate=True,
        )
        candidate_evaluator_result = {
            "passed": bool(request_evaluator_result.get("passed")) and bool(final_evaluator_result.get("passed")),
            "errors": [*request_evaluator_result.get("errors", []), *final_evaluator_result.get("errors", [])],
            "warnings": [*request_evaluator_result.get("warnings", []), *final_evaluator_result.get("warnings", [])],
            "score": min(float(request_evaluator_result.get("score") or 0.0), float(final_evaluator_result.get("score") or 0.0)),
            "rule_results": [*request_evaluator_result.get("rule_results", []), *final_evaluator_result.get("rule_results", [])],
        }
        feature["prompt_id"] = request_meta["prompt_id"]
        feature["prompt_hash"] = request_meta["prompt_hash"]
        feature["evidence_hash"] = request_meta["evidence_hash"]
        feature["latency_ms"] = request_meta["latency_ms"]
        feature["trace_id"] = trace_id
        feature["evaluator_result"] = candidate_evaluator_result
        if not candidate_evaluator_result["passed"]:
            identity = approval_identity(feature, entity)
            feature.update(identity)
            feature["problem_resolution"] = {
                "confidence": identity["resolution_confidence"],
                "semantic_safe": bool(identity["semantic_safe"]),
                "ambiguity": bool(identity["ambiguity"]),
                "evidence_source": identity["resolution_source"],
                "matched_rule": identity["matched_rule"],
                "supporting_codes": list(identity["supporting_codes"]),
                "subtype": identity["subtype"],
                "missing_selected_ids": identity.get("missing_selected_ids") or [],
                "unresolved_selected_ids": identity.get("unresolved_selected_ids") or [],
            }
        feature["cache_hit"] = cache_hit
        feature["model_profile_id"] = profile.profile_id
        feature["parameter_size"] = profile.parameter_size
        feature["thinking_enabled"] = profile.thinking.enabled
        feature["context_budget"] = profile.evidence_budget.__dict__
    return [feature for feature, _ in attached]


def generate_feature_candidates(
    entities: list[Dict[str, Any]],
    model: str | None = None,
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 120,
    min_score: float = 40,
    model_client: ModelClient | None = None,
    prompt_id: str | None = None,
    job_id: str | None = None,
    cache_enabled: bool = True,
    model_profile_id: str | None = None,
    profile_config_path: str | Path | None = None,
    provider: str = "ollama",
    model_profile: ModelProfile | None = None,
    ledger_repository: Any | None = None,
    analysis_run_id: str | None = None,
    analysis_member_id: str | None = None,
    environment: str = "production",
    scope_key: str = "default",
) -> list[Dict[str, Any]]:
    results = []
    for entity in entities:
        if float(entity.get("risk_score") or 0) < min_score:
            continue
        results.extend(extract_features_for_entity(
            entity,
            model,
            base_url,
            timeout,
            model_client,
            prompt_id,
            job_id,
            cache_enabled,
            model_profile_id,
            profile_config_path,
            provider,
            model_profile,
            ledger_repository=ledger_repository,
            analysis_run_id=analysis_run_id,
            analysis_member_id=analysis_member_id,
            environment=environment,
            scope_key=scope_key,
        ))
    return results
