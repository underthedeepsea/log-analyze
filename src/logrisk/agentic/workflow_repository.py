from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from itertools import groupby
from typing import Any

from logrisk.database import Database, utc_now

from .errors import AgenticError
from .models import enforce_replay_scope, validate_evidence_scope, validate_run_scope
from .tool_registry import _reject_sensitive
from .workflow_models import CompiledWorkflow


RUNTIME_SNAPSHOT_KEYS = frozenset({"profile_snapshot", "connection_snapshot", "prompt_id", "prompt_sha256"})
OVERVIEW_RUN_ID = re.compile(r"[0-9a-f]{32}")
_OVERVIEW_ROLES = {
    "evidence_specialist": "evidence", "rule_specialist": "rules", "feature_specialist": "feature",
}
_OVERVIEW_CODES = {
    "agent_budget_exhausted", "agent_plan_indeterminate", "agent_rule_reference_changed", "agent_timeout",
    "human_gate_bypass", "workflow_budget_exhausted", "workflow_cancelled", "workflow_dependency_blocked",
    "workflow_gate_evidence_unavailable", "workflow_node_failed", "workflow_retry_exhausted",
    "workflow_runtime_snapshot_invalid", "workflow_timeout",
}
_DEFAULT_OVERVIEW_GRAPH = (
    ("evidence", "evidence_specialist", ()),
    ("rules", "rule_specialist", ()),
    ("feature", "feature_specialist", ("evidence", "rules")),
)


def _overview_time(value: Any) -> str | None:
    try:
        parsed = datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None
    return parsed.isoformat() if parsed.tzinfo else None


def _overview_run(row: Any) -> dict[str, Any]:
    return {
        "run_id": row["workflow_run_id"], "status": row["status"],
        "created_at": _overview_time(row["created_at"]), "updated_at": _overview_time(row["updated_at"]),
    }


@dataclass(frozen=True)
class _ApprovalGate:
    human: dict[str, int] | None = None
    complete: bool = False

    @property
    def pending(self) -> int | None:
        if self.human is not None and (self.complete or self.human["pending"] > 0):
            return self.human["pending"]
        return None


def _display_status(status: str, gate: _ApprovalGate) -> str:
    if status == "awaiting_human" and gate.pending == 0:
        return "completed"
    return status


def _overview_graph(rows: Any) -> list[dict[str, Any]]:
    ids, aliases = {}, Counter()
    for row in rows:
        base = _OVERVIEW_ROLES.get(row["role_id"], "step")
        aliases[base] += 1
        ids[row["node_id"]] = base if aliases[base] == 1 else f"{base}-{aliases[base]}"
    states = {row["node_id"]: row["status"] for row in rows}
    nodes = []
    for row in rows:
        dependencies = [key for key in _decode(row["dependencies_json"], []) if key in ids]
        code = row["error_code"]
        nodes.append({
            "id": ids[row["node_id"]],
            "role": row["role_id"] if row["role_id"] in _OVERVIEW_ROLES else "unknown",
            "depends_on": [ids[key] for key in dependencies],
            "downstream": [],
            "status": row["status"],
            "attempts": int(row["attempt"]),
            "started_at": _overview_time(row["started_at"]),
            "finished_at": _overview_time(row["completed_at"]),
            "used_tool_calls": int(row["used_tool_calls"]),
            "result_code": code if code in _OVERVIEW_CODES else ("failed" if row["status"] == "failed" else None),
            "blocked_by": [ids[key] for key in dependencies if states[key] != "completed"]
            if row["status"] == "pending" else [],
        })
    by_id = {node["id"]: node for node in nodes}
    for node in nodes:
        for key in node["depends_on"]:
            by_id[key]["downstream"].append(node["id"])
    return nodes


def _db_json(database: Database, value: Any) -> Any:
    return value if getattr(database, "provider", "sqlite") == "postgres" else json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _decode(value: Any, default: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(str(value))
    except (TypeError, json.JSONDecodeError):
        return default


def _definition(workflow: CompiledWorkflow) -> dict[str, Any]:
    return {
        "schema_version": workflow.schema_version, "name": workflow.name, "description": workflow.description,
        "nodes": [{
            "node_id": node.node_id, "role_id": node.role_id, "depends_on": list(node.depends_on),
            "allowed_tools": list(node.allowed_tools), "max_steps": node.max_steps,
            "max_tool_calls": node.max_tool_calls, "timeout_seconds": node.timeout_seconds,
        } for node in workflow.nodes],
        "budget": {
            "max_nodes": workflow.budget.max_nodes, "max_concurrency": workflow.budget.max_concurrency,
            "max_tool_calls": workflow.budget.max_tool_calls, "timeout_seconds": workflow.budget.timeout_seconds,
        },
        "retry_policy": {"max_attempts": workflow.max_attempts},
        "topological_order": list(workflow.topological_order),
        "parallel_layers": [list(layer) for layer in workflow.parallel_layers],
    }


def validate_runtime_snapshot(
    value: dict[str, Any] | None,
    *,
    model_profile_id: str,
    prompt_id: str,
) -> dict[str, Any]:
    """Validate the immutable model inputs required by every workflow Run."""
    if not isinstance(value, dict) or set(value) != RUNTIME_SNAPSHOT_KEYS:
        raise AgenticError("工作流必须锁定 Profile、连接和 Prompt 快照", code="workflow_runtime_snapshot_invalid")
    _reject_sensitive(value)
    profile, connection = value.get("profile_snapshot"), value.get("connection_snapshot")
    if not isinstance(profile, dict) or not isinstance(connection, dict):
        raise AgenticError("工作流模型运行快照结构无效", code="workflow_runtime_snapshot_invalid")
    if str(profile.get("profile_id") or "") != str(model_profile_id):
        raise AgenticError("工作流 Profile 快照与任务不一致", code="workflow_runtime_snapshot_invalid")
    if str(value.get("prompt_id") or "") != str(prompt_id):
        raise AgenticError("工作流 Prompt 快照与任务不一致", code="workflow_runtime_snapshot_invalid")
    if str(profile.get("connection_id") or "") != str(connection.get("connection_id") or ""):
        raise AgenticError("工作流连接快照与 Profile 不一致", code="workflow_runtime_snapshot_invalid")
    if not bool(profile.get("enabled", True)):
        raise AgenticError("模型 Profile 已停用", code="workflow_profile_unavailable", status_code=409)
    if not bool(connection.get("enabled")):
        raise AgenticError("模型连接已停用", code="workflow_connection_unavailable", status_code=409)
    provider = str(connection.get("provider") or "")
    if provider == "openai_compatible" and not bool(connection.get("api_key_configured")):
        raise AgenticError("远端模型连接缺少 API Key 环境变量", code="workflow_connection_unavailable", status_code=409)
    if provider == "extension" and not all(dict(connection.get("credential_envs_configured") or {}).values()):
        raise AgenticError("扩展模型连接缺少所需凭据环境变量", code="workflow_connection_unavailable", status_code=409)
    if not str(value.get("prompt_sha256") or "").strip():
        raise AgenticError("工作流 Prompt 哈希不能为空", code="workflow_runtime_snapshot_invalid")
    return {key: value[key] for key in RUNTIME_SNAPSHOT_KEYS}


class WorkflowRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def create_workflow(self, workflow: CompiledWorkflow, *, actor: str, idempotency_key: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            row = connection.execute("SELECT workflow_id FROM agent_workflows WHERE actor=? AND idempotency_key=?", (actor, idempotency_key)).fetchone()
        if row:
            return {**self.get_workflow(str(row["workflow_id"])), "idempotent_replay": True}
        workflow_id, now, definition = uuid.uuid4().hex, utc_now(), _definition(workflow)
        try:
            with self.database.transaction() as connection:
                connection.execute(
                    "INSERT INTO agent_workflows(workflow_id,name,description,definition_json,actor,idempotency_key,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                    (workflow_id, workflow.name, workflow.description, _db_json(self.database, definition), actor, idempotency_key, now, now),
                )
        except Exception:
            with self.database.connect() as connection:
                row = connection.execute("SELECT workflow_id FROM agent_workflows WHERE actor=? AND idempotency_key=?", (actor, idempotency_key)).fetchone()
            if row:
                return {**self.get_workflow(str(row["workflow_id"])), "idempotent_replay": True}
            raise
        return {**self.get_workflow(workflow_id), "idempotent_replay": False}

    def get_workflow(self, workflow_id: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM agent_workflows WHERE workflow_id=?", (workflow_id,)).fetchone()
        if not row:
            raise AgenticError("Agent 工作流不存在", code="workflow_not_found", status_code=404)
        value = dict(row)
        value["definition"] = _decode(value.pop("definition_json"), {})
        return value

    def list_workflows(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute("SELECT workflow_id FROM agent_workflows ORDER BY created_at DESC, workflow_id DESC").fetchall()
        return [self.get_workflow(str(row["workflow_id"])) for row in rows]

    def create_run(self, workflow_id: str, *, source_job_id: str, entity_id: str, entity_type: str,
                   model_profile_id: str, prompt_id: str, actor: str, roles: tuple[str, ...], request_id: str,
                   idempotency_key: str, parent_run_id: str | None = None,
                   evidence_summary: dict[str, Any] | None = None,
                   runtime_snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(evidence_summary or {}, dict):
            raise AgenticError("工作流 Evidence 摘要必须是 object", code="workflow_evidence_invalid")
        source_job_id, entity_id = validate_run_scope(source_job_id, entity_id)
        validate_evidence_scope(
            evidence_summary or {}, source_job_id, entity_id, code="workflow_scope_invalid",
        )
        _reject_sensitive(evidence_summary or {})
        runtime_snapshot = validate_runtime_snapshot(
            runtime_snapshot, model_profile_id=model_profile_id, prompt_id=prompt_id,
        )
        scoped_snapshot = {"evidence_summary": evidence_summary or {}}

        def replay(existing_id: str) -> dict[str, Any]:
            saved = self.get_run(existing_id, for_display=True)
            enforce_replay_scope(saved, source_job_id, entity_id, scoped_snapshot,
                                 code="workflow_idempotency_scope_conflict")
            return {**saved, "idempotent_replay": True}

        with self.database.connect() as connection:
            existing = connection.execute("SELECT workflow_run_id FROM agent_workflow_runs WHERE actor=? AND idempotency_key=?", (actor, idempotency_key)).fetchone()
        if existing:
            return replay(str(existing["workflow_run_id"]))
        definition = dict(self.get_workflow(workflow_id)["definition"])
        definition["evidence_summary"] = dict(evidence_summary or {})
        # Store only the public Profile/Connection snapshot and Prompt hash
        # selected at submission time. The child Agent uses these values rather
        # than resolving mutable configuration again.
        definition.update(runtime_snapshot)
        run_id, now = uuid.uuid4().hex, utc_now()
        try:
            with self.database.transaction() as connection:
                budget, retry = definition["budget"], definition["retry_policy"]
                connection.execute(
                    "INSERT INTO agent_workflow_runs(workflow_run_id,workflow_id,parent_run_id,source_job_id,entity_id,entity_type,model_profile_id,prompt_id,status,max_concurrency,max_tool_calls,used_tool_calls,timeout_seconds,max_attempts,locked_snapshot_json,actor,roles_json,request_id,idempotency_key,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?, 'queued',?,?,0,?,?,?,?,?,?,?,?,?)",
                    (run_id, workflow_id, parent_run_id, source_job_id, entity_id, entity_type, model_profile_id, prompt_id,
                     budget["max_concurrency"], budget["max_tool_calls"], budget["timeout_seconds"], retry["max_attempts"],
                     _db_json(self.database, definition), actor, _db_json(self.database, list(roles)), request_id, idempotency_key, now, now),
                )
                for sequence, node in enumerate(definition["nodes"]):
                    connection.execute(
                        "INSERT INTO agent_workflow_nodes(workflow_run_id,node_id,sequence,role_id,dependencies_json,allowed_tools_json,max_steps,max_tool_calls,timeout_seconds,status,attempt,used_tool_calls,result_summary_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,'pending',0,0,?,?,?)",
                        (run_id, node["node_id"], sequence, node["role_id"], _db_json(self.database, node["depends_on"]),
                         _db_json(self.database, node["allowed_tools"]), node["max_steps"], node["max_tool_calls"], node["timeout_seconds"],
                         _db_json(self.database, {}), now, now),
                    )
                self._append_event(connection, run_id, "workflow_run_created", None, {"status": "queued"}, now)
        except Exception:
            with self.database.connect() as connection:
                existing = connection.execute("SELECT workflow_run_id FROM agent_workflow_runs WHERE actor=? AND idempotency_key=?", (actor, idempotency_key)).fetchone()
            if existing:
                return replay(str(existing["workflow_run_id"]))
            raise
        return {**self.get_run(run_id), "idempotent_replay": False}

    def get_run(self, run_id: str, *, for_display: bool = False) -> dict[str, Any]:
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM agent_workflow_runs WHERE workflow_run_id=?", (run_id,)).fetchone()
            if not row:
                raise AgenticError("Agent 工作流 Run 不存在", code="workflow_run_not_found", status_code=404)
            nodes = connection.execute("SELECT * FROM agent_workflow_nodes WHERE workflow_run_id=? ORDER BY sequence", (run_id,)).fetchall()
            events = connection.execute("SELECT * FROM agent_workflow_events WHERE workflow_run_id=? ORDER BY sequence", (run_id,)).fetchall()
            gate = _ApprovalGate()
            if for_display and row["status"] in {"completed", "awaiting_human"}:
                gate = self._approval_gates(connection, [run_id]).get(run_id, gate)
        value = dict(row)
        if for_display:
            value["status"] = _display_status(value["status"], gate)
            value["pending_candidate_count"] = gate.pending
        value["locked_snapshot"] = _decode(value.pop("locked_snapshot_json"), {})
        value["roles"] = _decode(value.pop("roles_json"), [])
        value["nodes"] = [self._node(node) for node in nodes]
        value["events"] = [self._event(event) for event in events]
        artifacts: list[dict[str, Any]] = []
        for node in value["nodes"]:
            summary = node["result_summary"] or {}
            child_artifacts = summary.get("artifacts") if isinstance(summary, dict) else None
            if isinstance(child_artifacts, list):
                for index, artifact in enumerate(child_artifacts):
                    if not isinstance(artifact, dict):
                        continue
                    payload = artifact.get("payload") if isinstance(artifact.get("payload"), dict) else artifact
                    artifacts.append({
                        "artifact_id": str(artifact.get("artifact_id") or f"{node['node_id']}-artifact-{index}"),
                        "artifact_type": str(artifact.get("artifact_type") or "candidate"),
                        "step_id": node["node_id"], "node_id": node["node_id"], "role_id": node["role_id"],
                        "child_agent_run_id": node["child_agent_run_id"], "payload": payload,
                    })
            elif summary:
                artifacts.append({
                    "artifact_id": f"{node['node_id']}-result", "artifact_type": "node_result",
                    "step_id": node["node_id"], "node_id": node["node_id"], "role_id": node["role_id"],
                    "child_agent_run_id": node["child_agent_run_id"], "payload": summary,
                })
        value["artifacts"] = artifacts
        return value

    def list_runs(self, *, limit: int = 100, workflow_id: str | None = None) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            bounded = max(1, min(int(limit), 500))
            if workflow_id:
                rows = connection.execute("SELECT workflow_run_id FROM agent_workflow_runs WHERE workflow_id=? ORDER BY created_at DESC, workflow_run_id DESC LIMIT ?", (workflow_id, bounded)).fetchall()
            else:
                rows = connection.execute("SELECT workflow_run_id FROM agent_workflow_runs ORDER BY created_at DESC, workflow_run_id DESC LIMIT ?", (bounded,)).fetchall()
        return [self.get_run(str(row["workflow_run_id"]), for_display=True) for row in rows]

    def overview(self, now: str, since: str, *, enabled: bool) -> dict[str, Any]:
        with self.database.connect() as connection:
            runs = [
                _overview_run(row)
                for row in connection.execute(
                    "SELECT workflow_run_id,status,created_at,updated_at FROM agent_workflow_runs WHERE created_at<=? "
                    "ORDER BY created_at DESC,workflow_run_id DESC LIMIT 12",
                    (now,),
                )
                if OVERVIEW_RUN_ID.fullmatch(row["workflow_run_id"])
            ]
            events = dict(
                (row["event_type"], int(row["run_count"]))
                for row in connection.execute(
                    "SELECT event_type,COUNT(DISTINCT workflow_run_id) AS run_count FROM agent_workflow_events "
                    "WHERE created_at>=? AND created_at<=? "
                    "AND event_type IN ('workflow_run_completed','workflow_run_failed','workflow_run_awaiting_human') "
                    "GROUP BY event_type",
                    (since, now),
                )
            )
            # Correct the summaries for runs still carrying the former synthetic wait.
            waiting_events = [row["workflow_run_id"] for row in connection.execute(
                "SELECT DISTINCT e.workflow_run_id FROM agent_workflow_events e "
                "JOIN agent_workflow_runs r ON r.workflow_run_id=e.workflow_run_id "
                "WHERE e.event_type='workflow_run_awaiting_human' AND e.created_at>=? AND e.created_at<=? "
                "AND r.status='awaiting_human'", (since, now),
            )]
            waiting = {run["run_id"] for run in runs if run["status"] == "awaiting_human"}
            gates = self._approval_gates(connection, sorted(waiting.union(waiting_events)))
            for run in runs:
                gate = gates.get(run["run_id"], _ApprovalGate())
                run["status"] = _display_status(run["status"], gate)
                run["pending_candidate_count"] = gate.pending
            corrected = sum(
                gate.complete and gate.human is not None and sum(gate.human.values()) == 0
                for run_id in waiting_events if (gate := gates.get(run_id)) is not None
            )
            if corrected:
                events["workflow_run_awaiting_human"] = max(0, events.get("workflow_run_awaiting_human", 0) - corrected)
                events["workflow_run_completed"] = events.get("workflow_run_completed", 0) + corrected
            started = int(connection.execute(
                "SELECT COUNT(*) FROM agent_workflow_runs WHERE started_at>=? AND started_at<=?", (since, now),
            ).fetchone()[0])
            queued = None
            active_nodes = dict.fromkeys(("queued", "running", "waiting"))
            if enabled:
                queued = int(connection.execute(
                    "SELECT COUNT(*) FROM agent_workflow_runs WHERE status='queued'",
                ).fetchone()[0])
                active_nodes = self._overview_active_nodes(connection)
        has_records = bool(enabled or runs or events or started)
        return {
            "enabled": enabled, "queued": queued, "active_nodes": active_nodes,
            "last_hour": {
                "started": started if has_records else None,
                **{status: events.get(f"workflow_run_{status}", 0) if has_records else None
                   for status in ("completed", "failed", "awaiting_human")},
            },
            "runs": runs,
            "nodes": [
                {"id": node_id, "role": role, "depends_on": list(dependencies)}
                for node_id, role, dependencies in _DEFAULT_OVERVIEW_GRAPH
            ],
        }

    @staticmethod
    def _overview_active_nodes(connection: Any) -> dict[str, int]:
        counts = {"queued": 0, "running": 0, "waiting": 0}
        nodes = connection.execute(
            "SELECT n.workflow_run_id,n.node_id,n.dependencies_json,n.status,r.status AS run_status,n.attempt,r.max_attempts "
            "FROM agent_workflow_nodes n JOIN agent_workflow_runs r ON r.workflow_run_id=n.workflow_run_id "
            "WHERE r.status IN ('queued','running','paused') ORDER BY n.workflow_run_id,n.sequence",
        )
        for _, group in groupby(nodes, key=lambda row: row["workflow_run_id"]):
            rows = list(group)
            finished = {row["node_id"] for row in rows if row["status"] == "completed"}
            for row in rows:
                if row["status"] == "running":
                    counts["running"] += 1
                elif row["status"] == "pending":
                    ready = (
                        row["run_status"] != "paused" and row["attempt"] < row["max_attempts"]
                        and set(_decode(row["dependencies_json"], [])) <= finished
                    )
                    counts["queued" if ready else "waiting"] += 1
        return counts

    def overview_run(self, run_id: str) -> dict[str, Any] | None:
        with self.database.connect() as connection:
            run = connection.execute(
                "SELECT workflow_run_id,status,created_at,updated_at,error_code "
                "FROM agent_workflow_runs WHERE workflow_run_id=?",
                (run_id,),
            ).fetchone()
            if run is None:
                return None
            rows = connection.execute(
                "SELECT n.node_id,n.role_id,n.dependencies_json,n.status,n.attempt,n.used_tool_calls,n.error_code,"
                "n.started_at,n.completed_at,a.run_id AS child_agent_run_id "
                "FROM agent_workflow_nodes n JOIN agent_workflow_runs r ON r.workflow_run_id=n.workflow_run_id "
                f"{self._bound_child_join()} WHERE n.workflow_run_id=? ORDER BY n.sequence",
                (run_id,),
            ).fetchall()
            children = [row["child_agent_run_id"] for row in rows
                        if row["role_id"] == "feature_specialist" and row["child_agent_run_id"]]
            evaluator = self._overview_evaluator(connection, children)
            gate = self._approval_gates(connection, [run_id]).get(run_id, _ApprovalGate())
        human = gate.human
        return {
            **_overview_run(run), "status": _display_status(run["status"], gate),
            "nodes": _overview_graph(rows), "evaluator": evaluator, "human": human,
            "pending_candidate_count": gate.pending,
            "candidate_count": sum(human.values()) if human is not None else None,
            "result_code": run["error_code"] if run["error_code"] in _OVERVIEW_CODES else None,
        }

    def _json_text(self, column: str, key: str) -> str:
        if self.database.provider == "postgres":
            return f"({column}#>>'{{{key.replace('.', ',')}}}')"
        return f"json_extract({column},'$.{key}')"

    def _bound_child_join(self) -> str:
        scope = "evidence_summary.entity_key"
        cluster = "evidence_summary.entity.cluster"
        workflow_key = self._json_text("r.locked_snapshot_json", scope)
        child_key = self._json_text("a.locked_snapshot_json", scope)
        workflow_cluster = self._json_text("r.locked_snapshot_json", cluster)
        child_cluster = self._json_text("a.locked_snapshot_json", cluster)
        return (
            "LEFT JOIN agent_runs a ON a.run_id=n.child_agent_run_id AND a.source_job_id=r.source_job_id "
            "AND a.entity_id=r.entity_id AND a.entity_type=r.entity_type "
            f"AND {self._json_text('a.locked_snapshot_json', 'workflow_run_id')}=n.workflow_run_id "
            f"AND {self._json_text('a.locked_snapshot_json', 'workflow_node_id')}=n.node_id "
            f"AND COALESCE({self._json_text('a.locked_snapshot_json', 'workflow_role_id')},n.role_id)=n.role_id "
            f"AND COALESCE({child_key},'')=COALESCE({workflow_key},'') "
            f"AND COALESCE({child_cluster},'')=COALESCE({workflow_cluster},'')"
        )

    def _approval_gates(
        self, connection: Any, run_ids: list[str], *, lock_candidates: bool = False,
    ) -> dict[str, _ApprovalGate]:
        gates = {}
        # Leave room for other parameters on SQLite and use the same bounded query for overview lists.
        for offset in range(0, len(run_ids), 500):
            batch = run_ids[offset:offset + 500]
            rows = self._approval_rows(connection, batch, lock_candidates=lock_candidates)
            for run_id, group in groupby(rows, key=lambda row: row["workflow_run_id"]):
                gates[run_id] = self._approval_counts(group)
        return gates

    def _approval_rows(self, connection: Any, run_ids: list[str], *, lock_candidates: bool) -> Any:
        keys = ",".join("?" for _ in run_ids)
        scope_key = self._json_text("r.locked_snapshot_json", "evidence_summary.entity_key")
        scope_cluster = self._json_text("r.locked_snapshot_json", "evidence_summary.entity.cluster")
        origin = self._json_text("c.candidate_json", "origin")
        candidate_run = self._json_text("c.candidate_json", "agent_run_id")
        candidate_cluster = self._json_text("c.candidate_json", "cluster")
        candidate_type = self._json_text("c.candidate_json", "entity.type")
        candidate_id = self._json_text("art.payload_json", "candidate_id")
        receipt_id = self._json_text("tc.result_summary_json", "candidate_id")
        step_id = self._json_text("s.result_summary_json", "candidate_id")
        resolution = self._json_text("c.candidate_json", "resolution_type")
        if self.database.provider == "postgres":
            summary = "result_node.result_summary_json"
            artifacts = (
                f"jsonb_array_elements(CASE WHEN jsonb_typeof({summary}->'artifacts')='array' "
                f"THEN {summary}->'artifacts' ELSE '[]'::jsonb END) AS wa(value)"
            )
            artifact = "wa.value"
            count_text = self._json_text("e.attributes_json", "pending_candidate_count")
            terminal_count = (
                f"CASE WHEN jsonb_typeof(e.attributes_json->'pending_candidate_count')='number' "
                f"AND {count_text} ~ '^[0-9]+$' THEN CAST({count_text} AS NUMERIC) END"
            )
            candidate_lock = " FOR UPDATE OF c" if lock_candidates else ""
        else:
            summary = "(CASE WHEN json_valid(result_node.result_summary_json) THEN result_node.result_summary_json ELSE '{}' END)"
            artifacts = (
                f"json_each(CASE WHEN json_type({summary},'$.artifacts')='array' "
                f"THEN json_extract({summary},'$.artifacts') ELSE '[]' END) AS wa"
            )
            artifact = "(CASE WHEN wa.type='object' THEN wa.value ELSE '{}' END)"
            attributes = "(CASE WHEN json_valid(e.attributes_json) THEN e.attributes_json ELSE '{}' END)"
            terminal_count = (
                f"CASE WHEN json_type({attributes},'$.pending_candidate_count')='integer' "
                f"THEN {self._json_text(attributes, 'pending_candidate_count')} END"
            )
            candidate_lock = ""
        summary_child = self._json_text(summary, "child_agent_run_id")
        summary_candidate = self._json_text(artifact, "payload.candidate_id")
        artifact_type = self._json_text(artifact, "artifact_type")
        artifact_child = self._json_text(artifact, "run_id")
        return connection.execute(
            "WITH nodes AS ("
            " SELECT n.workflow_run_id,n.node_id,n.role_id,n.status AS node_status,a.run_id AS child_run_id,"
            " a.status AS child_status,r.source_job_id,r.entity_id,r.entity_type,"
            f" {scope_key} AS entity_key,{scope_cluster} AS cluster"
            " FROM agent_workflow_runs r JOIN agent_workflow_nodes n ON n.workflow_run_id=r.workflow_run_id "
            f" {self._bound_child_join()} WHERE r.workflow_run_id IN ({keys})"
            "), candidates AS ("
            " SELECT n.child_run_id,c.candidate_id,c.status AS candidate_status,"
            f" {resolution} AS resolution_type FROM nodes n JOIN feature_candidates c"
            f" ON c.job_id=n.source_job_id AND c.entity_id=n.entity_id AND {candidate_run}=n.child_run_id"
            f" AND {origin}='agentic' AND COALESCE({candidate_type},n.entity_type)=n.entity_type"
            f" AND (n.cluster IS NULL OR COALESCE({candidate_cluster},'')=n.cluster)"
            " WHERE n.role_id='feature_specialist' AND (n.entity_key IS NULL OR EXISTS ("
            " SELECT 1 FROM feature_job_candidate_entities link WHERE link.job_id=c.job_id"
            " AND link.candidate_id=c.candidate_id AND link.entity_key=n.entity_key))"
            f" {candidate_lock}"
            "), receipts AS ("
            f" SELECT n.child_run_id,{candidate_id} AS candidate_id FROM nodes n JOIN agent_artifacts art"
            " ON art.run_id=n.child_run_id AND art.artifact_type='candidate' WHERE n.role_id='feature_specialist'"
            " UNION"
            f" SELECT n.child_run_id,{receipt_id} AS candidate_id FROM nodes n JOIN agent_tool_calls tc"
            " ON tc.run_id=n.child_run_id AND tc.tool_name='register_feature_candidate' AND tc.status='completed'"
            " WHERE n.role_id='feature_specialist'"
            " UNION"
            f" SELECT n.child_run_id,{step_id} AS candidate_id FROM nodes n JOIN agent_run_steps s"
            " ON s.run_id=n.child_run_id AND s.tool_name='register_feature_candidate' AND s.status='completed'"
            " WHERE n.role_id='feature_specialist'"
            " UNION"
            f" SELECT n.child_run_id,{summary_candidate} AS candidate_id FROM nodes n JOIN agent_workflow_nodes result_node"
            " ON result_node.workflow_run_id=n.workflow_run_id AND result_node.node_id=n.node_id"
            f" CROSS JOIN {artifacts}"
            " WHERE n.role_id='feature_specialist' AND n.node_status='completed'"
            f" AND {summary_child}=n.child_run_id AND {artifact_type}='candidate'"
            f" AND COALESCE({artifact_child},n.child_run_id)=n.child_run_id"
            "), missing AS ("
            " SELECT DISTINCT receipts.child_run_id FROM receipts LEFT JOIN candidates c"
            " ON c.child_run_id=receipts.child_run_id AND c.candidate_id=receipts.candidate_id"
            " WHERE c.candidate_id IS NULL"
            "), terminal_wait AS ("
            f" SELECT e.workflow_run_id,MAX({terminal_count}) AS pending_at_finish"
            " FROM agent_workflow_events e JOIN (SELECT DISTINCT workflow_run_id FROM nodes) r"
            " ON r.workflow_run_id=e.workflow_run_id WHERE e.event_type='workflow_run_awaiting_human' GROUP BY e.workflow_run_id"
            ") SELECT n.workflow_run_id,n.role_id,n.node_status,n.child_status,c.candidate_id,c.candidate_status,"
            " c.resolution_type,m.child_run_id AS missing_receipt,w.pending_at_finish FROM nodes n LEFT JOIN candidates c"
            " ON c.child_run_id=n.child_run_id LEFT JOIN missing m ON m.child_run_id=n.child_run_id"
            " LEFT JOIN terminal_wait w ON w.workflow_run_id=n.workflow_run_id"
            " ORDER BY n.workflow_run_id",
            run_ids,
        )

    @staticmethod
    def _approval_counts(rows: Any) -> _ApprovalGate:
        candidates: dict[str, tuple[str, str | None]] = {}
        complete = True
        pending_at_finish = 0
        for row in rows:
            complete = complete and row["node_status"] == "completed"
            if row["role_id"] == "feature_specialist":
                complete = complete and row["child_status"] in {"completed", "awaiting_human"}
            complete = complete and row["missing_receipt"] is None
            pending_at_finish = row["pending_at_finish"] or 0
            if row["candidate_id"] is not None:
                if row["candidate_status"] in {"pending", "approved", "rejected"}:
                    candidates[row["candidate_id"]] = (row["candidate_status"], row["resolution_type"])
                else:
                    complete = False
        # A formerly pending candidate can now be resolved, but its row must still account for the receipt.
        complete = complete and len(candidates) >= pending_at_finish
        outcomes = Counter(candidates.values())
        counts = {"pending": 0, "approved": 0, "rejected": 0, "resolved": 0}
        for (status, resolution), count in outcomes.items():
            key = "resolved" if status == "approved" and resolution != "manual" else status
            counts[key] += count
        return _ApprovalGate(counts if complete or candidates else None, complete)

    def _overview_evaluator(self, connection: Any, children: list[str]) -> dict[str, int] | None:
        if not children:
            return None
        params = ",".join("?" for _ in children)
        passed = self._json_text("payload_json", "passed")
        evidence = self._json_text("payload_json", "evidence_hash")
        version = self._json_text("payload_json", "evaluator_version")
        boolean_check = (
            "jsonb_typeof(payload_json->'passed')='boolean'" if self.database.provider == "postgres"
            else "json_type(payload_json,'$.passed') IN ('true','false')"
        )
        outcomes = Counter(
            row["passed"] for row in connection.execute(
                f"SELECT {passed} AS passed FROM agent_artifacts WHERE artifact_type='evaluation' "
                f"AND {evidence} IS NOT NULL AND {version} IS NOT NULL AND {boolean_check} AND run_id IN ({params})",
                children,
            )
        )
        passed_count, failed_count = outcomes[True] + outcomes["true"], outcomes[False] + outcomes["false"]
        return {"passed": passed_count, "failed": failed_count} if passed_count or failed_count else None

    def transition_run(self, run_id: str, status: str, *, allowed_from: set[str], idempotency_key: str | None = None,
                       error_code: str | None = None, error_summary: str | None = None) -> dict[str, Any]:
        now, replay = utc_now(), False
        with self.database.transaction() as connection:
            row = self._lock_run(connection, run_id)
            if idempotency_key and connection.execute("SELECT 1 FROM agent_workflow_events WHERE workflow_run_id=? AND idempotency_key=?", (run_id, idempotency_key)).fetchone():
                replay = True
            if not replay:
                previous = row["status"]
                if status == "cancelled" and previous == "awaiting_human":
                    gate = self._approval_gates(connection, [run_id], lock_candidates=True).get(run_id, _ApprovalGate())
                    previous = _display_status(previous, gate)
                if previous not in allowed_from:
                    raise AgenticError("工作流 Run 状态不允许此操作", code="workflow_state_conflict", status_code=409)
                self._write_run_status(
                    connection, run_id, row, status, now, idempotency_key=idempotency_key,
                    error_code=error_code, error_summary=error_summary,
                )
        result = self.get_run(run_id)
        if idempotency_key:
            result["idempotent_replay"] = replay
        return result

    def finish_run(self, run_id: str) -> dict[str, Any]:
        with self.database.transaction() as connection:
            row = self._lock_run(connection, run_id)
            if row["status"] == "running":
                unsettled = connection.execute(
                    "SELECT 1 FROM agent_workflow_nodes WHERE workflow_run_id=? AND status<>'completed' LIMIT 1",
                    (run_id,),
                ).fetchone()
                gate = self._approval_gates(connection, [run_id], lock_candidates=True).get(run_id, _ApprovalGate())
                pending = gate.pending
                if unsettled or pending is None:
                    raise AgenticError("无法确认工作流审批候选状态", code="workflow_gate_evidence_unavailable")
                self._write_run_status(
                    connection, run_id, row, "awaiting_human" if pending else "completed",
                    utc_now(), pending_candidate_count=pending,
                )
        return self.get_run(run_id, for_display=True)

    @staticmethod
    def _lock_run(connection: Any, run_id: str) -> Any:
        connection.execute("UPDATE agent_workflow_runs SET state_version=state_version WHERE workflow_run_id=?", (run_id,))
        row = connection.execute("SELECT status,state_version FROM agent_workflow_runs WHERE workflow_run_id=?", (run_id,)).fetchone()
        if not row:
            raise AgenticError("Agent 工作流 Run 不存在", code="workflow_run_not_found", status_code=404)
        return row

    def _write_run_status(
        self, connection: Any, run_id: str, row: Any, status: str, now: str, *,
        idempotency_key: str | None = None, error_code: str | None = None, error_summary: str | None = None,
        pending_candidate_count: int | None = None,
    ) -> None:
        terminal = now if status in {"completed", "failed", "cancelled", "awaiting_human"} else None
        connection.execute(
            "UPDATE agent_workflow_runs SET status=?,error_code=?,error_summary=?,started_at=COALESCE(started_at,?),"
            "completed_at=?,updated_at=?,state_version=state_version+1 WHERE workflow_run_id=? AND state_version=?",
            (status, error_code, error_summary, now if status == "running" else None, terminal, now, run_id, row["state_version"]),
        )
        attributes: dict[str, Any] = {"status": status, "error_code": error_code}
        if pending_candidate_count is not None:
            attributes["pending_candidate_count"] = pending_candidate_count
        self._append_event(
            connection, run_id, "workflow_run_" + status, None, attributes, now, idempotency_key=idempotency_key,
        )

    def ready_nodes(self, run_id: str) -> list[dict[str, Any]]:
        run = self.get_run(run_id)
        completed = {node["node_id"] for node in run["nodes"] if node["status"] == "completed"}
        return [node for node in run["nodes"] if node["status"] == "pending" and set(node["dependencies"]) <= completed]

    def claim_node(self, run_id: str, node_id: str) -> dict[str, Any]:
        now = utc_now()
        with self.database.transaction() as connection:
            changed = connection.execute("UPDATE agent_workflow_nodes SET status='running',attempt=attempt+1,started_at=?,updated_at=? WHERE workflow_run_id=? AND node_id=? AND status='pending'", (now, now, run_id, node_id))
            if changed.rowcount != 1:
                raise AgenticError("工作流节点状态已变化", code="workflow_node_conflict", status_code=409)
            self._append_event(connection, run_id, "workflow_node_running", node_id, {}, now)
        return next(node for node in self.get_run(run_id)["nodes"] if node["node_id"] == node_id)

    def attach_child_run(self, run_id: str, node_id: str, child_run_id: str) -> None:
        with self.database.transaction() as connection:
            connection.execute("UPDATE agent_workflow_nodes SET child_agent_run_id=?,updated_at=? WHERE workflow_run_id=? AND node_id=? AND status='running'", (child_run_id, utc_now(), run_id, node_id))

    def finish_node(self, run_id: str, node_id: str, *, status: str, used_tool_calls: int = 0, result: dict[str, Any] | None = None,
                    error_code: str | None = None, error_summary: str | None = None) -> dict[str, Any]:
        now = utc_now()
        with self.database.transaction() as connection:
            changed = connection.execute("UPDATE agent_workflow_nodes SET status=?,used_tool_calls=used_tool_calls+?,result_summary_json=?,error_code=?,error_summary=?,completed_at=?,updated_at=? WHERE workflow_run_id=? AND node_id=? AND status='running'", (status, int(used_tool_calls), _db_json(self.database, result or {}), error_code, error_summary, now, now, run_id, node_id))
            if changed.rowcount != 1:
                raise AgenticError("工作流节点状态已变化", code="workflow_node_conflict", status_code=409)
            connection.execute("UPDATE agent_workflow_runs SET used_tool_calls=used_tool_calls+?,updated_at=?,state_version=state_version+1 WHERE workflow_run_id=?", (int(used_tool_calls), now, run_id))
            self._append_event(connection, run_id, "workflow_node_" + status, node_id, {"error_code": error_code}, now)
        return next(node for node in self.get_run(run_id)["nodes"] if node["node_id"] == node_id)

    def requeue_node(self, run_id: str, node_id: str, *, reason: str) -> dict[str, Any]:
        """Return a paused in-flight node to the checkpoint queue without marking it failed."""
        now = utc_now()
        with self.database.transaction() as connection:
            changed = connection.execute(
                "UPDATE agent_workflow_nodes SET status='pending',child_agent_run_id=NULL,result_summary_json=?,error_code=NULL,error_summary=NULL,completed_at=NULL,updated_at=? WHERE workflow_run_id=? AND node_id=? AND status='running'",
                (_db_json(self.database, {}), now, run_id, node_id),
            )
            if changed.rowcount != 1:
                raise AgenticError("工作流节点状态已变化", code="workflow_node_conflict", status_code=409)
            self._append_event(connection, run_id, "workflow_node_pending", node_id, {"reason": reason}, now)
        return next(node for node in self.get_run(run_id)["nodes"] if node["node_id"] == node_id)

    def reset_node(self, run_id: str, node_id: str, *, idempotency_key: str | None = None) -> dict[str, Any]:
        now, replay = utc_now(), False
        with self.database.transaction() as connection:
            if idempotency_key and connection.execute("SELECT 1 FROM agent_workflow_events WHERE workflow_run_id=? AND idempotency_key=?", (run_id, idempotency_key)).fetchone():
                replay = True
            if not replay:
                changed = connection.execute("UPDATE agent_workflow_nodes SET status='pending',child_agent_run_id=CASE WHEN EXISTS(SELECT 1 FROM agent_run_events WHERE run_id=agent_workflow_nodes.child_agent_run_id AND event_type='model_planning_reserved') THEN child_agent_run_id ELSE NULL END,error_code=NULL,error_summary=NULL,completed_at=NULL,updated_at=? WHERE workflow_run_id=? AND node_id=? AND status IN ('running','failed')", (now, run_id, node_id))
                if changed.rowcount != 1:
                    raise AgenticError("工作流节点不可重试", code="workflow_node_conflict", status_code=409)
                self._append_event(connection, run_id, "workflow_node_retry_queued", node_id, {}, now, idempotency_key=idempotency_key)
        node = next(node for node in self.get_run(run_id)["nodes"] if node["node_id"] == node_id)
        node["idempotent_replay"] = replay
        return node

    def recover_active_runs(self) -> list[str]:
        now = utc_now()
        with self.database.transaction() as connection:
            rows = connection.execute("SELECT workflow_run_id FROM agent_workflow_runs WHERE status IN ('queued','running') ORDER BY created_at,workflow_run_id").fetchall()
            run_ids = [str(row["workflow_run_id"]) for row in rows]
            for run_id in run_ids:
                connection.execute("UPDATE agent_workflow_nodes SET status='pending',child_agent_run_id=CASE WHEN EXISTS(SELECT 1 FROM agent_run_events WHERE run_id=agent_workflow_nodes.child_agent_run_id AND event_type='model_planning_reserved') THEN child_agent_run_id ELSE NULL END,error_code=NULL,error_summary=NULL,completed_at=NULL,updated_at=? WHERE workflow_run_id=? AND status='running'", (now, run_id))
                self._append_event(connection, run_id, "workflow_run_recovered", None, {}, now)
        return run_ids

    def recover_run(self, run_id: str) -> dict[str, Any]:
        now = utc_now()
        with self.database.transaction() as connection:
            row = connection.execute("SELECT status FROM agent_workflow_runs WHERE workflow_run_id=?", (run_id,)).fetchone()
            if not row:
                raise AgenticError("Agent 工作流 Run 不存在", code="workflow_run_not_found", status_code=404)
            if str(row["status"]) not in {"queued", "running"}:
                raise AgenticError("工作流 Run 状态不允许恢复", code="workflow_state_conflict", status_code=409)
            connection.execute("UPDATE agent_workflow_nodes SET status='pending',child_agent_run_id=CASE WHEN EXISTS(SELECT 1 FROM agent_run_events WHERE run_id=agent_workflow_nodes.child_agent_run_id AND event_type='model_planning_reserved') THEN child_agent_run_id ELSE NULL END,error_code=NULL,error_summary=NULL,completed_at=NULL,updated_at=? WHERE workflow_run_id=? AND status='running'", (now, run_id))
            self._append_event(connection, run_id, "workflow_run_recovered", None, {}, now)
        return self.get_run(run_id)

    def active_run_ids(self) -> list[str]:
        with self.database.connect() as connection:
            rows = connection.execute("SELECT workflow_run_id FROM agent_workflow_runs WHERE status IN ('queued','running') ORDER BY created_at,workflow_run_id").fetchall()
        return [str(row["workflow_run_id"]) for row in rows]

    def _append_event(self, connection: Any, run_id: str, event_type: str, node_id: str | None, attributes: dict[str, Any], now: str, *, idempotency_key: str | None = None) -> None:
        connection.execute("UPDATE agent_workflow_runs SET state_version=state_version WHERE workflow_run_id=?", (run_id,))
        sequence = int(connection.execute("SELECT COALESCE(MAX(sequence),-1)+1 FROM agent_workflow_events WHERE workflow_run_id=?", (run_id,)).fetchone()[0])
        connection.execute("INSERT INTO agent_workflow_events(event_id,workflow_run_id,sequence,event_type,node_id,attributes_json,idempotency_key,created_at) VALUES (?,?,?,?,?,?,?,?)", (uuid.uuid4().hex, run_id, sequence, event_type, node_id, _db_json(self.database, attributes), idempotency_key, now))

    @staticmethod
    def _node(row: Any) -> dict[str, Any]:
        value = dict(row)
        value["dependencies"] = _decode(value.pop("dependencies_json"), [])
        value["allowed_tools"] = _decode(value.pop("allowed_tools_json"), [])
        value["result_summary"] = _decode(value.pop("result_summary_json"), {})
        return value

    @staticmethod
    def _event(row: Any) -> dict[str, Any]:
        value = dict(row)
        value["type"] = value.pop("event_type")
        value["attributes"] = _decode(value.pop("attributes_json"), {})
        return value
