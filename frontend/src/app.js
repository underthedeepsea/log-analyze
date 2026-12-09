(function () {
  "use strict";
  const h = React.createElement;
  const { useEffect, useMemo, useRef, useState } = React;
  const REVIEW_AUTO_POLLING = false;
  const INLINE_RESULT_MAX_BYTES = 10 * 1024 * 1024;
  function featureQualityLabel(feature) {
    const result = feature.evaluator_result;
    if (!result || typeof result.passed !== "boolean") return "质量门禁：未记录";
    if (!result.passed) return "质量门禁：未通过";
    const resolution = feature.problem_resolution || {};
    const semanticSafe = typeof resolution.semantic_safe === "boolean" ? resolution.semantic_safe : feature.semantic_safe;
    if (semanticSafe !== true) {
      return "质量门禁：结构校验通过 · 语义未确认，待人工复核";
    }
    return "质量门禁：已通过 · 语义证据完整";
  }
  const LARGE_CHUNK_BYTES = 1024 * 1024;
  const DEPLOYMENT_API_BASE = String(window.LOGRISK_CONFIG && window.LOGRISK_CONFIG.apiBase || "").replace(/\/$/, "");
  const SEMANTIC_TEST_EXAMPLES = {
    container_runtime: { component: "containerd", message: "container exited with code 137" },
    kubernetes: { component: "kubelet", message: "Pod eviction event Reason=Evicted" },
    linux: { component: "kernel", message: "request failed errno=5 signal=9 HTTP 503" },
    nvidia: { component: "kernel", message: "NVRM: Xid 79, GPU has fallen off the bus" },
  };

  function currentApiBase() {
    const configured = String(localStorage.getItem("logrisk.apiBase") || DEPLOYMENT_API_BASE || (window.location.origin === "null" ? "" : window.location.origin));
    return configured.replace(/\/$/, "");
  }

  function apiUrl(path) { return currentApiBase() + path; }

  async function jsonRequest(path, options) {
    const response = await fetch(apiUrl(path), Object.assign({}, options, {
      headers: Object.assign({ "Content-Type": "application/json" }, (options && options.headers) || {}),
    }));
    const payload = await response.json().catch(function () { return {}; });
    if (!response.ok) {
      const error = new Error(payload.error || "请求失败 (" + response.status + ")");
      error.code = payload.code || "http_" + response.status;
      error.status = response.status;
      error.requestId = payload.request_id || "";
      throw error;
    }
    return payload;
  }

  const api = {
    health: function () { return jsonRequest("/api/health"); },
    config: function () { return jsonRequest("/api/config"); },
    databaseRuntime: function () { return jsonRequest("/api/system/database"); },
    knowledgePackages: function () { return jsonRequest("/api/knowledge-packages"); },
    agentRuns: function () { return jsonRequest("/api/agent-runs"); },
    agentRun: function (runId) { return jsonRequest("/api/agent-runs/" + encodeURIComponent(runId)); },
    agentRunAction: function (runId, action) { return jsonRequest("/api/agent-runs/" + encodeURIComponent(runId) + "/" + action, { method: "POST", body: JSON.stringify({ idempotency_key: "agent-control-" + Date.now() }) }); },
    createAgentRun: function (payload) { const key = "agent-run-" + Date.now(); return jsonRequest("/api/agent-runs", { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify(Object.assign({}, payload, { idempotency_key: key })) }); },
    agentWorkflows: function () { return jsonRequest("/api/agent-workflows"); },
    agentWorkflowRuns: function () { return jsonRequest("/api/agent-workflow-runs"); },
    agentWorkflowRun: function (runId) { return jsonRequest("/api/agent-workflow-runs/" + encodeURIComponent(runId)); },
    createAgentWorkflow: function (definition) { const key = "agent-workflow-" + Date.now(); return jsonRequest("/api/agent-workflows", { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify(definition) }); },
    createAgentWorkflowRun: function (workflowId, payload) { const key = "agent-workflow-run-" + Date.now(); return jsonRequest("/api/agent-workflows/" + encodeURIComponent(workflowId) + "/runs", { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify(payload) }); },
    agentWorkflowAction: function (runId, action) { const key = "agent-workflow-control-" + Date.now(); return jsonRequest("/api/agent-workflow-runs/" + encodeURIComponent(runId) + "/actions/" + action, { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify({ idempotency_key: key }) }); },
    retryNode: function (runId, nodeId) { const key = "agent-workflow-node-" + Date.now(); return jsonRequest("/api/agent-workflow-runs/" + encodeURIComponent(runId) + "/nodes/" + encodeURIComponent(nodeId) + "/retry", { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify({ idempotency_key: key }) }); },
    knowledgePackage: function (packageId) { return jsonRequest("/api/knowledge-packages/" + encodeURIComponent(packageId)); },
    knowledgePackageVersion: function (packageId, version) { return jsonRequest("/api/knowledge-packages/" + encodeURIComponent(packageId) + "/versions/" + encodeURIComponent(version)); },
    knowledgePackageAudit: function () { return jsonRequest("/api/knowledge-packages/audit-events?limit=100"); },
    knowledgePackageUpload: async function (file) {
      const response = await fetch(apiUrl("/api/knowledge-packages/uploads"), { method: "POST", headers: { "Content-Type": "application/zip", "X-Package-Filename": file.name }, body: file });
      const payload = await response.json().catch(function () { return {}; });
      if (!response.ok) { const error = new Error(payload.error || "知识包上传失败"); error.code = payload.code || "http_" + response.status; throw error; }
      return payload;
    },
    knowledgePackageUploadStatus: function (uploadId) { return jsonRequest("/api/knowledge-packages/uploads/" + encodeURIComponent(uploadId)); },
    installKnowledgePackage: function (uploadId, previewSha256) { return jsonRequest("/api/knowledge-packages/uploads/" + encodeURIComponent(uploadId) + "/install", { method: "POST", body: JSON.stringify({ confirmed: true, preview_sha256: previewSha256 }) }); },
    materializeKnowledgePackageAsset: function (packageId, version, assetId) { return jsonRequest("/api/knowledge-packages/" + encodeURIComponent(packageId) + "/versions/" + encodeURIComponent(version) + "/assets/" + encodeURIComponent(assetId) + "/materialize", { method: "POST", body: JSON.stringify({ confirmed: true }) }); },
    retireKnowledgePackage: function (packageId, version) { return jsonRequest("/api/knowledge-packages/" + encodeURIComponent(packageId) + "/versions/" + encodeURIComponent(version) + "/retire", { method: "POST", body: JSON.stringify({ confirmed: true }) }); },
    runtimeIdentity: function () { return jsonRequest("/api/runtime/identity"); },
    runtimeHealth: function () { return jsonRequest("/api/runtime/health"); },
    runtimeReadiness: function () { return jsonRequest("/api/runtime/readiness"); },
    runtimeTasks: function () { return jsonRequest("/api/runtime/tasks?page_size=100"); },
    runtimeStorage: function () { return jsonRequest("/api/runtime/storage"); },
    runtimeRetention: function () { return jsonRequest("/api/runtime/retention"); },
    runtimeAudit: function () { return jsonRequest("/api/runtime/audits?limit=100"); },
    releaseReadiness: function () { return jsonRequest("/api/release-readiness"); },
    validateReleaseReadiness: function (targetVersion) { const key = "release-readiness-" + Date.now(); return jsonRequest("/api/release-readiness/validate", { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify({ target_version: targetVersion, idempotency_key: key }) }); },
    saveRuntimeRetention: function (payload) { return jsonRequest("/api/runtime/retention/policy", { method: "POST", body: JSON.stringify(payload) }); },
    previewRuntimeRetention: function () { return jsonRequest("/api/runtime/retention/preview", { method: "POST", body: "{}" }); },
    executeRuntimeRetention: function () { return jsonRequest("/api/runtime/retention/execute", { method: "POST", body: "{}" }); },
    multiSourceSummary: function () { return jsonRequest("/api/multi-source/summary"); },
    multiSourceEntities: function () { return jsonRequest("/api/multi-source/entities?limit=200"); },
    multiSourceRules: function () { return jsonRequest("/api/multi-source/rules"); },
    multiSourceTimeline: function (entityType, entityId, cluster) { return jsonRequest("/api/multi-source/entities/" + encodeURIComponent(entityType) + "/" + encodeURIComponent(entityId) + "/timeline?cluster=" + encodeURIComponent(cluster)); },
    updateMultiSourceRule: function (ruleId, payload) { return jsonRequest("/api/multi-source/rules/" + encodeURIComponent(ruleId), { method: "PATCH", body: JSON.stringify(payload) }); },
    saveDatabaseCandidate: function (payload) { return jsonRequest("/api/system/database/config", { method: "POST", body: JSON.stringify(payload) }); },
    testDatabaseCandidate: function (payload) { return jsonRequest("/api/system/database/test", { method: "POST", body: JSON.stringify(payload) }); },
    status: function () { return jsonRequest("/api/ollama/status"); },
    entityAnalysis: function (jobId, entityId, runId, entityKey) {
      const query = new URLSearchParams();
      if (runId) query.set("run_id", runId);
      if (entityKey) query.set("entity_key", entityKey);
      return jsonRequest("/api/jobs/" + encodeURIComponent(jobId) + "/entities/" + encodeURIComponent(entityId) + "/analysis" + (query.size ? "?" + query : ""));
    },
    expertOpinions: function (jobId, candidateId) { return jsonRequest("/api/jobs/" + encodeURIComponent(jobId) + "/features/" + encodeURIComponent(candidateId) + "/expert-opinions"); },
    rules: function () { return jsonRequest("/api/rules"); },
    governedRules: function (query) { return jsonRequest("/api/rule-governance/rules" + (query || "")); },
    ruleReviewQueue: function () { return jsonRequest("/api/rule-governance/review-queue"); },
    ruleDetail: function (ruleId) { return jsonRequest("/api/rule-governance/rules/" + encodeURIComponent(ruleId)); },
    changeRuleStatus: function (ruleId, payload) { return jsonRequest("/api/rule-governance/rules/" + encodeURIComponent(ruleId) + "/status", { method: "POST", body: JSON.stringify(payload) }); },
    addRuleFeedback: function (ruleId, payload) { return jsonRequest("/api/rule-governance/rules/" + encodeURIComponent(ruleId) + "/feedback", { method: "POST", body: JSON.stringify(payload) }); },
    rollbackRule: function (ruleId, payload) { return jsonRequest("/api/rule-governance/rules/" + encodeURIComponent(ruleId) + "/rollback", { method: "POST", body: JSON.stringify(payload) }); },
    metrics: function () { return jsonRequest("/api/metrics"); },
    drainDatasets: function () { return jsonRequest("/api/drain-quality/datasets"); },
    drainAnnotations: function () { return jsonRequest("/api/drain-quality/annotations"); },
    drainEvalRuns: function () { return jsonRequest("/api/drain-quality/eval-runs"); },
    benchmarkOverview: function () { return jsonRequest("/api/benchmark-center/overview"); },
    benchmarkSuites: function () { return jsonRequest("/api/benchmark-center/suites?page_size=100"); },
    benchmarkRuns: function () { return jsonRequest("/api/benchmark-center/runs?page_size=100"); },
    benchmarkTrends: function () { return jsonRequest("/api/benchmark-center/trends"); },
    benchmarkLeaderboard: function () { return jsonRequest("/api/benchmark-center/leaderboard"); },
    benchmarkRun: function (runId) { return jsonRequest("/api/benchmark-center/runs/" + encodeURIComponent(runId)); },
    createBenchmarkRun: function (payload) { return jsonRequest("/api/benchmark-center/runs", { method: "POST", body: JSON.stringify(payload) }); },
    cancelBenchmarkRun: function (runId) { return jsonRequest("/api/benchmark-center/runs/" + encodeURIComponent(runId) + "/cancel", { method: "POST", body: JSON.stringify({ operator: "local-operator" }) }); },
    compareBenchmarkRuns: function (payload) { return jsonRequest("/api/benchmark-center/comparisons", { method: "POST", body: JSON.stringify(payload) }); },
    evaluateBenchmarkGate: function (payload) { return jsonRequest("/api/benchmark-center/gates/evaluate", { method: "POST", body: JSON.stringify(payload) }); },
    drainProfiles: function () { return jsonRequest("/api/drain-quality/profiles"); },
    drainTemplates: function () { return jsonRequest("/api/drain-quality/templates"); },
    drainConfigs: function () { return jsonRequest("/api/drain-quality/configs"); },
    drainConfigVersion: function (configId, version) { return jsonRequest("/api/drain-quality/configs/" + encodeURIComponent(configId) + "/versions/" + Number(version)); },
    createDrainConfig: function (payload) { return jsonRequest("/api/drain-quality/configs", { method: "POST", body: JSON.stringify(payload) }); },
    saveDrainConfig: function (configId, payload) { return jsonRequest("/api/drain-quality/configs/" + encodeURIComponent(configId) + "/versions", { method: "POST", body: JSON.stringify(payload) }); },
    validateDrainConfig: function (configId, payload) { return jsonRequest("/api/drain-quality/configs/" + encodeURIComponent(configId) + "/validate", { method: "POST", body: JSON.stringify(payload) }); },
    publishDrainConfig: function (configId, payload) { return jsonRequest("/api/drain-quality/configs/" + encodeURIComponent(configId) + "/publish", { method: "POST", body: JSON.stringify(payload) }); },
    rollbackDrainConfig: function (configId, payload) { return jsonRequest("/api/drain-quality/configs/" + encodeURIComponent(configId) + "/rollback", { method: "POST", body: JSON.stringify(payload) }); },
    semanticDictionaries: function () { return jsonRequest("/api/semantic/dictionaries"); },
    semanticDictionaryVersion: function (dictionaryId, version) { return jsonRequest("/api/semantic/dictionaries/" + encodeURIComponent(dictionaryId) + "/versions/" + Number(version)); },
    createSemanticCandidate: function (dictionaryId) { return jsonRequest("/api/semantic/dictionaries/" + encodeURIComponent(dictionaryId) + "/candidates", { method: "POST", body: JSON.stringify({ operator: "local-operator" }) }); },
    saveSemanticDictionary: function (dictionaryId, version, customRules) { return jsonRequest("/api/semantic/dictionaries/" + encodeURIComponent(dictionaryId) + "/candidates/" + Number(version), { method: "PUT", body: JSON.stringify({ custom_rules: customRules, operator: "local-operator" }) }); },
    validateSemanticDictionary: function (dictionaryId, version) { return jsonRequest("/api/semantic/dictionaries/" + encodeURIComponent(dictionaryId) + "/candidates/" + Number(version) + "/validate", { method: "POST", body: "{}" }); },
    publishSemanticDictionary: function (dictionaryId, version) { return jsonRequest("/api/semantic/dictionaries/" + encodeURIComponent(dictionaryId) + "/candidates/" + Number(version) + "/publish", { method: "POST", body: JSON.stringify({ confirmed: true, operator: "local-operator" }) }); },
    rollbackSemanticDictionary: function (dictionaryId, version) { return jsonRequest("/api/semantic/dictionaries/" + encodeURIComponent(dictionaryId) + "/rollback", { method: "POST", body: JSON.stringify({ version: Number(version), confirmed: true, operator: "local-operator" }) }); },
    testSemanticDictionary: function (payload) { return jsonRequest("/api/semantic/test", { method: "POST", body: JSON.stringify(payload) }); },
    nodeRisks: function (query) { return jsonRequest("/api/node-risks" + (query || "")); },
    nodeRisk: function (cluster, node) { return jsonRequest("/api/node-risks/" + encodeURIComponent(cluster) + "/" + encodeURIComponent(node)); },
    nodeRiskDaily: function (cluster, node) { return jsonRequest("/api/node-risks/" + encodeURIComponent(cluster) + "/" + encodeURIComponent(node) + "/daily"); },
    serverRiskOverview: function (query) { return jsonRequest("/api/node-risks/overview" + query); },
    serverRiskOverviewDetail: function (cluster, node, query) { return jsonRequest("/api/node-risks/" + encodeURIComponent(cluster) + "/" + encodeURIComponent(node) + "/overview" + query); },
    serverRiskNodes: function (cursor) { return jsonRequest("/api/node-risks/search?limit=100" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "")); },
    serverAssessment: function (c, n) { return jsonRequest("/api/node-risks/" + encodeURIComponent(c) + "/" + encodeURIComponent(n) + "/assessment"); },
    serverDaily: function (c, n, first, last, zone) { return jsonRequest("/api/node-risks/" + encodeURIComponent(c) + "/" + encodeURIComponent(n) + "/daily?from=" + first + "&to=" + last + "&timezone=" + encodeURIComponent(zone)); },
    serverDay: function (c, n, day, zone, cursor) { return jsonRequest("/api/node-risks/" + encodeURIComponent(c) + "/" + encodeURIComponent(n) + "/days/" + day + "?limit=50&timezone=" + encodeURIComponent(zone) + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "")); },
    serverQuery: function (payload) { return jsonRequest("/api/node-risk-queries", { method: "POST", body: JSON.stringify(payload) }); },
    serverReport: function (payload) { return jsonRequest("/api/node-risk-reports", { method: "POST", body: JSON.stringify(payload) }); },
    serverReportRun: function (id) { return jsonRequest("/api/node-risk-reports/" + encodeURIComponent(id)); },
    cancelServerReport: function (id) { return jsonRequest("/api/node-risk-reports/" + encodeURIComponent(id) + "/cancel", { method: "POST", body: JSON.stringify({ idempotency_key: "report-cancel-" + Date.now() }) }); },
    acknowledgeNodeEvent: function (eventId, payload) { return jsonRequest("/api/node-risks/events/" + encodeURIComponent(eventId) + "/acknowledge", { method: "POST", body: JSON.stringify(payload) }); },
    recoverNodeEvent: function (eventId, payload) { return jsonRequest("/api/node-risks/events/" + encodeURIComponent(eventId) + "/recover", { method: "POST", body: JSON.stringify(payload) }); },
    riskSemantics: function () { return jsonRequest("/api/semantics"); },
    riskSemanticVersions: function (id) { return jsonRequest("/api/semantics/" + encodeURIComponent(id) + "/versions"); },
    unclassifiedRiskSemantics: function () { return jsonRequest("/api/semantics/unclassified"); },
    createRiskSemantic: function (payload) { return jsonRequest("/api/semantics", { method: "POST", body: JSON.stringify(payload) }); },
    updateRiskSemantic: function (id, payload) { return jsonRequest("/api/semantics/" + encodeURIComponent(id), { method: "PUT", body: JSON.stringify(payload) }); },
    publishRiskSemantic: function (id, payload) { return jsonRequest("/api/semantics/" + encodeURIComponent(id) + "/publish", { method: "POST", body: JSON.stringify(payload) }); },
    testRiskSemantic: function (payload) { return jsonRequest("/api/semantics/test", { method: "POST", body: JSON.stringify(payload) }); },
    importDrainTemplates: function (templates) { return jsonRequest("/api/drain-quality/templates/import", { method: "POST", body: JSON.stringify({ templates: templates }) }); },
    annotateDrainTemplate: function (payload) { return jsonRequest("/api/drain-quality/annotations", { method: "POST", body: JSON.stringify(payload) }); },
    changeDrainTemplate: function (templateHash, payload) { return jsonRequest("/api/drain-quality/templates/" + encodeURIComponent(templateHash) + "/changes", { method: "POST", body: JSON.stringify(payload) }); },
    streamingTasks: function () { return jsonRequest("/api/streaming/tasks?limit=100"); },
    streamingSources: function () { return jsonRequest("/api/streaming/sources"); },
    unknownTemplates: function (taskId) { return jsonRequest("/api/streaming/unknown-templates" + (taskId ? "?task_id=" + encodeURIComponent(taskId) : "")); },
    resumeStreamingTask: function (taskId) { return jsonRequest("/api/streaming/tasks/" + encodeURIComponent(taskId) + "/resume", { method: "POST", body: "{}" }); },
    rollbackDrainTemplate: function (templateHash, payload) { return jsonRequest("/api/drain-quality/templates/" + encodeURIComponent(templateHash) + "/rollback", { method: "POST", body: JSON.stringify(payload) }); },
    promoteDrainProfile: function (profileId, action, payload) { return jsonRequest("/api/drain-quality/profiles/" + encodeURIComponent(profileId) + "/" + action, { method: "POST", body: JSON.stringify(payload) }); },
    harnessStatus: function () { return jsonRequest("/api/ai-harness/status"); },
    observabilitySummary: function () { return jsonRequest("/api/ai-harness/observability/summary"); },
    observabilityProgress: function (jobId) { return jsonRequest("/api/ai-harness/jobs/" + encodeURIComponent(jobId) + "/progress"); },
    observabilityEvents: function (jobId) { return jsonRequest("/api/ai-harness/jobs/" + encodeURIComponent(jobId) + "/events"); },
    observabilityRecentEvents: function () { return jsonRequest("/api/ai-harness/events/recent?limit=100"); },
    observations: function () { return jsonRequest("/api/observability-v2/observations?limit=50"); },
    observationTimeline: function (id, query) { return jsonRequest("/api/observability-v2/observations/" + encodeURIComponent(id) + "/timeline" + (query || "")); },
    observabilitySpan: function (id) { return jsonRequest("/api/observability-v2/spans/" + encodeURIComponent(id)); },
    observabilityMetricsV2: function () { return jsonRequest("/api/observability-v2/metrics"); },
    createReplay: function (payload) { return jsonRequest("/api/observability-v2/replays", { method: "POST", headers: { "Idempotency-Key": "ui-" + Date.now() }, body: JSON.stringify(payload) }); },
    replay: function (id) { return jsonRequest("/api/observability-v2/replays/" + encodeURIComponent(id)); },
    replayDiff: function (id) { return jsonRequest("/api/observability-v2/replays/" + encodeURIComponent(id) + "/diff"); },
    prompts: function () { return jsonRequest("/api/ai-harness/prompts"); },
    modelProfiles: function () { return jsonRequest("/api/ai-harness/model-profiles"); },
    saveModelProfile: function (profile) { return jsonRequest("/api/ai-harness/model-profiles", { method: "POST", body: JSON.stringify(profile) }); },
    modelConnections: function () { return jsonRequest("/api/ai-harness/connections"); },
    modelExtensions: function () { return jsonRequest("/api/ai-harness/extensions"); },
    saveModelConnection: function (connection) { return jsonRequest("/api/ai-harness/connections", { method: "POST", body: JSON.stringify(connection) }); },
    updateModelConnection: function (id, changes) { return jsonRequest("/api/ai-harness/connections/" + encodeURIComponent(id), { method: "PATCH", body: JSON.stringify(changes) }); },
    testModelConnection: function (id) { return jsonRequest("/api/ai-harness/connections/" + encodeURIComponent(id) + "/test", { method: "POST", body: "{}" }); },
    prompt: function (id) { return jsonRequest("/api/ai-harness/prompts/" + encodeURIComponent(id)); },
    savePrompt: function (id, content, note) { return jsonRequest("/api/ai-harness/prompts/" + encodeURIComponent(id), { method: "PATCH", body: JSON.stringify({ content: content, note: note || "" }) }); },
    traces: function (query) { return jsonRequest("/api/ai-harness/traces" + (query || "")); },
    trace: function (id) { return jsonRequest("/api/ai-harness/traces/" + encodeURIComponent(id)); },
    job: function (id, cursor) { return jsonRequest("/api/jobs/" + id + (cursor ? "?cursor=" + encodeURIComponent(cursor) : "")); },
    featureApprovals: function (cursor, selectedKey) { return jsonRequest("/api/feature-approvals?status=pending&page_size=100" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "") + (selectedKey ? "&review_key=" + encodeURIComponent(selectedKey) : "")); },
    createJob: function (result, model, minScore, promptId, modelProfileId, retryCount) {
      return jsonRequest("/api/jobs", { method: "POST", body: JSON.stringify({ result: result, model: model, min_score: Number(minScore), prompt_id: promptId, model_profile_id: modelProfileId, retry_count: Number(retryCount), cache_enabled: true }) });
    },
    retry: function (jobId, entityId, entityKey) {
      return jsonRequest("/api/jobs/" + jobId + "/entities/" + encodeURIComponent(entityId) + "/retry", { method: "POST", body: JSON.stringify({ entity_key: entityKey }) });
    },
    update: function (jobId, candidateId, changes) {
      const controller = new AbortController();
      const timer = setTimeout(function () { controller.abort(); }, 30000);
      return jsonRequest("/api/jobs/" + jobId + "/features/" + candidateId, { method: "PATCH", body: JSON.stringify(changes), signal: controller.signal }).finally(function () { clearTimeout(timer); });
    },
    async analyzeFile(file, callbacks) {
      if (file.size <= INLINE_RESULT_MAX_BYTES && file.name.toLowerCase().endsWith(".json")) {
        try {
          const content = await file.text();
          const value = JSON.parse(content);
          if (value && Array.isArray(value.risk_entities)) return value;
        } catch (_) { /* Server returns the authoritative format error. */ }
      }
      return this.uploadAndAnalyzeLargeFile(file, callbacks);
    },
    async uploadAndAnalyzeLargeFile(file, callbacks) {
      callbacks = callbacks || {};
      const session = await jsonRequest("/api/uploads", { method: "POST", body: JSON.stringify({ filename: file.name, size_bytes: file.size, chunk_size_bytes: LARGE_CHUNK_BYTES }) });
      for (let index = 0; index < session.total_chunks; index++) {
        const start = index * session.chunk_size_bytes;
        const response = await fetch(apiUrl("/api/uploads/" + session.upload_id + "/chunks/" + index), { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: file.slice(start, Math.min(file.size, start + session.chunk_size_bytes)) });
        const chunkStatus = await response.json().catch(function () { return {}; });
        if (!response.ok) throw new Error(chunkStatus.error || "分片上传失败");
        callbacks.onUploadProgress && callbacks.onUploadProgress(chunkStatus);
      }
      await jsonRequest("/api/uploads/" + session.upload_id + "/complete", { method: "POST", body: "{}" });
      const job = await jsonRequest("/api/inputs/analyze-upload", { method: "POST", body: JSON.stringify({ upload_id: session.upload_id, filename: file.name }) });
      while (true) {
        const progress = await jsonRequest("/api/input-jobs/" + job.input_job_id);
        callbacks.onPreprocessProgress && callbacks.onPreprocessProgress(progress);
        if (progress.status === "completed") {
          const payload = await jsonRequest("/api/input-jobs/" + job.input_job_id + "/result");
          return payload.result;
        }
        if (progress.status === "failed") throw new Error(progress.error || "大文件预处理失败");
        await new Promise(function (resolve) { setTimeout(resolve, 1200); });
      }
    },
    subscribe: function (jobId, onEvent) {
      const source = new EventSource(apiUrl("/api/jobs/" + jobId + "/events?cursor=0"));
      ["job_created", "job_started", "entity_rule_matched", "entity_cache_hit", "entity_started", "entity_retrying", "entity_completed", "entity_failed", "feature_updated", "job_completed"].forEach(function (type) {
        source.addEventListener(type, onEvent);
      });
      return source;
    },
    async exportApproved(jobId) {
      const response = await fetch(apiUrl("/api/jobs/" + jobId + "/export"), { method: "POST", body: "{}" });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "导出失败");
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "logrisk-feature-package-" + new Date().toISOString().slice(0, 10) + ".json";
      anchor.click();
      URL.revokeObjectURL(url);
    },
  };

  const NAV_GROUPS = [
    { id: "analysis", label: "识别工作台", items: [["streamOverview", "流运行总览"], ["overview", "文件上传 / 离线分析 · 特征总览"], ["queue", "识别队列"], ["review", "人工审批"], ["export", "导出记录"]] },
    { id: "ai", label: "AI 工程", items: [["observability", "分析观测"], ["traces", "调用追踪"], ["agentRuns", "Agent 运行"], ["agentWorkflows", "工作流编排"], ["prompts", "Prompt 管理"], ["modelProfiles", "模型画像"]] },
    { id: "risk", label: "规则与风险", items: [["rules", "规则治理"], ["nodeRisks", "服务器风险"], ["multiSource", "多来源关联"], ["semanticLibrary", "风险语义库"]] },
    { id: "governance", label: "数据治理", items: [["streaming", "流式处理"], ["drainQuality", "评测中心 · 模板质量"], ["benchmarkCenter", "评测与基准"], ["knowledgePackages", "知识包中心"]] },
    { id: "system", label: "系统", items: [["runtime", "运行中心"], ["releaseReadiness", "发布就绪"], ["settings", "系统设置"]] },
  ];
  function navigationGroupForView(view) {
    return NAV_GROUPS.find(function (group) {
      return group.items.some(function (item) { return item[0] === view; });
    }) || NAV_GROUPS[0];
  }
  const statusNames = { queued: "等待分析", running: "识别中", completed: "Ollama 完成", failed: "识别失败", skipped: "低风险跳过", rule_matched: "规则复用" };

  function Sidebar(props) {
    const scrollRef = useRef(null), railRef = useRef(null), dragRef = useRef(null);
    const [scrollbar, setScrollbar] = useState({ visible: false, height: 46, top: 0 });
    const [expandedGroups, setExpandedGroups] = useState(function () { return [navigationGroupForView(props.active).id]; });
    function updateSidebarScroll() {
      const scroll = scrollRef.current, rail = railRef.current;
      if (!scroll || !rail) return;
      const visible = scroll.scrollHeight > scroll.clientHeight + 1;
      const height = Math.max(46, rail.clientHeight * scroll.clientHeight / Math.max(1, scroll.scrollHeight));
      const travel = Math.max(0, rail.clientHeight - height);
      const top = travel * scroll.scrollTop / Math.max(1, scroll.scrollHeight - scroll.clientHeight);
      setScrollbar({ visible: visible, height: height, top: top });
    }
    useEffect(function () {
      const scroll = scrollRef.current;
      if (!scroll) return undefined;
      const observer = window.ResizeObserver ? new window.ResizeObserver(updateSidebarScroll) : null;
      scroll.addEventListener("scroll", updateSidebarScroll, { passive: true });
      window.addEventListener("resize", updateSidebarScroll);
      if (observer) observer.observe(scroll);
      requestAnimationFrame(updateSidebarScroll);
      return function () {
        scroll.removeEventListener("scroll", updateSidebarScroll);
        window.removeEventListener("resize", updateSidebarScroll);
        if (observer) observer.disconnect();
      };
    }, []);
    useEffect(function () {
      const activeGroup = navigationGroupForView(props.active);
      setExpandedGroups([activeGroup.id]);
    }, [props.active]);
    useEffect(function () { requestAnimationFrame(updateSidebarScroll); }, [expandedGroups]);
    function startSidebarThumbDrag(event) {
      event.stopPropagation();
      event.currentTarget.setPointerCapture(event.pointerId);
      dragRef.current = { y: event.clientY, scrollTop: scrollRef.current.scrollTop };
    }
    function moveSidebarThumb(event) {
      if (!dragRef.current || !event.currentTarget.hasPointerCapture(event.pointerId)) return;
      const scroll = scrollRef.current, rail = railRef.current;
      const maxScroll = scroll.scrollHeight - scroll.clientHeight;
      const travel = rail.clientHeight - scrollbar.height;
      scroll.scrollTop = dragRef.current.scrollTop + (event.clientY - dragRef.current.y) * maxScroll / Math.max(1, travel);
    }
    function stopSidebarThumbDrag(event) {
      dragRef.current = null;
      if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId);
    }
    function jumpSidebarScroll(event) {
      if (event.target !== event.currentTarget) return;
      const scroll = scrollRef.current, rect = railRef.current.getBoundingClientRect();
      scroll.scrollTop = (event.clientY - rect.top) / Math.max(1, rect.height) * (scroll.scrollHeight - scroll.clientHeight);
    }
    function toggleGroup(groupId) {
      setExpandedGroups(function (current) {
        return current.includes(groupId) ? current.filter(function (id) { return id !== groupId; }) : current.concat([groupId]);
      });
    }
    return h("aside", { className: "sidebar", id: "primary-navigation" },
      h("div", { className: "sidebar-frame" },
        h("nav", { className: "sidebar-scroll", "aria-label": "主导航", ref: scrollRef }, NAV_GROUPS.map(function (group) {
          const isOpen = expandedGroups.includes(group.id);
          return h("section", { className: "nav-group " + (isOpen ? "is-open" : ""), key: group.id },
            h("button", { type: "button", className: "nav-group-toggle", "aria-expanded": isOpen, onClick: function () { toggleGroup(group.id); } }, h("span", null, group.label), h("i", { "aria-hidden": "true" }, "⌄")),
            h("div", { className: "nav-group-items" }, group.items.map(function (item) {
              return h("button", { key: item[0], type: "button", className: "nav-item " + (props.active === item[0] ? "active" : ""), onClick: function () { setExpandedGroups([group.id]); props.onChange(item[0]); } }, h("span", null, item[1]));
            })));
        })),
        h("div", { className: "sidebar-rail " + (scrollbar.visible ? "visible" : ""), ref: railRef, onPointerDown: jumpSidebarScroll, "aria-hidden": "true" },
          h("span", { className: "sidebar-thumb", style: { height: scrollbar.height + "px", transform: "translateY(" + scrollbar.top + "px)" }, onPointerDown: startSidebarThumbDrag, onPointerMove: moveSidebarThumb, onPointerUp: stopSidebarThumbDrag, onPointerCancel: stopSidebarThumbDrag }))));
  }

  function Metric(props) {
    return h("div", { className: "metric-card " + (props.tone || "") }, h("strong", null, String(props.value)), h("span", null, props.label));
  }

  function shortHash(value) { return value ? String(value).slice(0, 10) : "—"; }
  function timeText(value) { return value ? new Date(value).toLocaleString() : "—"; }
  function pathToView(path) {
    if (path === "/review") return "review";
    if (path === "/queue") return "queue";
    if (path === "/export") return "export";
    if (path === "/benchmark-center") return "benchmarkCenter";
    if (path === "/knowledge-packages") return "knowledgePackages";
    if (path === "/agent-runs") return "agentRuns";
    if (path === "/agent-workflows") return "agentWorkflows";
    if (path === "/runtime") return "runtime";
    if (path === "/release-readiness") return "releaseReadiness";
    if (path === "/streaming" || (path === "/" && !new URLSearchParams(window.location.search).get("job_id"))) return "streamOverview";
    if (path === "/offline-analysis") return "overview";
    if (path === "/streaming-tasks") return "streaming";
    if (path === "/prompts") return "prompts";
    if (path === "/model-profiles") return "modelProfiles";
    if (path === "/ai-traces") return "traces";
    if (path === "/ai-observability") return "observability";
    if (path === "/drain-quality") return "drainQuality";
    if (path === "/rules") return "rules";
    if (path.startsWith("/node-risks")) return "nodeRisks";
    if (path === "/multi-source") return "multiSource";
    if (path === "/semantic-library") return "semanticLibrary";
    if (path === "/settings") return "settings";
    return "overview";
  }
  function routeForView(view) {
    return {
      review: "/review", queue: "/queue", export: "/export",
      benchmarkCenter: "/benchmark-center", runtime: "/runtime", releaseReadiness: "/release-readiness", streaming: "/streaming-tasks", overview: "/offline-analysis", streamOverview: "/", knowledgePackages: "/knowledge-packages", prompts: "/prompts", modelProfiles: "/model-profiles", agentRuns: "/agent-runs", agentWorkflows: "/agent-workflows",
      traces: "/ai-traces", observability: "/ai-observability", drainQuality: "/drain-quality", rules: "/rules",
      nodeRisks: "/node-risks", multiSource: "/multi-source", semanticLibrary: "/semantic-library", settings: "/settings",
    }[view] || "/";
  }
  function traceFiltersFromSearch(search) {
    const params = new URLSearchParams(search || "");
    return { job_id: params.get("job_id") || "", trace_id: params.get("trace_id") || "", status: params.get("status") || "", prompt_id: params.get("prompt_id") || "" };
  }
  function traceFilterQuery(filters) {
    const params = new URLSearchParams();
    Object.keys(filters).forEach(function (key) { if (filters[key]) params.set(key, filters[key]); });
    const query = params.toString();
    return query ? "?" + query : "?limit=50";
  }
  const analysisLabels = { feature_extract: "日志特征识别", rca_analysis: "RCA 证据分析", rule_generate: "规则候选生成", false_positive_review: "误报复核", risk_summary: "风险摘要生成" };
  const traceStatus = { success: "成功", cache_hit: "Cache 命中", validation_failed: "校验失败", evaluator_failed: "Evaluator 拦截", parse_failed: "解析失败", model_failed: "调用失败", trace_failed: "Trace 异常" };
  const promptFieldHelp = {
    prompt_id: "Prompt 文件名去掉 .md 后的唯一标识，分析任务会按它加载内容。",
    display_name: "给人工看的名称，用于区分不同 Prompt 版本。",
    description: "说明这个 Prompt 适用的分析目标和边界。",
    analysis_type: "分析流程类型；当前默认用于日志特征识别。",
    status: "active 可被选择，draft/deprecated 仅作管理展示。",
    is_default: "同一分析流程默认使用的 Prompt。",
    prompt_hash: "由 Prompt 内容计算出的 SHA256，用于审计版本。",
    path: "当前 Prompt 文件在仓库中的路径。",
    version: "人工维护的版本标签，内容差异以 hash 为准。",
  };

  function MetricsGrid(props) {
    const summary = props.result && props.result.summary || props.snapshot && props.snapshot.source_summary || {};
    const stats = props.snapshot && props.snapshot.log_statistics || {};
    const live = props.snapshot && props.snapshot.live_metrics || {};
    const daily = props.daily || {};
    return h("section", { className: "metrics-grid", "aria-label": "实时处理指标" },
      h(Metric, { label: "原始日志", value: stats.original_logs != null ? stats.original_logs : summary.total_raw_logs || "—" }),
      h(Metric, { label: "Drain3 压缩率", value: (stats.drain3_compression_ratio_percent != null ? stats.drain3_compression_ratio_percent : summary.drain3_compression_ratio_percent || 0) + "%", tone: "orange" }),
      h(Metric, { label: "模板窗口", value: stats.template_windows != null ? stats.template_windows : summary.total_template_windows || "—" }),
      h(Metric, { label: "今日 LLM 分析日志", value: live.today_llm_logs != null ? live.today_llm_logs : daily.today_llm_logs || 0 }),
      h(Metric, { label: "分析速度", value: (live.processing_logs_per_second || 0) + " 条/秒" }),
      h(Metric, { label: "Cache 命中", value: live.cache_hit_calls || 0, tone: "green" }),
      h(Metric, { label: "历史规则复用", value: live.saved_llm_calls || 0, tone: "green" }));
  }

  function LiveProcessing(props) {
    const snapshot = props.snapshot || {};
    const progress = snapshot.progress || { percent: 0, completed: 0, total: 0 };
    const stats = snapshot.log_statistics || props.result && props.result.summary || {};
    const live = snapshot.live_metrics || {};
    const raw = stats.original_logs != null ? stats.original_logs : stats.total_raw_logs || 0;
    const windows = stats.template_windows != null ? stats.template_windows : stats.total_template_windows || 0;
    const reduced = stats.drain3_reduced_logs != null ? stats.drain3_reduced_logs : Math.max(0, raw - windows);
    const ratio = stats.drain3_compression_ratio_percent || 0;
    const reusePercent = progress.total ? Math.round((live.saved_llm_calls || 0) / progress.total * 100) : 0;
    return h(React.Fragment, null,
      h("section", { className: "progress-panel" },
        h("div", { className: "panel-title-row" }, h("div", { className: "live-title" }, h("i"), snapshot.status === "running" ? "正在分析日志特征" : "日志特征分析进度"), h("strong", null, (progress.percent || 0) + "%")),
        h("div", { className: "progress-track" }, h("div", { className: "progress-fill", style: { width: (progress.percent || 0) + "%" } })),
        h("div", { className: "progress-meta" }, h("span", null, (progress.completed || 0) + " / " + (progress.total || 0) + " 个实体已处理"), h("span", null, "预计剩余 " + (live.eta_seconds == null ? "—" : live.eta_seconds + " 秒")))),
      h("section", { className: "realtime-grid" },
        h("div", { className: "compression-card" },
          h("div", { className: "panel-title-row" }, h("b", null, "Drain3 实时压缩"), h("span", null, "持续更新")),
          h("div", { className: "compression-flow" }, h("div", null, h("strong", null, raw), h("span", null, "输入日志行")), h("div", { className: "flow-arrow" }, "⟶"), h("div", { className: "compressed" }, h("strong", null, windows), h("span", null, "模板窗口"))),
          h("div", { className: "compression-track" }, h("div", { style: { width: ratio + "%" } })), h("small", null, "压缩率 " + ratio + "% · 已减少 " + reduced + " 条重复日志")),
        h("div", { className: "speed-card" },
          h("div", { className: "panel-title-row" }, h("b", null, "分析速度"), h("span", null, "近 60 秒")),
          h("svg", { viewBox: "0 0 300 70", preserveAspectRatio: "none", "aria-label": "分析速度趋势" }, h("path", { className: "speed-area", d: "M0 60 C30 56 46 38 72 46 S116 28 146 35 S194 18 221 27 S266 10 300 17 L300 70 L0 70Z" }), h("path", { className: "speed-line", d: "M0 60 C30 56 46 38 72 46 S116 28 146 35 S194 18 221 27 S266 10 300 17" })), h("strong", null, (live.rolling_60s_logs_per_second || 0) + " 条/秒")),
        h("div", { className: "benefit-wrap" }, h("div", { className: "benefit-orb" }, h("b", null, "规则复用收益"), h("strong", null, reusePercent + "%"), h("span", null, "减少 Ollama 调用"), h("hr"), h("small", null, (live.saved_llm_calls || 0) + " 个实体跳过模型", h("br"), "Cache 命中 " + (live.cache_hit_calls || 0) + " 次 · 节省 " + (live.saved_llm_logs || 0) + " 条日志")))));
  }

  function Workspace(props) {
    const [selectedEntity, setSelectedEntity] = useState(null);
    const entities = props.snapshot && props.snapshot.entities || [];
    const features = props.snapshot && props.snapshot.features || [];
    return h("section", { className: "workspace-grid" },
      h("div", { className: "surface queue-surface" }, h("div", { className: "surface-head" }, h("b", null, "风险实体与识别状态"), h("span", null, entities.length + " 个实体")),
        props.snapshot && props.snapshot.preview && h("div", { className: "fact-box" }, "分页预览：本页 " + entities.length + " / 全部 " + props.snapshot.entities_total + " 个实体；候选共 " + props.snapshot.features_total + " 条。完整待审批候选请进入审批队列。", props.snapshot.next_cursor && h("button", { className: "text-button", onClick: props.onNextPage }, "下一页")),
        h("div", { className: "entity-list" }, entities.length === 0 && h("div", { className: "empty-state" }, "上传日志后显示识别队列"), entities.map(function (entity) {
          const traceCount = features.filter(function (feature) {
            return feature.entity && feature.entity.id === entity.entity_id && feature.entity.type === entity.entity_type
              && feature.cluster === entity.cluster && feature.trace_id;
          }).length;
          return h("div", { className: "entity-row", key: entity.entity_key || JSON.stringify([entity.cluster, entity.entity_type, entity.entity_id]) }, h("div", null, h("b", null, entity.entity_id), h("span", null, (entity.cluster || "default") + " · " + (entity.entity_type || "—") + " · " + entity.log_count + " 条关联日志 · AI 调用 " + traceCount + " 次")), h("span", { className: "status-chip " + entity.status }, statusNames[entity.status] || entity.status), h("span", { className: "risk-score" }, Number(entity.risk_score || 0).toFixed(0)), h("button", { className: "text-button", onClick: function () { props.onOpenObservability(props.snapshot.job_id || ""); } }, "查看 AI 观测"), h("button", { className: "text-button", onClick: function () { setSelectedEntity(entity); } }, "查看实体证据"), traceCount > 0 && h("button", { className: "text-button", onClick: function () { props.onOpenTraces("?job_id=" + encodeURIComponent(props.snapshot.job_id || "")); } }, "查看 Trace"), entity.cache_hit && h("span", { className: "skip-llm" }, "Cache 命中"), entity.status === "rule_matched" && h("span", { className: "skip-llm" }, "跳过 LLM"), ["failed", "interrupted"].includes(entity.status) && h("button", { className: "text-button", onClick: function () { props.onRetry(entity.entity_id, entity.entity_key); } }, "重试"));
        })),
        selectedEntity && props.snapshot && h(EntityAnalysisPanel, {
          jobId: props.snapshot.job_id, entityId: selectedEntity.entity_id, entityKey: selectedEntity.entity_key,
        })),
      h("div", { className: "surface feature-surface" }, h("div", { className: "surface-head" }, h("b", null, "候选与复用特征"), h("span", null, features.length + " 条")),
        h("div", { className: "feature-list" }, features.length === 0 && h("div", { className: "empty-state" }, "识别后显示候选特征"), features.map(function (feature) {
          return h("button", { className: "feature-row " + (props.selectedId === feature.candidate_id ? "active" : ""), key: feature.candidate_id, onClick: function () { props.onSelect(feature.candidate_id); } }, h("div", null, h("b", null, feature.title), h("span", null, (feature.entity && feature.entity.id || "") + " · " + feature.summary)), h("span", { className: "status-chip " + feature.status }, feature.origin === "approved_rule" ? "规则复用" : feature.status));
        }))));
  }

  function FeatureList(props) {
    const features = props.features || [];
    return h("section", { className: "surface approval-feature-list" },
      h("div", { className: "surface-head" }, h("b", null, "候选特征"), h("span", null, features.length + " 条")),
      h("div", { className: "feature-list" },
        features.length === 0 && h("div", { className: "empty-state" }, "暂无可审批特征"),
        features.map(function (feature) {
          return h("button", {
            className: "feature-row " + (props.selectedId === feature.candidate_id ? "active" : ""),
            key: feature.candidate_id,
            onClick: function () { props.onSelect(feature.candidate_id); },
          }, h("div", null, h("b", null, feature.title), h("span", null,
            (feature.entity && feature.entity.id || "unknown") + " · " + feature.summary), h("small", null, featureQualityLabel(feature) + (feature.trace_id ? " · 来源：" + (feature.prompt_id || "feature_extract_v3_compact_strict_json_en") + " · " + (feature.model || "—") + " · " + shortHash(feature.trace_id) : " · 来源：历史数据 / 未记录 Trace"))),
          h("span", { className: "status-chip " + feature.status },
            feature.origin === "approved_rule" ? "规则复用" : feature.status));
        })
      )
    );
  }

  // Keep submissions independent of selection; bound database pressure while reviewing.
  function createReviewSubmissionQueue(send, onChange) {
    const states = {}, waiting = [];
    let active = 0;
    function publish() { onChange(Object.assign({}, states)); }
    function pump() {
      while (active < 2 && waiting.length) {
        const key = waiting.shift(), entry = states[key];
        active += 1;
        states[key] = Object.assign({}, entry, { phase: "saving" });
        publish();
        Promise.resolve().then(function () { return send(entry); }).then(function (result) {
          states[key] = Object.assign({}, entry, { phase: "saved", result: result });
        }, function (reason) {
          states[key] = Object.assign({}, entry, { phase: reason && reason.status === 409 ? "conflict" : "error", error: reason, latest: reason && reason.latest });
        }).finally(function () { active -= 1; publish(); pump(); });
      }
    }
    return {
      submit: function (key, entry) {
        if (states[key] && states[key].phase !== "error") return false;
        states[key] = Object.assign({}, entry, { request_key: entry.request_key || "review-" + crypto.randomUUID(), phase: "queued" });
        waiting.push(key);
        publish();
        pump();
        return true;
      },
      retry: function (key) { return states[key] && states[key].phase === "error" && this.submit(key, states[key]); },
      editFailed: function (key) {
        if (!states[key] || !["error", "conflict"].includes(states[key].phase)) return false;
        delete states[key];
        publish();
        return true;
      },
      confirm: function (key, feature) {
        const entry = states[key];
        if (!entry || !["error", "conflict"].includes(entry.phase)) return;
        const sameDecision = ["approved", "rejected"].includes(feature.status) && Object.keys(entry.changes).every(function (field) {
          return field === "review_scope" || JSON.stringify(entry.changes[field]) === JSON.stringify(feature[field]);
        });
        if (sameDecision && entry.phase !== "conflict") {
          states[key] = Object.assign({}, entry, { phase: "saved", verified: true, result: feature });
        } else if (["approved", "rejected"].includes(feature.status) || entry.phase === "conflict" || feature.updated_at !== entry.representative.updated_at) {
          states[key] = Object.assign({}, entry, { phase: "conflict", latest: feature });
        }
        publish();
      },
      hasUnfinished: function () { return Object.values(states).some(function (entry) { return entry.phase !== "saved"; }); },
      clearSaved: function () {
        Object.keys(states).forEach(function (key) { if (states[key].phase === "saved") delete states[key]; });
        publish();
      },
    };
  }

  function reviewSubmissionLabel(entry) {
    if (!entry) return "可连续审批，提交后在后台保存";
    if (entry.phase === "conflict") return "审批冲突 · 草稿已保留";
    if (entry.phase === "error") return "保存未确认";
    const action = entry.changes.status === "approved" ? "批准" : "驳回";
    return (entry.verified ? "服务器已" : "") + action + (entry.phase === "saved" ? " · 已保存" : " · 保存中…");
  }

  function ReviewGroupList(props) {
    const groups = props.groups || [];
    return h("section", { className: "surface approval-feature-list" },
      h("div", { className: "surface-head" }, h("b", null, "新候选审批"), h("div", { className: "review-group-head-meta" }, (props.totalGroups || 0) + " 组 · " + (props.totalCandidates || 0) + " 个候选", h("button", { type: "button", className: "secondary-button review-refresh-button", disabled: props.refreshing || props.saving, onClick: props.onRefresh }, props.refreshing ? "刷新中…" : "刷新"))),
      h("div", { className: "feature-list" },
        props.loading && groups.length === 0 && h("div", { className: "empty-state" }, "正在加载持久化审批队列…"),
        !props.loading && groups.length === 0 && h("div", { className: "empty-state" }, "暂无待审批特征"),
        groups.map(function (group) {
          const active = props.selectedKey === group.review_key;
          const submission = (props.submissions || {})[group.review_key];
          return h("button", {
            className: "feature-row " + (active ? "active" : "") + (submission ? " review-" + submission.phase : ""),
            key: group.review_key,
            onClick: function () { props.onSelect(group.review_key); },
          }, h("div", null,
            h("b", null, group.title || group.problem_code || "未命名问题"),
            h("span", null, group.problem_code || "未知问题"),
            h("small", null, "候选 " + group.candidate_count + " · 实体 " + group.affected_entity_count + " · 日志命中 " + group.occurrence_count + " 次"),
            h("small", null, timeText(group.first_seen) + " — " + timeText(group.last_seen))),
          h("span", { className: "status-chip pending" }, submission ? reviewSubmissionLabel(submission) : group.importance || "待审批"));
        }),
        props.hasMore && h("button", { className: "secondary-button review-load-more", disabled: props.refreshing || props.saving, onClick: props.onLoadMore }, props.refreshing ? "加载中…" : "加载更多")
      )
    );
  }

  function ExpertOpinionsPanel(props) {
    const feature = props.feature;
    const identity = feature ? feature.job_id + "/" + feature.candidate_id : "";
    const [request, setRequest] = useState({ identity: "", data: null, error: "" });
    const [retry, setRetry] = useState(0);
    useEffect(function () {
      let active = true;
      setRequest({ identity: identity, data: null, error: "" });
      if (feature) api.expertOpinions(feature.job_id, feature.candidate_id).then(function (data) {
        if (active) setRequest({ identity: identity, data: data, error: "" });
      }).catch(function () {
        if (active) setRequest({ identity: identity, data: null, error: "未能读取专家记录，请重试。" });
      });
      return function () { active = false; };
    }, [identity, retry]);
    const current = request.identity === identity ? request : { data: null, error: "" };
    const data = current.data;
    return h("section", { className: "surface expert-opinions", "aria-label": "三个专家的审批参考", "aria-busy": !!feature && !data && !current.error },
      h("div", { className: "surface-head" }, h("b", null, "三个专家 · 审批参考"), h("span", null, "结论 · 关键依据 · 需要你确认")),
      h("div", { className: "expert-opinions-body" },
        !feature && h("div", { className: "empty-state" }, "选择候选后查看专家意见"),
        feature && h("p", { className: "expert-scope" }, "当前审批组的代表候选 · " + (data && data.entity_id || feature.entity_id || feature.entity && feature.entity.id || "—") + " · " + (data && data.model || feature.model || "未记录模型"), h("small", null, "意见对应这一候选的分析记录；同组其他候选需结合各自证据判断。")),
        feature && !data && !current.error && h("div", { className: "empty-state", role: "status" }, "正在读取专家记录…"),
        current.error && h("div", { className: "expert-load-error", role: "alert" }, current.error, h("button", { type: "button", className: "secondary-button", onClick: function () { setRetry(function (value) { return value + 1; }); } }, "重新读取")),
        data && h(React.Fragment, null,
          h("div", { className: "expert-cards" }, (data.opinions || []).map(function (opinion) {
            return h("article", { className: "expert-card expert-" + opinion.state, key: identity + "/" + opinion.role_id },
              h("div", { className: "expert-card-head" }, h("b", null, opinion.name), h("span", null, opinion.kind)),
              h("h3", { className: "expert-conclusion" }, opinion.conclusion),
              h("div", { className: "expert-fact" }, h("b", null, "关键依据"), h("p", null, opinion.basis)),
              h("div", { className: "expert-confirmation" }, h("b", null, "需要你确认"), h("p", null, opinion.confirmation)),
              (opinion.records || []).length > 0 && h("details", { className: "expert-records" }, h("summary", null, "查看对应记录（" + opinion.records.length + "）"), (opinion.records || []).map(function (record) {
                return h("section", { className: "expert-record", key: record.artifact_id }, h("b", null, record.title), h("dl", null, (record.fields || []).map(function (field, index) { return h("div", { key: index }, h("dt", null, field.label), h("dd", null, field.value)); })), h("small", null, "分析记录 " + record.run_id + " · 产物 " + record.artifact_id + " · " + timeText(record.created_at)));
              })),
              h("small", { className: "expert-source" }, "来源：" + opinion.source));
          })),
          h("p", { className: "expert-overview" }, data.overview, h("small", null, "以上摘要由已保存记录整理；审批决定仍由你确认。"))
        )
      )
    );
  }

  function evidenceSemanticLabel(template, index) {
    const riskSemantic = template && template.risk_semantic || {};
    const semanticFields = riskSemantic.semantic_fields || {};
    const extractedFields = template && template.semantic_fields || {};
    const extractedXid = Array.isArray(extractedFields.xid_code) && extractedFields.xid_code.length
      ? extractedFields.xid_code[0].value : extractedFields.xid_code;
    const xidCode = semanticFields.xid_code != null ? semanticFields.xid_code : extractedXid;
    return {
      name: xidCode != null ? "Xid " + xidCode : "证据模板 " + String(index + 1).padStart(2, "0"),
      riskType: riskSemantic.risk_type || template.category || "未分类语义",
      severity: riskSemantic.severity || template.severity || "unknown",
    };
  }

  function FeatureEvidence(props) {
    const feature = props.feature;
    const templates = feature && feature.source_templates || [];
    const semanticLabels = templates.map(evidenceSemanticLabel);
    const [selectedTemplateIndex, setSelectedTemplateIndex] = useState(0);
    useEffect(function () {
      setSelectedTemplateIndex(0);
      props.onSelectTemplate && props.onSelectTemplate(templates[0] || null);
    }, [feature && feature.candidate_id]);
    return h("section", { className: "surface evidence-panel" },
      h("div", { className: "surface-head" }, h("b", null, "当前特征关联的证据模板"), h("span", null, templates.length + " 个证据模板")),
      h("div", { className: "evidence-body" },
        h("div", { className: "evidence-notice" }, feature ? "当前选择的是 1 个候选特征；以下 " + templates.length + " 个 Drain3 模板是它的脱敏证据，不是 " + templates.length + " 个候选特征。系统未保存原始日志。" : "当前展示 Drain3 脱敏特征模板，系统未保存原始日志"),
        !feature && h("div", { className: "empty-state" }, "选择特征后查看日志证据"),
        feature && templates.length === 0 && h("div", { className: "empty-state" }, "暂无脱敏模板证据"),
        feature && templates.length > 1 && h("div", { className: "evidence-relation" },
          h("b", null, "归并关系"),
          h("span", null, semanticLabels.map(function (item) { return item.name; }).join(" + ") + " → " + (feature.title || "当前候选特征")),
          h("small", null, "同属当前候选特征，分别保留模板 Hash 与确定性风险语义")),
        templates.map(function (template, index) {
          const firstSeen = template.first_seen || feature.window_start || "—";
          const lastSeen = template.last_seen || feature.window_end || "—";
          const semantic = semanticLabels[index];
          return h("button", { className: "evidence-template " + (selectedTemplateIndex === index ? "active" : ""), key: (template.template_hash || "template") + "-" + index, onClick: function () { setSelectedTemplateIndex(index); props.onSelectTemplate && props.onSelectTemplate(template); } },
            h("div", { className: "evidence-meta" },
              h("span", { className: "evidence-number" }, "证据模板 " + String(index + 1).padStart(2, "0")),
              h("span", null, template.component || "unknown"),
              h("span", null, template.category || "unknown"),
              h("span", null, template.severity || "unknown"),
              h("b", null, String(template.count || 0) + " 次")),
            h("div", { className: "semantic-evidence-summary" }, h("b", null, semantic.name), h("span", null, "风险语义 " + semantic.riskType), h("em", { className: "risk-level " + String(semantic.severity).toLowerCase() }, String(semantic.severity).toUpperCase())),
            h("code", null, template.template || "无模板文本"),
            h("small", null, "Hash " + (template.template_hash || "—")),
            h("small", null, firstSeen + " — " + lastSeen));
        })
      )
    );
  }

  function reviewDraftFromFeature(feature, selectedTemplate) {
    if (!feature) return null;
    const templates = feature.source_templates || [];
    if (!templates.some(function (item) { return selectedTemplate && item.template_hash === selectedTemplate.template_hash; })) selectedTemplate = templates[0];
    if (!selectedTemplate || !selectedTemplate.template_hash) {
      return { title: feature.title || "", summary: feature.summary || "", importance: feature.importance || "medium", tags: (feature.tags || []).join(", "), reviewer_note: feature.reviewer_note || "" };
    }
    const templateSummary = "Drain3 模板：" + (selectedTemplate.template || "暂无模板文本");
    return {
      title: feature.title || "",
      summary: [feature.summary || "", templateSummary].filter(Boolean).join("\n\n"),
      importance: feature.importance || "medium",
      tags: (feature.tags || []).join(", "),
      reviewer_note: feature.reviewer_note || "基于当前证据模板生成审批草稿：" + selectedTemplate.template_hash,
    };
  }

  function ReviewEditor(props) {
    const [draft, setDraft] = useState(null);
    const [dirty, setDirty] = useState(false);
    const draftIdentity = useRef("");
    const selectedTemplate = props.selectedTemplate || {};
    const locked = !!props.submission || props.loading;
    const decidedStatus = props.feature && ["approved", "rejected"].includes(props.feature.status) ? props.feature.status : "";
    const featureIdentity = props.feature ? (props.feature.candidate_id || props.feature.approval_key || "") + (props.submission && props.submission.verified ? ":verified" : "") : "";
    useEffect(function () {
      if (!featureIdentity) {
        draftIdentity.current = "";
        setDraft(null);
        setDirty(false);
        props.onDirtyChange && props.onDirtyChange(false);
        return;
      }
      if (draftIdentity.current === featureIdentity) return;
      draftIdentity.current = featureIdentity;
      setDraft(props.submission ? Object.assign({}, props.submission.changes, { tags: (props.submission.changes.tags || []).join(", ") }) : reviewDraftFromFeature(props.feature, props.selectedTemplate));
      setDirty(false);
      props.onDirtyChange && props.onDirtyChange(false);
    }, [featureIdentity]);
    if (!props.feature || !draft) return h("section", { className: "surface review-editor empty-state" }, "选择一条特征进行人工审批");
    function setField(key, value) {
      setDraft(function (current) { return Object.assign({}, current, { [key]: value }); });
      setDirty(true);
      props.onDirtyChange && props.onDirtyChange(true);
    }
    function field(label, key, type) {
      const controlProps = { value: draft[key], disabled: locked, onChange: function (event) { setField(key, event.target.value); } };
      return h("label", null, label, type === "textarea" ? h("textarea", controlProps) : h("input", controlProps));
    }
    function save(status) {
      if (props.onSave(Object.assign({}, draft, { tags: draft.tags.split(",").map(function (tag) { return tag.trim(); }).filter(Boolean), status: status }))) {
        setDirty(false);
        props.onDirtyChange && props.onDirtyChange(false);
      }
    }
    return h("section", { className: "surface review-editor" + (props.submission ? " review-" + props.submission.phase : "") }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "人工审批"), h("span", null, props.feature.origin === "approved_rule" ? "来自批准规则库" : "来自模型 + Drain3")), h("span", { className: "review-dirty-indicator " + (dirty ? "dirty" : "clean") }, dirty ? "有未保存更改" : "草稿已同步")), h("div", { className: "review-save-feedback", role: "status", "aria-live": "polite" }, !props.submission && decidedStatus ? "该候选已" + (decidedStatus === "approved" ? "批准" : "驳回") + "，可编辑内容，不能反向更改审批决定。" : reviewSubmissionLabel(props.submission), props.submission && ["error", "conflict"].includes(props.submission.phase) && h(React.Fragment, null, h("span", null, props.failureMessage), props.submission.latest && h("span", { className: "review-latest-decision" }, "服务器最新决定：" + ({ approved: "已批准", rejected: "已驳回", pending: "待审批" }[props.submission.latest.status] || props.submission.latest.status) + " · " + (props.submission.latest.title || "") + " · " + timeText(props.submission.latest.updated_at)), props.submission.phase === "error" && h("button", { className: "text-button", onClick: props.onRetry }, "重试保存"), h("button", { className: "text-button", disabled: props.submission.phase === "conflict" && !props.submission.latest, onClick: function () { setDirty(true); props.onEditFailed(); } }, props.submission.phase === "conflict" ? "基于最新版本编辑" : "修改后重试"), h("button", { className: "text-button", onClick: props.onDismissFailed }, "移出本次列表"))), h("div", { className: "editor-body" }, field("特征标题", "title"), field("特征摘要（所选模板证据）", "summary", "textarea"), h("label", null, "重要性", h("select", { value: draft.importance, disabled: locked, onChange: function (event) { setField("importance", event.target.value); } }, ["critical", "high", "medium", "low"].map(function (level) { return h("option", { key: level, value: level }, level); }))), field("标签（逗号分隔）", "tags"), field("审批备注", "reviewer_note", "textarea"), h("div", { className: "fact-box" }, "执行模型：", props.feature.model || "—", h("br"), "Provider：", props.feature.provider || "—", h("br"), "Model Profile：", props.feature.model_profile_id || "—", h("br"), "Prompt：", props.feature.prompt_id || "—", h("br"), "Job：", props.feature.job_id || "—", h("br"), "Trace：", props.feature.trace_id || "—", h("br"), "审批身份：", props.feature.approval_key || "—"), h("div", { className: "fact-box" }, "当前证据模板：", selectedTemplate.template_hash || "—", h("br"), "组件 " + (selectedTemplate.component || "—") + " · 类别 " + (selectedTemplate.category || "—") + " · 次数 " + (selectedTemplate.count || 0), h("br"), selectedTemplate.template || "暂无模板文本"), h("div", { className: "fact-box" }, featureQualityLabel(props.feature), h("br"), "Evaluator Score：" + (props.feature.evaluator_result && props.feature.evaluator_result.score != null ? props.feature.evaluator_result.score : "—"), h("br"), "实体 " + (props.feature.entity && props.feature.entity.id || "") + " · 风险分 " + props.feature.risk_score + " · 日志命中 " + props.feature.occurrence_count + " 次", h("br"), props.feature.trace_id ? "来源 " + (props.feature.prompt_id || "feature_extract_v3_compact_strict_json_en") + " · " + (props.feature.model || "—") + " · " + props.feature.trace_id : "来源：历史数据 / 未记录 Trace"), props.feature.trace_id && h("button", { className: "text-button trace-link", onClick: function () { props.onOpenTrace(props.feature.trace_id); } }, "查看 AI Trace"), h("div", { className: "editor-actions" }, h("button", { className: "reject-button", disabled: locked || decidedStatus === "approved", onClick: function () { save("rejected"); } }, "驳回"), h("button", { className: "primary-button", disabled: locked || decidedStatus === "rejected", onClick: function () { save("approved"); } }, "批准并写入规则库"))));
  }

  function PromptManagement(props) {
    const items = props.prompts || [];
    const active = items.filter(function (item) { return item.status === "active"; }).length;
    const types = Array.from(new Set(items.map(function (item) { return item.analysis_type; })));
    const groups = types.map(function (type) { return [type, items.filter(function (item) { return item.analysis_type === type; })]; });
    return h(React.Fragment, null,
      h("section", { className: "metrics-grid" }, h(Metric, { label: "Prompt 总数", value: items.length }), h(Metric, { label: "启用中", value: active, tone: "green" }), h(Metric, { label: "分析流程数", value: types.length }), h(Metric, { label: "默认 Prompt", value: props.currentPrompt || "—", tone: "orange" })),
      h("section", { className: "surface harness-surface" }, h("div", { className: "surface-head" }, h("b", null, "Prompt 管理"), h("span", null, "管理不同 AI 分析流程使用的 Prompt 版本、默认配置和调用关系")),
        items.length === 0 && h("div", { className: "empty-state" }, "暂无 Prompt，请检查 prompts/ 目录和 Prompt Registry 配置。"),
        groups.map(function (group) { return h("div", { className: "prompt-group", key: group[0] }, h("h3", null, analysisLabels[group[0]] || group[0]), group[1].map(function (prompt) { return h("div", { className: "prompt-row", key: prompt.prompt_id }, h("div", { className: "prompt-name" }, h("b", null, prompt.display_name || prompt.prompt_id), h("span", null, prompt.prompt_id + " · " + (prompt.description || ""))), h("span", { className: "status-chip " + prompt.status }, prompt.status === "active" ? "启用" : prompt.status), h("span", null, prompt.is_default ? "默认" : "—"), h("code", null, shortHash(prompt.prompt_hash)), h("span", null, (prompt.used_by_models || []).join(", ") || "—"), h("span", null, timeText(prompt.last_used_at)), h("button", { className: "text-button", onClick: function () { props.onOpenPrompt(prompt.prompt_id); } }, "查看")); })); })));
  }

  function FieldHelp(props) {
    return h("div", { className: "field-help" }, h("b", null, props.name), h("span", null, props.value == null || props.value === "" ? "—" : String(props.value)), h("small", null, props.help));
  }

  function Tabs(props) {
    return h("div", { className: "tabs" }, props.items.map(function (item) {
      return h("button", { key: item[0], className: props.active === item[0] ? "active" : "", onClick: function () { props.onChange(item[0]); } }, item[1]);
    }));
  }

  function PromptDrawer(props) {
    const item = props.item;
    const [tab, setTab] = useState("overview");
    const [content, setContent] = useState(item.content || "");
    const [note, setNote] = useState("");
    useEffect(function () { setContent(item.content || ""); setNote(""); }, [item.prompt_id, item.prompt_hash]);
    const overview = h(React.Fragment, null,
      h("h3", null, "字段说明"),
      h("div", { className: "field-grid" }, Object.keys(promptFieldHelp).map(function (key) { return h(FieldHelp, { key: key, name: key, value: key === "prompt_hash" ? shortHash(item[key]) : item[key], help: promptFieldHelp[key] }); })));
    const promptContent = h(React.Fragment, null,
      h("h3", null, "Prompt 内容（当前版本可编辑）"),
      h("textarea", { className: "prompt-editor", value: content, onChange: function (event) { setContent(event.target.value); } }),
      h("label", { className: "prompt-note" }, "变更说明", h("input", { value: note, placeholder: "例如：补充 JSON 输出约束", onChange: function (event) { setNote(event.target.value); } })),
      h("div", { className: "editor-actions drawer-actions" }, h("button", { className: "primary-button", onClick: function () { props.onSave(item.prompt_id, content, note); } }, "保存当前版本")));
    const recent = item.recent_traces || [];
    const calls = h(React.Fragment, null,
      h("h3", null, "关联调用"),
      recent.length === 0 && h("p", { className: "drawer-empty" }, "暂无关联调用。"),
      recent.map(function (trace) {
        return h("article", { className: "trace-card", key: trace.trace_id }, h("b", null, shortHash(trace.trace_id)), h("span", null, timeText(trace.created_at) + " · " + (trace.model || "—") + " · " + (traceStatus[trace.status] || trace.status)), h("button", { className: "text-button", onClick: function () { props.onOpenTrace(trace.trace_id); } }, "查看 Trace"));
      }));
    const versions = h(React.Fragment, null,
      h("h3", null, "版本信息"),
      h(CodeBlock, { value: { version: item.version, prompt_hash: item.prompt_hash, path: item.path, status: item.status, is_default: item.is_default, created_at: item.created_at, updated_at: item.updated_at } }),
      h("h3", null, "版本历史"),
      (item.history || []).length === 0 && h("p", { className: "drawer-empty" }, "暂无历史版本。首次保存后，旧内容会进入版本历史。"),
      (item.history || []).map(function (version) { return h("article", { className: "version-card", key: version.saved_at + version.sha256 }, h("b", null, shortHash(version.sha256)), h("span", null, timeText(version.saved_at) + (version.note ? " · " + version.note : "")), h(CodeBlock, { value: version.content })); }));
    return h(React.Fragment, null,
      h(Tabs, { active: tab, onChange: setTab, items: [["overview", "概览"], ["content", "Prompt 内容"], ["calls", "关联调用"], ["versions", "版本信息"]] }),
      tab === "overview" && overview,
      tab === "content" && promptContent,
      tab === "calls" && calls,
      tab === "versions" && versions);
  }

  function AITracePage(props) {
    const traces = props.traces || [];
    const status = props.harness || {};
    return h(React.Fragment, null,
      h("section", { className: "metrics-grid" }, h(Metric, { label: "今日 AI 调用", value: status.today_calls || 0 }), h(Metric, { label: "成功率", value: Math.round((status.success_rate || 0) * 100) + "%", tone: "green" }), h(Metric, { label: "平均耗时", value: (status.avg_latency_ms || 0) + " ms" }), h(Metric, { label: "当前 Prompt", value: status.current_prompt_id || "—", tone: "orange" }), h(Metric, { label: "Trace 状态", value: status.trace_enabled ? "ON" : "OFF" })),
      h("section", { className: "surface harness-surface" }, h("div", { className: "surface-head" }, h("b", null, "AI 调用追踪"), h("span", null, "查看每次模型调用的 Prompt、Evidence、输出和校验状态")),
        h("div", { className: "trace-filters" }, ["job_id", "trace_id", "status", "prompt_id"].map(function (key) {
          return h("label", { key: key }, key, h("input", { value: props.traceFilters[key] || "", onChange: function (event) { props.onFilter(Object.assign({}, props.traceFilters, { [key]: event.target.value })); } }));
        }), h("button", { className: "text-button", onClick: function () { props.onFilter({ job_id: "", trace_id: "", status: "", prompt_id: "" }); } }, "清空过滤")),
        traces.length === 0 && h("div", { className: "empty-state" }, "暂无 AI 调用记录。完成一次日志特征识别后会在这里记录。"),
        traces.length > 0 && h("div", { className: "trace-table" }, h("div", { className: "trace-head" }, "时间", "Job", "实体", "Prompt", "模型", "状态", "耗时", "操作"), traces.map(function (trace) { return h("div", { className: "trace-row", key: trace.trace_id }, h("span", null, timeText(trace.created_at)), h("code", null, shortHash(trace.job_id)), h("span", null, (trace.entity_type || "") + ":" + (trace.entity_id || "—")), h("span", null, trace.prompt_id), h("span", null, trace.model || "—"), h("span", { className: "status-chip " + trace.status }, traceStatus[trace.status] || trace.status), h("span", null, (trace.latency_ms || 0) + " ms"), h("button", { className: "text-button", onClick: function () { props.onOpenTrace(trace.trace_id); } }, "查看")); }))));
  }

  function TraceDrawer(props) {
    const item = props.item;
    const [tab, setTab] = useState("overview");
    return h(React.Fragment, null,
      h(Tabs, { active: tab, onChange: setTab, items: [["overview", "概览"], ["profile", "Model Profile"], ["evidence", "Evidence"], ["prompt", "Prompt"], ["output", "模型输出"], ["validation", "校验结果"], ["evaluator", "Evaluator 结果"]] }),
      tab === "overview" && h(React.Fragment, null, h(CodeBlock, { value: { trace_id: item.trace_id, job_id: item.job_id, candidate_id: item.candidate_id, entity_type: item.entity_type, entity_id: item.entity_id, provider: item.provider, model: item.model, prompt_id: item.prompt_id, prompt_hash: item.prompt_hash, input_evidence_hash: item.input_evidence_hash, latency_ms: item.latency_ms, created_at: item.created_at, status: item.status } }), props.rule && h("button", { className: "primary-button lineage-trace", onClick: function () { props.onOpenRule(props.rule.rule_id); } }, "查看关联批准规则")),
      tab === "profile" && h(CodeBlock, { value: { model_profile_id: item.model_profile_id || "无数据", parameter_size: item.parameter_size || "无数据", context_window_tokens: item.context_window_tokens || "无数据", recommended_input_tokens: item.recommended_input_tokens || "无数据", max_output_tokens: item.max_output_tokens || "无数据", thinking_enabled: item.thinking_enabled, model_options: item.model_options || {}, context_budget: item.context_budget || {}, evidence_build_meta: item.evidence_build_meta || {} } }),
      tab === "evidence" && h(CodeBlock, { value: item.input_evidence || "当前 trace 未保存完整 evidence，仅保存 hash。" }),
      tab === "prompt" && h(CodeBlock, { value: { prompt_id: item.prompt_id, prompt_hash: item.prompt_hash, prompt_path: item.prompt_path, prompt_content: item.prompt_content || "当前接口未返回 Prompt 内容。" } }),
      tab === "output" && h(CodeBlock, { value: { raw_output: item.raw_output, parsed_output: item.parsed_output } }),
      tab === "validation" && h(CodeBlock, { value: item.validation_result }),
      tab === "evaluator" && h(CodeBlock, { value: item.evaluator_result || { passed: false, errors: [], warnings: [], score: 0, rule_results: [] } }));
  }

  function thinkingBadge(enabled) {
    if (enabled === true) return h("span", { className: "status-chip success" }, "Thinking ON");
    if (enabled === false) return h("span", { className: "status-chip model_failed" }, "Thinking OFF");
    return h("span", { className: "status-chip" }, "未知");
  }

  function Drawer(props) {
    if (!props.item) return null;
    return h("div", { className: "drawer-mask", onClick: props.onClose }, h("aside", { className: "drawer", onClick: function (event) { event.stopPropagation(); } }, h("div", { className: "drawer-head" }, h("div", null, h("b", null, props.title), h("span", null, props.subtitle || "")), h("button", { onClick: props.onClose }, "×")), props.children));
  }

  function CodeBlock(props) { return h("pre", { className: "code-block" }, typeof props.value === "string" ? props.value : JSON.stringify(props.value || {}, null, 2)); }

  const obsStatusText = {
    reused_rule: "规则复用", model_running: "模型调用中", model_success: "模型成功", model_timeout: "模型超时",
    model_failed: "模型失败", parse_failed: "解析失败", schema_failed: "Schema 失败", evaluator_failed: "Evaluator 拦截",
    no_feature: "无关键特征", candidate_generated: "已生成候选", waiting_review: "等待审批", approved: "已批准", rejected: "已驳回",
    pending: "等待分析", skipped: "低风险跳过",
  };

  function AIObservabilityPage(props) {
    const summary = props.summary || {};
    const progress = props.progress || null;
    const events = props.events || [];
    const funnel = progress && progress.summary || {};
    const total = funnel.risk_entities_total || 0;
    const [v2, setV2] = useState({ observations: [], timeline: [], metrics: null, selected: null, error: "" });
    const [stageFilter, setStageFilter] = useState("");
    const [replayMode, setReplayMode] = useState("historical");
    const [replayState, setReplayState] = useState(null);
    const [replayDiff, setReplayDiff] = useState(null);
    const [selectedSpan, setSelectedSpan] = useState(null);
    const estimatedCost = v2.metrics && v2.metrics.estimated_cost;
    const estimatedCostText = !estimatedCost ? "不可计算" : (
      estimatedCost.amount !== undefined
        ? estimatedCost.currency + " " + Number(estimatedCost.amount).toFixed(6)
        : Object.keys(estimatedCost.by_currency || {}).map(function (currency) { return currency + " " + Number(estimatedCost.by_currency[currency]).toFixed(6); }).join(" · ")
    );
    const stageMetrics = v2.metrics && v2.metrics.stages || {};
    const maxP95 = Math.max.apply(null, [0].concat(Object.keys(stageMetrics).map(function (stage) { return Number(stageMetrics[stage].p95_latency_ms || 0); })));
    function loadTimeline(observation, stage) {
      if (!observation) return Promise.resolve();
      const query = stage ? "?stage=" + encodeURIComponent(stage) : "";
      return api.observationTimeline(observation.observation_id, query).then(function (timeline) {
        setV2(function (current) { return Object.assign({}, current, { selected: observation, timeline: timeline.items || [], error: "" }); });
      });
    }
    function openSpan(spanId) {
      api.observabilitySpan(spanId).then(setSelectedSpan).catch(function (reason) {
        setV2(function (current) { return Object.assign({}, current, { error: reason.message }); });
      });
    }
    useEffect(function () {
      Promise.all([api.observations(), api.observabilityMetricsV2()]).then(function (values) {
        const observations = values[0].items || [], selected = observations[0] || null;
        setV2({ observations: observations, timeline: [], metrics: values[1], selected: selected, error: "" });
        return loadTimeline(selected, "");
      }).catch(function (reason) { setV2(function (current) { return Object.assign({}, current, { error: reason.message }); }); });
    }, [progress && progress.job_id]);
    function startReplay(traceId) {
      if (!traceId) return;
      if (!window.confirm(replayMode === "model" ? "重新调用原模型会产生真实调用，确认继续？" : "确认使用历史输出重新执行校验？")) return;
      setReplayDiff(null);
      api.createReplay({ source_trace_id: traceId, mode: replayMode, confirmed: true, operator: "local-operator" }).then(function (created) {
        setReplayState(created);
        function poll(remaining) {
          api.replay(created.replay_id).then(function (current) {
            setReplayState(current);
            if ((current.status === "pending" || current.status === "running") && remaining > 0) {
              window.setTimeout(function () { poll(remaining - 1); }, 500);
              return;
            }
            if (current.status === "completed") api.replayDiff(created.replay_id).then(setReplayDiff);
          }).catch(function (reason) { setReplayState({ status: "failed", error_message: reason.message }); });
        }
        poll(40);
      }).catch(function (reason) { setReplayState({ status: "failed", error_message: reason.message }); });
    }
    const funnelItems = [
      ["输入风险实体", funnel.risk_entities_total || 0],
      ["规则复用命中", funnel.rule_reused || 0],
      ["进入 AI 分析", funnel.ai_required || 0],
      ["模型成功返回", funnel.model_success || 0],
      ["Schema 通过", funnel.schema_passed || 0],
      ["Evaluator 通过", funnel.evaluator_passed || 0],
      ["Evaluator 拦截", funnel.evaluator_failed || 0],
      ["候选特征", funnel.candidate_features || 0],
      ["已批准规则", funnel.approved_rules || 0],
    ];
    const stages = [
      ["任务创建", "Job 已创建"], ["实体筛选", total + " 个风险实体"], ["规则复用", (funnel.rule_reused || 0) + " 个命中"],
      ["Evidence 构造", (funnel.ai_required || 0) + " 个待分析"], ["Prompt 加载", progress && progress.prompt_id || "—"],
      ["模型调用", progress && progress.current_message || "—"], ["JSON 解析", (funnel.parse_success || 0) + " 个成功"],
      ["Schema 校验", (funnel.schema_passed || 0) + " 个通过"], ["Evaluator", (funnel.evaluator_passed || 0) + " 个通过"],
      ["候选特征", (funnel.candidate_features || 0) + " 个生成"], ["人工审批", "等待处理"], ["规则沉淀", (funnel.approved_rules || 0) + " 条"],
    ];
    if (!progress) return h("section", { className: "surface export-surface" }, h("h2", null, "暂无 AI 分析任务"), h("p", null, "完成一次日志特征识别后，系统会在这里展示 AI 分析进度、失败原因和规则生成路径。"), h("button", { className: "primary-button", onClick: props.onNewAnalysis }, "去新建分析"));
    return h(React.Fragment, null,
      h("div", { className: "page-head obs-head" }, h("div", null, h("h1", null, "AI 分析观测"), h("p", null, "实时查看 AI 分析进度、失败原因和规则生成路径")), h("button", { className: "primary-button", onClick: props.onRefresh }, "刷新状态")),
      h("section", { className: "metrics-grid" },
        h(Metric, { label: "当前运行任务", value: summary.running_jobs || 0, tone: "orange" }),
        h(Metric, { label: "进入 AI 分析实体", value: summary.ai_required || 0 }),
        h(Metric, { label: "模型成功率", value: Math.round((summary.model_success_rate || 0) * 1000) / 10 + "%", tone: "green" }),
        h(Metric, { label: "进入 Evaluator", value: summary.evaluator && summary.evaluator.total || 0 }),
        h(Metric, { label: "Evaluator 拦截", value: summary.evaluator && summary.evaluator.failed || 0, tone: "red" }),
        h(Metric, { label: "证据引用错误", value: summary.evaluator && summary.evaluator.evidence_reference_errors || 0 }),
        h(Metric, { label: "RCA / 建议越界", value: summary.evaluator && summary.evaluator.forbidden_claim_errors || 0 }),
        h(Metric, { label: "质量门禁通过率", value: Math.round(((summary.evaluator && summary.evaluator.pass_rate) || 0) * 1000) / 10 + "%", tone: "green" }),
        h(Metric, { label: "AI Cache 命中", value: summary.cache_hit_count || 0, tone: "green" }),
        h(Metric, { label: "候选特征生成", value: summary.candidate_feature_count || 0, tone: "orange" }),
        h(Metric, { label: "正常完成但无特征", value: summary.no_feature_count || 0 })),
      h("section", { className: "surface observability-v2" },
        h("div", { className: "surface-head" }, h("div", null, h("b", null, "分析链路时间线"), h("span", null, "Observation · Span · Replay")), h("div", { className: "obs-v2-metrics" }, h("span", null, "Span " + (v2.metrics && v2.metrics.span_count || 0)), h("span", null, "阶段最大 P95 " + maxP95 + " ms"), h("span", null, "Token 用量 " + (v2.metrics && v2.metrics.usage && (v2.metrics.usage.input_tokens + v2.metrics.usage.output_tokens) || 0)), h("span", null, "估算成本 " + estimatedCostText))),
        v2.error && h("div", { className: "empty-state error" }, v2.error),
        !v2.error && !v2.observations.length && h("div", { className: "empty-state" }, "暂无 Span 数据。旧版 Trace 仍可在 AI 调用追踪中查看。"),
        v2.observations.length > 0 && h("div", { className: "obs-v2-layout" },
          h("div", { className: "obs-v2-runs" }, v2.observations.map(function (item) { return h("button", { key: item.observation_id, className: v2.selected && v2.selected.observation_id === item.observation_id ? "active" : "", onClick: function () { loadTimeline(item, stageFilter); } }, h("b", null, item.job_id), h("small", null, item.status + " · " + timeText(item.updated_at))); })),
          h("div", { className: "obs-v2-timeline" },
            h("div", { className: "obs-v2-toolbar" }, h("select", { value: stageFilter, onChange: function (event) { const next = event.target.value; setStageFilter(next); loadTimeline(v2.selected, next); } }, h("option", { value: "" }, "全部阶段"), ["input", "normalize", "drain3", "aggregate", "rule_cache", "evidence", "prompt", "model", "parse", "schema", "evaluator", "candidate", "approval"].map(function (stage) { return h("option", { key: stage, value: stage }, stage); })), h("span", null, "失败阶段可通过状态颜色识别")),
            v2.timeline.map(function (span) { return h("article", { className: "obs-span " + span.status, key: span.span_id }, h("i"), h("div", null, h("b", null, span.stage + " · " + span.name), h("small", null, span.status + " · " + (span.duration_ms || (span.attributes || {}).latency_ms || 0) + " ms")), h("button", { className: "text-button", onClick: function () { openSpan(span.span_id); } }, "详情"), span.trace_id && h("button", { className: "text-button", onClick: function () { props.onOpenTrace(span.trace_id); } }, "Trace")); }),
            !v2.timeline.length && h("div", { className: "empty-state compact" }, "当前筛选没有 Span"))),
        h("div", { className: "replay-panel" }, h("div", null, h("b", null, "安全 Replay"), h("span", null, "历史结果重放不调用模型；重新调用原模型需要人工确认，且结果不会写入规则。")), h("select", { value: replayMode, onChange: function (event) { setReplayMode(event.target.value); } }, h("option", { value: "historical" }, "历史结果重放"), h("option", { value: "model" }, "重新调用原模型")), h("button", { className: "secondary-button", disabled: !(progress && progress.entities || []).some(function (item) { return item.trace_id; }), onClick: function () { const entity = (progress && progress.entities || []).find(function (item) { return item.trace_id; }); startReplay(entity && entity.trace_id); } }, "创建 Replay"), replayState && h("span", { className: "status-chip " + replayState.status }, replayState.error_message || replayState.status), replayDiff && h("div", { className: "replay-diff" }, h("b", null, replayDiff.changed ? "版本差异：有变化" : "版本差异：无变化"), h("span", null, "新增 " + (replayDiff.added || 0) + " · 删除 " + (replayDiff.removed || 0) + " · 修改 " + (replayDiff.modified || 0))))),
      h("section", { className: "surface obs-progress" }, h("div", { className: "surface-head" }, h("b", null, "当前任务阶段"), h("span", null, progress.job_id + " · " + progress.status)),
        h("div", { className: "obs-tags" }, h("span", null, progress.source_file || "上传结果"), h("span", null, "Profile " + (progress.model_profile_id || "—")), h("span", null, "模型 " + (progress.model || "—")), h("span", null, "Thinking " + ((progress.model_profile && progress.model_profile.thinking_enabled) ? "ON" : "OFF")), h("span", null, "预算 " + ((progress.model_profile && progress.model_profile.max_templates) || "—") + " templates / " + ((progress.model_profile && progress.model_profile.max_evidence_chars) || "—") + " chars"), h("span", null, "Prompt " + (progress.prompt_id || "—")), h("span", null, "轮询刷新 2s")),
        h("div", { className: "stage-grid" }, stages.map(function (stage, index) {
          const done = index < 4 || (progress.status !== "running" && index < 10);
          const running = progress.status === "running" && index === 5;
          return h("div", { className: "stage-card " + (running ? "running" : done ? "completed" : "pending"), key: stage[0], title: stage[0] + " · " + stage[1] }, h("i"), h("b", null, stage[0]), h("span", null, stage[1]));
        }))),
      h("section", { className: "obs-grid" },
        h("div", { className: "surface" }, h("div", { className: "surface-head" }, h("b", null, "规则生成漏斗"), h("span", null, "解释为什么最后规则数量减少")),
          h("div", { className: "funnel-list" }, funnelItems.map(function (item) {
            const width = total ? Math.round(item[1] / total * 100) : 0;
            return h("div", { className: "funnel-row", key: item[0] }, h("span", null, item[0]), h("div", null, h("i", { style: { width: width + "%" } })), h("b", null, item[1]));
          }), h("p", null, "当前规则减少主要来自 " + ((summary.schema_failed_count || 0) + (summary.evaluator_failed_count || 0)) + " 个拦截、" + (summary.no_feature_count || 0) + " 个无关键特征，以及待人工审批的候选特征。"))),
        h("div", { className: "surface" }, h("div", { className: "surface-head" }, h("b", null, "最近 AI 事件流"), h("span", null, "实时刷新")),
          h("div", { className: "event-list" }, events.length === 0 && h("div", { className: "empty-state" }, "暂无 AI 事件"), events.map(function (event) {
            const title = event.entity_id ? ((event.entity_type || "entity") + "/" + event.entity_id) : event.stage;
            return h("article", { className: "event-row " + event.status, key: event.event_id + event.created_at }, h("time", null, event.created_at ? new Date(event.created_at).toLocaleTimeString() : "—"), h("div", null, h("b", null, title), h("span", null, event.message)), event.trace_id && h("button", { className: "text-button", onClick: function () { props.onOpenTrace(event.trace_id); } }, "查看 Trace"));
          })))),
      h("section", { className: "surface obs-table" }, h("div", { className: "surface-head" }, h("b", null, "实体级 AI 分析状态"), h("span", null, "区分没跑完、失败、拦截、无特征、等待审批")),
        h("div", { className: "entity-ai-head" }, "实体", "风险分", "模型 Profile", "Thinking", "Evidence 预算", "截断", "模型", "Schema", "Evaluator", "Trace", "操作"),
        (progress.entities || []).length === 0 && h("div", { className: "empty-state" }, "暂无实体分析状态"),
        (progress.entities || []).map(function (entity) {
          const canReview = entity.status === "candidate_generated" || entity.status === "waiting_review";
          const budget = entity.context_budget || {}, meta = entity.evidence_build_meta || {};
          return h("div", { className: "entity-ai-row", key: entity.entity_type + entity.entity_id }, h("span", null, entity.entity_type + "/" + entity.entity_id), h("b", null, entity.risk_score || "—"), h("span", null, entity.model_profile_id || "—"), h("span", null, entity.thinking_enabled === true ? "ON" : (entity.thinking_enabled === false ? "OFF" : "—")), h("span", null, (budget.max_templates || "—") + " / " + (budget.max_evidence_chars || "—")), h("span", null, meta.truncated ? "已裁剪 " + (meta.kept_template_count || "—") + "/" + (meta.original_template_count || "—") : "否"), h("span", null, entity.model_status || "—"), h("span", null, entity.schema_status || "—"), h("span", { className: "status-chip " + (entity.evaluator_status || "skipped") }, entity.evaluator_status === "passed" ? "通过" : (entity.evaluator_status === "failed" ? "拦截" : (entity.evaluator_status === "warning" ? "通过，有警告" : "未执行"))), entity.trace_id ? h("button", { className: "text-button", onClick: function () { props.onOpenTrace(entity.trace_id); } }, "查看 Trace") : h("span", null, entity.failure_reason || "—"), h("button", { className: "text-button", onClick: canReview ? props.onReview : (entity.reused_rule ? props.onRules : props.onRefresh) }, canReview ? "去审批" : (entity.reused_rule ? "查看规则" : "查看进度")));
        })),
      h(Drawer, { title: "Span 详情", subtitle: selectedSpan && (selectedSpan.stage + " · " + selectedSpan.name), item: selectedSpan, onClose: function () { setSelectedSpan(null); } },
        selectedSpan && h("div", { className: "span-detail" },
          h("div", { className: "button-row" },
            selectedSpan.trace_id && h("button", { className: "secondary-button", onClick: function () { props.onOpenTrace(selectedSpan.trace_id); } }, "查看 Trace"),
            progress.prompt_id && h("button", { className: "secondary-button", onClick: function () { props.onOpenPrompt(progress.prompt_id); } }, "查看 Prompt"),
            progress.model_profile_id && h("button", { className: "secondary-button", onClick: props.onModels }, "查看模型 Profile"),
            h("button", { className: "secondary-button", onClick: props.onRules }, "查看规则")),
          h(CodeBlock, { value: { span_id: selectedSpan.span_id, observation_id: selectedSpan.observation_id, status: selectedSpan.status, duration_ms: selectedSpan.duration_ms, attributes: selectedSpan.attributes } }))));
  }

  function thinkingBadge(enabled) {
    if (enabled === true) return h("span", { className: "status-chip success" }, "Thinking ON");
    if (enabled === false) return h("span", { className: "status-chip model_failed" }, "Thinking OFF");
    return h("span", { className: "status-chip" }, "未知");
  }

  function ModelProfilesPage(props) {
    const profiles = props.profiles && props.profiles.profiles || [];
    const currentId = props.selectedProfileId || props.profiles && props.profiles.default_profile_id;
    const current = profiles.find(function (profile) { return profile.profile_id === currentId; }) || profiles[0] || {};
    const [draft, setDraft] = useState(current);
    const [connections, setConnections] = useState([]);
    const [extensions, setExtensions] = useState([]);
    const [connectionDraft, setConnectionDraft] = useState({ connection_id: "", display_name: "", provider: "openai_compatible", base_url: "https://api.example.com/v1", api_key_env: "REMOTE_LLM_API_KEY", adapter_id: "", credential_envs: {}, extension_config: {}, timeout_seconds: 120, enabled: true });
    const [credentialEnvText, setCredentialEnvText] = useState("{}");
    const [extensionConfigText, setExtensionConfigText] = useState("{}");
    const [connectionStatus, setConnectionStatus] = useState(null);
    const [connectionError, setConnectionError] = useState("");
    const [saveState, setSaveState] = useState("idle");
    const [saveMessage, setSaveMessage] = useState("");
    useEffect(function () { setDraft(current); setSaveState("idle"); setSaveMessage(""); }, [current.profile_id]);
    useEffect(function () { Promise.all([api.modelConnections(), api.modelExtensions()]).then(function (values) { const items = values[0].items || []; setConnections(items); setExtensions(values[1].items || []); if (items[0]) selectConnection(items[0]); }).catch(function (reason) { setConnectionError(reason.message); }); }, []);
    const budget = draft.evidence_budget || {};
    function setField(key, value) { setDraft(Object.assign({}, draft, { [key]: value })); setSaveState("idle"); setSaveMessage(""); }
    function setBudget(key, value) { setDraft(Object.assign({}, draft, { evidence_budget: Object.assign({}, budget, { [key]: Number(value) || 0 }) })); setSaveState("idle"); setSaveMessage(""); }
    function createProfile() {
      const next = Object.assign({}, current, {
        profile_id: (current.profile_id || "custom") + "_copy",
        display_name: (current.display_name || current.profile_id || "Custom") + " 副本",
      });
      props.onSelect(next);
      setDraft(next);
    }
    function selectConnection(connection) { setConnectionDraft(connection); setCredentialEnvText(JSON.stringify(connection.credential_envs || {}, null, 2)); setExtensionConfigText(JSON.stringify(connection.extension_config || {}, null, 2)); setConnectionStatus(null); setConnectionError(""); }
    function newConnection() { const next = { connection_id: "remote-" + Date.now(), display_name: "远端模型 API", provider: "openai_compatible", base_url: "https://api.example.com/v1", api_key_env: "REMOTE_LLM_API_KEY", adapter_id: "", credential_envs: {}, extension_config: {}, timeout_seconds: 120, enabled: true, is_default: false }; setConnectionDraft(next); setCredentialEnvText("{}"); setExtensionConfigText("{}"); setConnectionStatus(null); }
    function parseJsonObject(value, fieldName) { try { const parsed = JSON.parse(value || "{}"); if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") throw new Error(); return parsed; } catch (_) { throw new Error(fieldName + " 必须是 JSON 对象"); } }
    function changeConnectionProvider(provider) { const next = Object.assign({}, connectionDraft, { provider: provider, adapter_id: "", credential_envs: {}, extension_config: {} }); if (provider === "extension") next.api_key_env = ""; if (provider === "ollama") next.api_key_env = ""; setConnectionDraft(next); setCredentialEnvText("{}"); setExtensionConfigText("{}"); }
    function selectExtension(adapterId) { const extension = extensions.find(function (item) { return item.adapter_id === adapterId; }) || {}; const nextCredentials = {}; Object.keys(extension.credential_fields || {}).forEach(function (key) { nextCredentials[key] = (connectionDraft.credential_envs || {})[key] || ""; }); setConnectionField("adapter_id", adapterId); setCredentialEnvText(JSON.stringify(nextCredentials, null, 2)); }
    async function saveConnection() { try { const payload = Object.assign({}, connectionDraft); if (payload.provider === "extension") { payload.credential_envs = parseJsonObject(credentialEnvText, "凭据环境变量映射"); payload.extension_config = parseJsonObject(extensionConfigText, "非敏感配置"); } const saved = await api.saveModelConnection(payload); const value = await api.modelConnections(); setConnections(value.items || []); selectConnection(saved); setConnectionError(""); } catch (reason) { setConnectionError(reason.message); } }
    async function testConnection() { try { setConnectionStatus(await api.testModelConnection(connectionDraft.connection_id)); setConnectionError(""); } catch (reason) { setConnectionError(reason.message); } }
    async function saveProfile() {
      setSaveState("saving");
      setSaveMessage("");
      try {
        const saved = await props.onSave(draft);
        if (saved) setDraft(saved);
        setSaveState("saved");
        setSaveMessage("Profile 已保存");
      } catch (reason) {
        setSaveState("error");
        setSaveMessage(reason.message || "Profile 保存失败");
      }
    }
    function setConnectionField(key, value) { setConnectionDraft(Object.assign({}, connectionDraft, { [key]: value })); }
    const selectedExtension = extensions.find(function (item) { return item.adapter_id === connectionDraft.adapter_id; }) || null;
    const profileConnection = connections.find(function (item) { return item.connection_id === draft.connection_id; }) || null;
    const profileExtension = profileConnection && extensions.find(function (item) { return item.adapter_id === profileConnection.adapter_id; });
    const outputModes = profileExtension ? profileExtension.supported_output_modes : ["json_schema", "json_object", "prompt_only"];
    const head = h("div", { className: "page-head obs-head" }, h("div", null, h("h1", null, "模型画像与上下文预算"), h("p", null, "按模型参数量、上下文窗口、Prompt 策略和 Thinking 开关，控制 Evidence 输入规模与调用行为")));
    const metrics = h("section", { className: "metrics-grid" },
        h(Metric, { label: "当前模型参数量", value: current.parameter_size || "—", tone: "orange" }),
        h(Metric, { label: "上下文窗口", value: current.context_window_tokens ? Math.round(current.context_window_tokens / 1000) + "K" : "—" }),
        h(Metric, { label: "最大模板数", value: budget.max_templates || "—" }),
        h(Metric, { label: "单模板字符上限", value: budget.max_template_chars || "—" }),
        h(Metric, { label: "Thinking 模式", value: current.thinking_enabled ? "ON" : "OFF", tone: current.thinking_enabled ? "green" : "red" }),
        h(Metric, { label: "默认 Prompt", value: current.default_prompt_id || "—" }));
    const connectionPanel = h("section", { className: "surface connection-manager" },
      h("div", { className: "surface-head" }, h("div", null, h("b", null, "API 连接"), h("span", null, "Ollama 与 OpenAI-compatible 服务地址和鉴权引用")), h("button", { className: "secondary-button", onClick: newConnection }, "新增连接")),
      h("div", { className: "connection-layout" },
        h("div", { className: "connection-list" }, connections.map(function (connection) { return h("button", { className: "connection-card " + (connection.connection_id === connectionDraft.connection_id ? "active" : ""), key: connection.connection_id, onClick: function () { selectConnection(connection); } }, h("div", null, h("b", null, connection.display_name), h("span", { className: "status-chip " + (connection.enabled ? "active" : "ignored") }, connection.enabled ? "启用" : "停用")), h("small", null, connection.provider + " · " + connection.base_url), h("small", null, connection.api_key_env ? (connection.api_key_configured ? "密钥环境变量已配置" : "密钥环境变量未配置") : "无需 API Key")); })),
        h("div", { className: "connection-form" },
          h("label", null, "连接 ID", h("input", { value: connectionDraft.connection_id || "", onChange: function (event) { setConnectionField("connection_id", event.target.value); } })),
          h("label", null, "显示名称", h("input", { value: connectionDraft.display_name || "", onChange: function (event) { setConnectionField("display_name", event.target.value); } })),
          h("label", null, "Provider", h("select", { value: connectionDraft.provider || "ollama", onChange: function (event) { changeConnectionProvider(event.target.value); } }, h("option", { value: "ollama" }, "Ollama"), h("option", { value: "openai_compatible" }, "OpenAI-compatible"), h("option", { value: "extension" }, "扩展适配器"))),
          h("label", { className: "wide" }, "API 基础地址", h("input", { value: connectionDraft.base_url || "", onChange: function (event) { setConnectionField("base_url", event.target.value); } }), h("small", null, connectionDraft.provider === "ollama" ? "示例：http://127.0.0.1:11434" : (connectionDraft.provider === "extension" ? "内部模型服务根地址；私有路径由适配器模板负责。" : "地址需包含 /v1，例如：https://api.example.com/v1"))),
          connectionDraft.provider !== "extension" && h("label", null, "API Key 环境变量", h("input", { value: connectionDraft.api_key_env || "", disabled: connectionDraft.provider === "ollama", onChange: function (event) { setConnectionField("api_key_env", event.target.value); } }), h("small", null, "仅保存变量名，不保存密钥")),
          connectionDraft.provider === "extension" && h(React.Fragment, null,
            h("label", null, "扩展适配器", h("select", { value: connectionDraft.adapter_id || "", onChange: function (event) { selectExtension(event.target.value); } }, h("option", { value: "" }, "选择已注册模板"), extensions.map(function (item) { return h("option", { value: item.adapter_id, key: item.adapter_id }, item.display_name); }))),
            h("label", null, "结构化输出能力", h("input", { value: selectedExtension ? (selectedExtension.supported_output_modes || []).join(" · ") : "选择模板后显示", disabled: true })),
            h("label", { className: "wide" }, "凭据环境变量映射", h("textarea", { value: credentialEnvText, onChange: function (event) { setCredentialEnvText(event.target.value); }, placeholder: '{\n  "access_token": "INTERNAL_ACCESS_TOKEN"\n}' }), h("small", null, selectedExtension ? selectedExtension.config_help : "选择模板后填写逻辑凭据名到环境变量名的映射。实际 Token 不会保存或展示。")),
            h("label", { className: "wide" }, "非敏感扩展配置", h("textarea", { value: extensionConfigText, onChange: function (event) { setExtensionConfigText(event.target.value); }, placeholder: '{\n  "tenant": "ops"\n}' }), h("small", null, "只填写服务地址以外的非敏感参数；实际 Token 不会保存或展示。"))
          ),
          h("label", null, "超时（秒）", h("input", { type: "number", value: connectionDraft.timeout_seconds || 120, onChange: function (event) { setConnectionField("timeout_seconds", Number(event.target.value) || 120); } })),
          h("label", null, "状态", h("select", { value: connectionDraft.enabled === false ? "off" : "on", onChange: function (event) { setConnectionField("enabled", event.target.value === "on"); } }, h("option", { value: "on" }, "启用"), h("option", { value: "off" }, "停用"))),
          h("div", { className: "button-row wide" }, h("button", { className: "primary-button", onClick: saveConnection }, "保存连接"), h("button", { className: "secondary-button", disabled: !connectionDraft.connection_id, onClick: testConnection }, "测试连接"), connectionStatus && h("span", { className: "connection-result " + (connectionStatus.online ? "success" : "failed") }, connectionStatus.online ? "连接成功 · " + (connectionStatus.models || []).length + " 个模型" : connectionStatus.error), connectionError && h("span", { className: "connection-result failed" }, connectionError)))));
    const list = h("div", { className: "surface" }, h("div", { className: "surface-head" }, h("b", null, "模型 Profile 列表"), h("span", null, profiles.length + " 个启用")),
      h("div", { className: "profile-list" }, profiles.map(function (profile) {
        return h("button", { className: "profile-card " + (profile.profile_id === current.profile_id ? "active" : ""), key: profile.profile_id, onClick: function () { props.onSelect(profile); } },
          h("b", null, profile.display_name || profile.profile_id),
          h("span", null, profile.model + " · " + profile.provider),
          h("small", null, "prompt: " + profile.default_prompt_id + " · context: " + (profile.context_window_tokens || "—") + " tokens"),
          thinkingBadge(profile.thinking_enabled));
      }), h("button", { className: "primary-button", onClick: createProfile }, "新增 Profile")));
    const detail = h("div", { className: "surface" }, h("div", { className: "surface-head" }, h("b", null, "当前 Profile 配置"), h("span", null, draft.profile_id || "—")),
      h("div", { className: "profile-detail" },
        h("label", null, "Profile ID", h("input", { value: draft.profile_id || "", onChange: function (event) { setField("profile_id", event.target.value); } })),
        h("label", null, "模型名称", h("input", { value: draft.model || "", onChange: function (event) { setField("model", event.target.value); } })),
        h("label", null, "显示名称", h("input", { value: draft.display_name || "", onChange: function (event) { setField("display_name", event.target.value); } })),
        h("label", null, "API 连接", h("select", { value: draft.connection_id || "ollama-local", onChange: function (event) { const connection = connections.find(function (item) { return item.connection_id === event.target.value; }); setDraft(Object.assign({}, draft, { connection_id: event.target.value, provider: connection ? connection.provider : draft.provider })); } }, connections.map(function (connection) { return h("option", { value: connection.connection_id, key: connection.connection_id }, connection.display_name + " · " + connection.provider); }))),
        h("label", null, "结构化输出", h("select", { value: draft.structured_output_mode || "json_schema", onChange: function (event) { setField("structured_output_mode", event.target.value); } }, outputModes.map(function (mode) { return h("option", { value: mode, key: mode }, mode === "json_schema" ? "JSON Schema" : (mode === "json_object" ? "JSON Object" : "仅 Prompt 约束")); }))),
        h("label", null, "参数量", h("input", { value: draft.parameter_size || "", onChange: function (event) { setField("parameter_size", event.target.value); } })),
        h("label", null, "默认 Prompt", h("input", { value: draft.default_prompt_id || "", onChange: function (event) { setField("default_prompt_id", event.target.value); } })),
        h("label", null, "Thinking", h("select", { value: draft.thinking_enabled ? "on" : "off", onChange: function (event) { setField("thinking_enabled", event.target.value === "on"); } }, h("option", { value: "off" }, "Thinking OFF"), h("option", { value: "on" }, "Thinking ON"))),
        h("p", null, "关闭 Thinking 模式用于 Ollama / 支持 thinking 参数的模型。关闭后降低推理耗时，减少中间思考内容影响 JSON 输出稳定性。"),
        h("h3", null, "Token 成本（可选）"),
        h("div", { className: "budget-grid" },
          h("label", null, h("b", null, "每百万输入 Token"), h("input", { type: "number", min: "0", step: "0.000001", value: draft.input_price_per_million == null ? "" : draft.input_price_per_million, onChange: function (event) { setField("input_price_per_million", event.target.value === "" ? null : Number(event.target.value)); } })),
          h("label", null, h("b", null, "每百万输出 Token"), h("input", { type: "number", min: "0", step: "0.000001", value: draft.output_price_per_million == null ? "" : draft.output_price_per_million, onChange: function (event) { setField("output_price_per_million", event.target.value === "" ? null : Number(event.target.value)); } })),
          h("label", null, h("b", null, "币种"), h("input", { value: draft.pricing_currency || "", placeholder: "CNY", onChange: function (event) { setField("pricing_currency", event.target.value); } }))),
        h("h3", null, "Context Budget"),
        h("div", { className: "budget-grid" }, ["max_templates", "max_template_chars", "max_affected_entities", "max_evidence_chars", "recommended_input_tokens", "max_output_tokens"].map(function (key) {
          const topLevel = key === "recommended_input_tokens" || key === "max_output_tokens";
          return h("label", { key: key }, h("b", null, key), h("input", { type: "number", value: topLevel ? (draft[key] || 0) : (budget[key] || 0), onChange: function (event) { const value = Number(event.target.value) || 0; if (key === "max_output_tokens") setField("max_output_tokens", value); else if (key === "recommended_input_tokens") setField("recommended_input_tokens", value); else setBudget(key, value); } }));
        })),
        h("div", { className: "button-row profile-save-row" }, h("button", { className: "primary-button", disabled: saveState === "saving", onClick: saveProfile }, saveState === "saving" ? "保存中…" : "保存 Profile"), saveMessage && h("span", { className: "connection-result " + (saveState === "saved" ? "success" : "failed") }, saveMessage)),
        h("h3", null, "调用配置预览"),
        h(CodeBlock, { value: { model_profile_id: draft.profile_id, connection_id: draft.connection_id, provider: draft.provider, model: draft.model, structured_output_mode: draft.structured_output_mode, parameter_size: draft.parameter_size, default_prompt_id: draft.default_prompt_id, thinking_enabled: draft.thinking_enabled, context_budget: Object.assign({}, budget, { recommended_input_tokens: draft.recommended_input_tokens, max_output_tokens: draft.max_output_tokens }), model_options: Object.assign({}, draft.options || {}, { think: !!draft.thinking_enabled, num_predict: draft.max_output_tokens, structured_output_mode: draft.structured_output_mode }), runtime_options: draft.runtime_options || {} } })));
    return h(React.Fragment, null, head, connectionPanel, metrics, h("section", { className: "model-profile-grid" }, list, detail));
  }

  function RuleLibrary(props) {
    const [selectedId, setSelectedId] = useState("");
    const [detail, setDetail] = useState(null);
    const [statusFilter, setStatusFilter] = useState("all");
    const [nextStatus, setNextStatus] = useState("under_review");
    const [reason, setReason] = useState("");
    const [feedbackOutcome, setFeedbackOutcome] = useState("false_positive");
    const [feedbackNote, setFeedbackNote] = useState("");
    const [loading, setLoading] = useState(false);
    const [failure, setFailure] = useState(null);
    const [busy, setBusy] = useState(false);
    useEffect(function () {
      const preferred = props.focusRuleId && props.rules.some(function (rule) { return rule.rule_id === props.focusRuleId; }) ? props.focusRuleId : selectedId;
      setSelectedId(preferred && props.rules.some(function (rule) { return rule.rule_id === preferred; }) ? preferred : (props.rules[0] && props.rules[0].rule_id || ""));
    }, [props.focusRuleId, props.rules]);
    useEffect(function () {
      if (!selectedId) { setDetail(null); return; }
      loadDetail(selectedId);
    }, [selectedId]);
    async function loadDetail(ruleId) {
      setLoading(true); setFailure(null);
      try { setDetail(await api.ruleDetail(ruleId)); }
      catch (error) { setFailure({ message: error.message, code: error.code || "request_failed", request_id: error.requestId || "", rule_id: ruleId }); }
      finally { setLoading(false); }
    }
    async function refresh(ruleId) {
      await props.onChanged();
      await loadDetail(ruleId || selectedId);
    }
    async function changeStatus(status) {
      if (!detail || !reason.trim()) { window.alert("请填写状态变更原因"); return; }
      setBusy(true); setFailure(null);
      try {
        await api.changeRuleStatus(detail.rule.rule_id, { status: status, expected_version: detail.rule.current_version, operator: "local-operator", reason: reason.trim() });
        setReason(""); await refresh(detail.rule.rule_id);
      } catch (error) { setFailure({ message: error.message, code: error.code || "request_failed", request_id: error.requestId || "", rule_id: detail.rule.rule_id }); }
      finally { setBusy(false); }
    }
    async function recordFeedback() {
      if (!detail) return;
      setBusy(true); setFailure(null);
      try {
        await api.addRuleFeedback(detail.rule.rule_id, { outcome: feedbackOutcome, operator: "local-operator", note: feedbackNote.trim() });
        setFeedbackNote(""); await refresh(detail.rule.rule_id);
      } catch (error) { setFailure({ message: error.message, code: error.code || "request_failed", request_id: error.requestId || "", rule_id: detail.rule.rule_id }); }
      finally { setBusy(false); }
    }
    async function rollbackVersion(version) {
      if (!detail || !window.confirm("确认回滚规则 " + detail.rule.rule_id + " 到 v" + version + "？系统会创建新版本，不覆盖历史记录。")) return;
      const rollbackReason = reason.trim() || "人工确认回滚到 v" + version;
      setBusy(true); setFailure(null);
      try {
        await api.rollbackRule(detail.rule.rule_id, { target_version: version, expected_version: detail.rule.current_version, confirmed: true, operator: "local-operator", reason: rollbackReason });
        setReason(""); await refresh(detail.rule.rule_id);
      } catch (error) { setFailure({ message: error.message, code: error.code || "request_failed", request_id: error.requestId || "", rule_id: detail.rule.rule_id }); }
      finally { setBusy(false); }
    }
    function copyDiagnostic() {
      const text = JSON.stringify({ page: "rule-governance", api_base: currentApiBase(), diagnostic: failure }, null, 2);
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text);
      else window.prompt("复制诊断信息", text);
    }
    function lineageStatus(rule) {
      const lineage = rule.lineage;
      if (!lineage) return ["历史规则", "history"];
      if (lineage.trace_id && lineage.prompt_id && lineage.model && lineage.evidence_hash && rule.approved_at) return ["可追溯", "complete"];
      return ["部分可追溯", "partial"];
    }
    function identity(item) { return item.template_fingerprint || item.template_hash || "—"; }
    const statusNames = { active: "启用", disabled: "停用", under_review: "复审中", deprecated: "已废弃", archived: "已归档" };
    const reviewIds = new Set((props.reviewQueue && props.reviewQueue.items || []).map(function (rule) { return rule.rule_id; }));
    const visible = props.rules.filter(function (rule) { return statusFilter === "all" || (statusFilter === "review" ? reviewIds.has(rule.rule_id) : rule.status === statusFilter); });
    const totalHits = props.rules.reduce(function (sum, rule) { return sum + Number(rule.health && rule.health.hits_30d || 0); }, 0);
    const risky = props.rules.filter(function (rule) { return rule.health && rule.health.level !== "healthy"; }).length;
    const selectedRule = detail && detail.rule;
    const health = detail && detail.health || {};
    return h("div", { className: "rule-governance-page" },
      h("section", { className: "rule-governance-hero" }, h("div", null, h("span", { className: "eyebrow" }, "RULE LIFECYCLE GOVERNANCE"), h("h2", null, "规则生命周期治理"), h("p", null, "管理人工批准规则的状态、健康度、复审、版本与审计回滚。")), h("span", { className: "permission-chip" }, "当前权限：本地治理者")),
      h("section", { className: "rule-governance-metrics" },
        h("div", null, h("span", null, "规则资产"), h("b", null, props.rules.length), h("small", null, "全部人工批准规则")),
        h("div", null, h("span", null, "启用中"), h("b", null, props.rules.filter(function (rule) { return rule.status === "active"; }).length), h("small", null, "参与特征匹配")),
        h("div", null, h("span", null, "规则健康复审"), h("b", null, props.reviewQueue && props.reviewQueue.total != null ? props.reviewQueue.total : risky), h("small", null, "健康度或复审异常")),
        h("div", null, h("span", null, "30 天命中"), h("b", null, totalHits), h("small", null, "规则复用事件"))),
      failure && h("section", { className: "rule-diagnostic" }, h("div", null, h("b", null, "规则治理请求失败"), h("span", null, failure.message), h("code", null, (failure.code || "unknown") + (failure.request_id ? " · " + failure.request_id : ""))), h("button", { className: "secondary-button", onClick: copyDiagnostic }, "复制诊断信息")),
      h("div", { className: "rule-governance-layout" },
        h("section", { className: "surface rule-catalog" },
          h("div", { className: "surface-head" }, h("div", null, h("b", null, "批准规则库"), h("span", null, "状态筛选与规则健康度")), h("span", null, visible.length + " 条")),
          h("div", { className: "rule-status-filters" }, [["all", "全部"], ["review", "已批准规则健康复审"], ["active", "启用"], ["under_review", "复审中"], ["disabled", "停用"], ["deprecated", "废弃"], ["archived", "归档"]].map(function (item) { return h("button", { key: item[0], className: statusFilter === item[0] ? "active" : "", onClick: function () { setStatusFilter(item[0]); } }, item[1]); })),
          props.loading && h("div", { className: "empty-state compact" }, "正在加载规则资产…"),
          !props.loading && visible.length === 0 && h("div", { className: "empty-state" }, props.rules.length ? "当前筛选条件下没有规则" : "批准首条特征后建立规则资产库"),
          h("div", { className: "rule-catalog-list" }, visible.map(function (rule) {
            const score = Number(rule.health && rule.health.score || 0), status = lineageStatus(rule);
            return h("button", { className: "rule-catalog-item " + (selectedId === rule.rule_id ? "active" : ""), key: rule.rule_id, onClick: function () { setSelectedId(rule.rule_id); } },
              h("div", { className: "rule-health-score " + (rule.health && rule.health.level || "attention"), style: { "--score": score + "%" } }, h("b", null, score), h("span", null, "健康")),
              h("div", { className: "rule-catalog-copy" }, h("div", null, h("b", null, rule.title || rule.feature_type), h("span", { className: "status-chip " + rule.status }, statusNames[rule.status] || rule.status)), h("small", null, rule.rule_id + " · v" + rule.current_version), h("p", null, rule.summary || "暂无摘要"), h("div", { className: "rule-mini-meta" }, h("span", null, "7 天命中 " + (rule.health && rule.health.hits_7d || 0)), h("span", null, "误报率 " + Math.round(Number(rule.health && rule.health.false_positive_rate_30d || 0) * 100) + "%"), h("span", { className: "lineage-badge " + status[1] }, status[0]))));
          }))),
        h("section", { className: "surface rule-detail-panel" },
          loading && h("div", { className: "empty-state" }, "正在加载规则详情…"),
          !loading && !selectedRule && h("div", { className: "empty-state" }, "请选择规则查看健康度和版本历史"),
          !loading && selectedRule && h(React.Fragment, null,
            h("div", { className: "rule-detail-head" }, h("div", null, h("span", { className: "eyebrow" }, selectedRule.feature_type), h("h3", null, selectedRule.title), h("p", null, selectedRule.rule_id + " · 当前 v" + selectedRule.current_version)), h("span", { className: "status-chip " + selectedRule.status }, statusNames[selectedRule.status] || selectedRule.status)),
            h("section", { className: "rule-health-section" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "规则健康度"), h("p", null, "基于命中、误报、跨集群复用与复审时间计算")), h("b", { className: "health-level " + health.level }, health.score + " / 100")), h("div", { className: "rule-health-grid" }, [["7 天命中", health.hits_7d || 0], ["30 天命中", health.hits_30d || 0], ["误报率", Math.round(Number(health.false_positive_rate_30d || 0) * 100) + "%"], ["跨集群命中", health.cluster_count_30d || 0]].map(function (item) { return h("div", { key: item[0] }, h("span", null, item[0]), h("b", null, item[1])); })), health.review_reasons && health.review_reasons.length > 0 && h("div", { className: "review-reasons" }, health.review_reasons.map(function (item) { return h("span", { key: item }, item); }))),
            h("section", { className: "rule-facts" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "规则事实"), h("p", null, "审批内容、匹配签名和来源链路均保持脱敏"))), h("p", null, selectedRule.summary || "暂无摘要"), h("small", { className: "lineage-state" }, "Lineage 状态：" + lineageStatus(selectedRule)[0]), h("div", { className: "rule-tag-row" }, (selectedRule.tags || []).map(function (tag) { return h("span", { key: tag }, tag); })), h("div", { className: "rule-signature-list" }, (selectedRule.template_signatures || []).map(function (item) { const value = identity(item); return h("code", { key: value + item.category }, value + " · " + (item.category || "未分类")); })), selectedRule.lineage && selectedRule.lineage.trace_id && h("button", { className: "text-button", onClick: function () { props.onOpenTrace(selectedRule.lineage.trace_id); } }, "查看来源 AI Trace")),
            h("section", { className: "rule-review-workbench" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "复审工作台"), h("p", null, "所有状态变更和反馈均写入追加式审计记录"))), h("div", { className: "review-control-grid" }, h("label", null, h("span", null, "目标状态"), h("select", { value: nextStatus, onChange: function (event) { setNextStatus(event.target.value); } }, Object.keys(statusNames).map(function (status) { return h("option", { key: status, value: status }, statusNames[status]); }))), h("label", { className: "review-reason-field" }, h("span", null, "变更或回滚原因"), h("input", { value: reason, placeholder: "填写可审计的操作原因", onChange: function (event) { setReason(event.target.value); } })), h("button", { className: "primary-button", disabled: busy, onClick: function () { changeStatus(nextStatus); } }, busy ? "提交中…" : "应用状态")), h("div", { className: "review-control-grid feedback" }, h("label", null, h("span", null, "反馈结论"), h("select", { value: feedbackOutcome, onChange: function (event) { setFeedbackOutcome(event.target.value); } }, h("option", { value: "false_positive" }, "误报"), h("option", { value: "confirmed" }, "命中有效"))), h("label", { className: "review-reason-field" }, h("span", null, "反馈备注"), h("input", { value: feedbackNote, placeholder: "记录集群差异或复核依据", onChange: function (event) { setFeedbackNote(event.target.value); } })), h("button", { className: "secondary-button", disabled: busy, onClick: recordFeedback }, "记录反馈"))),
            h("section", { className: "rule-version-section" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "版本历史"), h("p", null, "回滚会追加新版本，不会覆盖历史快照")), h("span", null, (detail.versions || []).length + " 个版本")), h("div", { className: "rule-version-tree" }, (detail.versions || []).map(function (version) { return h("article", { key: version.version, className: version.version === selectedRule.current_version ? "current" : "" }, h("i", null), h("div", null, h("div", null, h("b", null, "v" + version.version), h("span", null, version.change_type)), h("p", null, version.change_reason || "无备注"), h("small", null, timeText(version.created_at) + " · " + version.operator)), h("button", { className: "text-button", disabled: busy || version.version === selectedRule.current_version, onClick: function () { rollbackVersion(version.version); } }, version.version === selectedRule.current_version ? "当前版本" : "回滚到此版本")); }))),
            h("section", { className: "rule-audit-section" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "最近审计"), h("p", null, "状态、反馈、审批更新与回滚事件"))), (detail.audit_events || []).slice(0, 6).map(function (event) { return h("div", { className: "rule-audit-row", key: event.event_id }, h("b", null, event.event_type), h("span", null, "v" + (event.from_version || "—") + " → v" + event.to_version), h("small", null, timeText(event.created_at) + " · " + event.operator)); }))))));
  }

  function DatabaseStorageSettings() {
    const [state, setState] = useState(null), [notice, setNotice] = useState(""), [busy, setBusy] = useState(false);
    const [form, setForm] = useState({ provider: "postgres", host: "", port: 5432, database: "logrisk", user: "logrisk", sslmode: "prefer", password_env: "LOGRISK_POSTGRES_PASSWORD" });
    function update(key, value) { setForm(function (previous) { return Object.assign({}, previous, { [key]: value }); }); }
    function load() {
      return api.databaseRuntime().then(function (payload) {
        setState(payload);
        if (payload.candidate) setForm(function (previous) { return Object.assign({}, previous, payload.candidate); });
      }).catch(function (reason) { setNotice("无法读取数据库配置：" + reason.message); });
    }
    useEffect(function () { load(); }, []);
    async function submit(testOnly) {
      setBusy(true); setNotice("");
      try {
        const result = testOnly ? await api.testDatabaseCandidate(form) : await api.saveDatabaseCandidate(form);
        setNotice(testOnly ? result.message : "候选配置已保存；重启 Dashboard 后才会切换运行数据库。");
        if (!testOnly) await load();
      } catch (reason) { setNotice("操作失败：" + reason.message); }
      finally { setBusy(false); }
    }
    const runtime = state && state.runtime;
    return h("section", { className: "surface settings-panel database-settings-panel" },
      h("div", { className: "surface-head" },
        h("div", null, h("b", null, "PostgreSQL 运行数据库"), h("span", null, "SQLite 默认本地存储；保存后重启生效")),
        h("span", { className: "connection-chip" }, runtime ? "● 当前 " + runtime.provider : "● 读取中")),
      h("div", { className: "settings-body" },
        h("div", { className: "settings-notice" }, h("b", null, "停机切换"), h("span", null, "不进行热切换或自动回退。先执行迁移工具校验，再重启服务启用 PostgreSQL。")),
        h("div", { className: "database-runtime-row" }, h("span", null, "当前 Provider"), h("code", null, runtime ? runtime.provider : "—"), h("small", null, runtime && runtime.source === "environment" ? "由环境变量指定" : "SQLite 是默认运行模式")),
        h("label", { className: "settings-field" }, h("span", null, "Provider"), h("select", { value: form.provider, onChange: function (event) { update("provider", event.target.value); } }, h("option", { value: "postgres" }, "PostgreSQL"), h("option", { value: "sqlite" }, "SQLite（默认）"))),
        form.provider === "postgres" && h("div", { className: "database-form-grid" },
          h("label", { className: "settings-field" }, h("span", null, "主机"), h("input", { value: form.host, placeholder: "postgres.internal", onChange: function (event) { update("host", event.target.value); } })),
          h("label", { className: "settings-field" }, h("span", null, "端口"), h("input", { type: "number", value: form.port, min: 1, max: 65535, onChange: function (event) { update("port", event.target.value); } })),
          h("label", { className: "settings-field" }, h("span", null, "数据库"), h("input", { value: form.database, onChange: function (event) { update("database", event.target.value); } })),
          h("label", { className: "settings-field" }, h("span", null, "用户"), h("input", { value: form.user, onChange: function (event) { update("user", event.target.value); } })),
          h("label", { className: "settings-field" }, h("span", null, "SSL 模式"), h("select", { value: form.sslmode, onChange: function (event) { update("sslmode", event.target.value); } }, ["disable", "prefer", "require", "verify-ca", "verify-full"].map(function (mode) { return h("option", { key: mode, value: mode }, mode); }))),
          h("label", { className: "settings-field database-password-env" }, h("span", null, "密码环境变量名"), h("small", null, "只填写变量名；密码不会发送、保存或展示"), h("input", { value: form.password_env, placeholder: "LOGRISK_POSTGRES_PASSWORD", onChange: function (event) { update("password_env", event.target.value); } }))),
        h("div", { className: "button-row" },
          h("button", { className: "secondary-button", disabled: busy, onClick: function () { submit(true); } }, busy ? "连接测试中…" : "测试连接"),
          h("button", { className: "primary-button", disabled: busy, onClick: function () { submit(false); } }, "保存候选配置")),
        notice && h("div", { className: "settings-status" }, notice),
        h("p", { className: "settings-help" }, "优先级：命令行参数 → LOGRISK_DATABASE_PROVIDER / LOGRISK_DATABASE_URL → 此候选配置 → SQLite。数据库 URL 与密码不会写入页面或运行状态。")));
  }

  function BackendSettings(props) {
    const [address, setAddress] = useState(currentApiBase());
    const [status, setStatus] = useState("");
    async function testAddress(save) {
      const candidate = address.trim().replace(/\/$/, "");
      if (!/^https?:\/\//.test(candidate)) { setStatus("后端地址必须以 http:// 或 https:// 开头"); return; }
      try {
        const response = await fetch(candidate + "/api/health", { headers: { "Content-Type": "application/json" } });
        const payload = await response.json().catch(function () { return {}; });
        if (!response.ok || payload.status !== "ok") throw new Error(payload.error || "健康检查失败");
        if (save) localStorage.setItem("logrisk.apiBase", candidate);
        setStatus(save ? "连接成功，后端地址已保存" : "连接成功：" + (payload.service || "LOGRISK"));
        props.onSaved && props.onSaved();
      } catch (reason) { setStatus("连接失败：" + reason.message); }
    }
    function reset() {
      localStorage.removeItem("logrisk.apiBase");
      setAddress(DEPLOYMENT_API_BASE || (window.location.origin === "null" ? "" : window.location.origin));
      setStatus("已恢复部署默认地址");
      props.onSaved && props.onSaved();
    }
    return h("div", { className: "settings-page" },
      h("div", { className: "page-head" }, h("div", null, h("h1", null, "系统设置"), h("p", null, "管理前后端分离部署时使用的 LOGRISK 后端连接"))),
      h("section", { className: "surface settings-panel" },
        h("div", { className: "surface-head" },
          h("div", null, h("b", null, "后端连接"), h("span", null, "浏览器级配置")),
          h("span", { className: "connection-chip" }, "● 本地配置")),
        h("div", { className: "settings-body" },
          h("div", { className: "settings-notice" }, h("b", null, "地址优先级"), h("span", null, "浏览器配置 → frontend/config.js → 当前页面同源地址")),
          h("label", { className: "settings-field" }, h("span", null, "后端 API 地址"), h("small", null, "请输入包含协议的完整地址，例如 http://127.0.0.1:8080"), h("input", { value: address, placeholder: "http://127.0.0.1:8080", onChange: function (event) { setAddress(event.target.value); } })),
          h("div", { className: "button-row" },
            h("button", { className: "secondary-button", onClick: function () { testAddress(false); } }, "测试连接"),
            h("button", { className: "primary-button", onClick: function () { testAddress(true); } }, "测试并保存"),
            h("button", { className: "text-button", onClick: reset }, "恢复默认")),
          status && h("div", { className: "settings-status" }, status),
          h("div", { className: "effective-address" }, h("span", null, "当前生效地址"), h("code", null, currentApiBase() || "同源")),
          h("p", { className: "settings-help" }, "跨域部署时，后端需将本页面来源加入 DASHBOARD_CORS_ORIGINS。"))),
      h(DatabaseStorageSettings));
  }

  function replaceIniValue(content, section, key, value) {
    let current = "";
    let replaced = false;
    const lines = String(content || "").split("\n").map(function (line) {
      const heading = line.match(/^\s*\[([^\]]+)\]\s*$/);
      if (heading) current = heading[1];
      if (current === section && new RegExp("^\\s*" + key + "\\s*=").test(line)) {
        replaced = true;
        return key + " = " + value;
      }
      return line;
    });
    if (!replaced) throw new Error(section + "." + key + " 不存在于当前 INI");
    return lines.join("\n");
  }

  function readIniValue(content, section, key) {
    let current = "";
    for (const line of String(content || "").split("\n")) {
      const heading = line.match(/^\s*\[([^\]]+)\]\s*$/);
      if (heading) current = heading[1];
      const value = current === section && line.match(new RegExp("^\\s*" + key + "\\s*=\\s*(.*)$"));
      if (value) return value[1].trim();
    }
    return "";
  }

  function replaceMaskingRules(content, rules) {
    const start = content.indexOf("masking =");
    const end = content.indexOf("\nmask_prefix", start);
    if (start < 0 || end < 0) throw new Error("当前 INI 缺少 MASKING.masking");
    const formatted = JSON.stringify(rules.map(function (rule) { return { regex_pattern: rule.regex_pattern, mask_with: rule.mask_with }; }), null, 3);
    return content.slice(0, start) + "masking = " + formatted + "\n" + content.slice(end + 1);
  }

  function DrainConfigGovernance(props) {
    const catalog = props.configs || { items: [], active: null };
    const items = catalog.items || [];
    const [selectedId, setSelectedId] = useState("");
    const [detailTab, setDetailTab] = useState("structured");
    const [draft, setDraft] = useState("");
    const [draftRules, setDraftRules] = useState([]);
    const [validation, setValidation] = useState(null);
    const [evalRunId, setEvalRunId] = useState("");
    const [loadedVersion, setLoadedVersion] = useState(null);
    const catalogSelected = items.find(function (item) { return item.config_id === selectedId; }) || items.find(function (item) { return catalog.active && item.config_id === catalog.active.config_id; }) || items[0] || null;
    const selected = loadedVersion && catalogSelected && loadedVersion.config_id === catalogSelected.config_id ? loadedVersion : catalogSelected;
    const baseline = items.find(function (item) { return item.config_id === "baseline"; }) || null;
    const candidates = items.filter(function (item) { return item.config_id !== "baseline"; });
    const editable = Boolean(selected && catalogSelected && selected.config_id !== "baseline" && Number(selected.version) === Number(catalogSelected.version));
    const matchingRuns = (props.evalRuns || []).filter(function (run) { return selected && run.status === "completed" && run.config_id === selected.config_id && Number(run.config_version) === Number(selected.version) && run.config_hash === selected.content_hash; });
    useEffect(function () {
      if (!selected) return;
      setSelectedId(selected.config_id);
      setDraft(selected.ini_content || "");
      setDraftRules((selected.masking_rules || []).map(function (rule) { return Object.assign({}, rule); }));
      setValidation(null);
      setEvalRunId("");
    }, [selected && selected.config_id, selected && selected.version, selected && selected.content_hash]);
    function createCandidate() {
      const name = window.prompt("候选配置名称", "Drain3 candidate");
      if (!name) return;
      props.onCreate({ source_config_id: selected ? selected.config_id : "baseline", source_version: selected ? selected.version : 1, name: name, operator: "local-operator" });
    }
    function selectConfig(configId) { setLoadedVersion(null); setSelectedId(configId); }
    function selectVersion(version) {
      if (!selected) return;
      props.onLoadVersion(selected.config_id, Number(version)).then(setLoadedVersion).catch(function () {});
    }
    function updateParameter(section, key, value) {
      try { setDraft(replaceIniValue(draft, section, key, value)); } catch (reason) { window.alert(reason.message); }
    }
    function updateRules(next) {
      try { setDraftRules(next); setDraft(replaceMaskingRules(draft, next)); } catch (reason) { window.alert(reason.message); }
    }
    function save() {
      if (!selected || selected.config_id === "baseline") return;
      props.onSave(selected.config_id, { expected_version: selected.version, ini_content: draft, operator: "local-operator" });
    }
    function validate() {
      if (!selected) return;
      props.onValidate(selected.config_id, { version: selected.version }).then(setValidation).catch(function () {});
    }
    function publish() {
      if (!selected || !evalRunId || !window.confirm("确认将此配置发布给后续新分析任务？")) return;
      props.onPublish(selected.config_id, { version: selected.version, eval_run_id: evalRunId, confirmed: true, operator: "local-operator" });
    }
    function rollback() {
      if (!selected || selected.config_id === "baseline") return;
      const version = Number(window.prompt("回滚到哪个版本？", "1"));
      if (!version || !window.confirm("确认回滚活动 Drain3 配置？")) return;
      props.onRollback(selected.config_id, { version: version, confirmed: true, operator: "local-operator" });
    }
    const parameterFields = [
      ["DRAIN", "sim_th", "相似度阈值", "模板归并的最小相似度"],
      ["DRAIN", "depth", "解析树深度", "规范化日志推荐 5"],
      ["DRAIN", "max_children", "最大子节点", "控制树分支数量"],
      ["DRAIN", "max_clusters", "最大模板簇", "每个分片的模板上限"],
      ["DRAIN", "parametrize_numeric_tokens", "数字参数化", "true / false"],
      ["DRAIN", "extra_delimiters", "额外分隔符", "JSON 字符串数组"],
      ["SNAPSHOT", "snapshot_interval_minutes", "快照间隔（分钟）", "状态保存频率"],
      ["PROFILING", "enabled", "性能分析", "true / false"],
    ];
    const diffRows = !selected || !baseline ? [] : String(draft).split("\n").map(function (line, index) { return { index: index + 1, before: String(baseline.ini_content || "").split("\n")[index] || "", after: line }; }).filter(function (row) { return row.before !== row.after; });
    return h("section", { className: "drain-config-governance" },
      h("div", { className: "config-governance-summary" },
        h("div", null, h("span", null, "当前生效配置"), h("b", null, catalog.active ? catalog.active.name + " v" + catalog.active.version : "—"), h("small", { className: "positive" }, "● " + (catalog.active && catalog.active.status === "baseline" ? "系统基线" : "已发布"))),
        h("div", null, h("span", null, "脱敏规则"), h("b", null, catalog.active ? (catalog.active.masking_rules || []).length : 0), h("small", null, "算法运行前脱敏")),
        h("div", null, h("span", null, "候选配置"), h("b", null, candidates.length), h("small", null, "完整 INI 版本")),
        h("div", null, h("span", null, "关联评测"), h("b", null, (props.evalRuns || []).filter(function (run) { return run.config_id; }).length), h("small", null, "通过门槛后人工发布"))),
      h("div", { className: "config-governance-layout" },
        h("aside", { className: "surface config-version-list" },
          h("div", { className: "surface-head" }, h("div", null, h("b", null, "配置版本"), h("span", null, items.length + " 个配置")), h("button", { className: "mini-add", onClick: createCandidate }, "+")),
          items.map(function (item) { return h("button", { className: "config-version-item " + (selected && selected.config_id === item.config_id ? "active" : ""), key: item.config_id, onClick: function () { selectConfig(item.config_id); } }, h("div", null, h("b", null, item.name + " v" + item.version), h("span", { className: "status-chip " + item.status }, item.status)), h("small", null, item.config_id), h("em", null, (item.masking_rules || []).length + " 条脱敏规则 · " + item.content_hash.slice(0, 10))); })),
        h("div", { className: "surface config-governance-detail" }, selected ? h(React.Fragment, null,
          h("div", { className: "surface-head" }, h("div", null, h("b", null, selected.name + " v" + selected.version), h("span", null, selected.config_id + " · " + selected.content_hash.slice(0, 16))), h("div", { className: "config-version-picker" }, h("select", { value: selected.version, onChange: function (event) { selectVersion(event.target.value); } }, (catalogSelected.available_versions || [catalogSelected.version]).map(function (version) { return h("option", { key: version, value: version }, "版本 v" + version); })), h("span", { className: "status-chip " + selected.status }, selected.status))),
          h("div", { className: "config-detail-tabs" }, [["structured", "结构化配置"], ["masking", "脱敏规则（" + draftRules.length + "）"], ["ini", "INI 原文"], ["diff", "版本差异"]].map(function (tab) { return h("button", { key: tab[0], className: detailTab === tab[0] ? "active" : "", onClick: function () { setDetailTab(tab[0]); } }, tab[1]); })),
          detailTab === "structured" && h("div", { className: "config-structured-editor" }, parameterFields.map(function (field) { const value = readIniValue(draft, field[0], field[1]); return h("label", { key: field[0] + field[1] }, h("span", null, field[2]), h("input", { value: value, disabled: !editable, onChange: function (event) { updateParameter(field[0], field[1], event.target.value); } }), h("small", null, field[0] + "." + field[1] + " · " + field[3])); })),
          detailTab === "masking" && h("div", { className: "masking-rule-table" }, h("div", { className: "masking-rule-row head" }, h("span", null, "占位符"), h("span", null, "正则表达式"), h("span", null, "操作")), draftRules.map(function (rule, index) { return h("div", { className: "masking-rule-row", key: index }, h("input", { value: rule.mask_with, disabled: !editable, onChange: function (event) { const next = draftRules.slice(); next[index] = Object.assign({}, rule, { mask_with: event.target.value }); updateRules(next); } }), h("input", { value: rule.regex_pattern, disabled: !editable, onChange: function (event) { const next = draftRules.slice(); next[index] = Object.assign({}, rule, { regex_pattern: event.target.value }); updateRules(next); } }), h("div", { className: "row-actions" }, h("button", { className: "text-button", disabled: !editable || index === 0, onClick: function () { const next = draftRules.slice(); const moved = next.splice(index, 1)[0]; next.splice(index - 1, 0, moved); updateRules(next); } }, "上移"), h("button", { className: "text-button danger-text", disabled: !editable, onClick: function () { updateRules(draftRules.filter(function (_, ruleIndex) { return ruleIndex !== index; })); } }, "移除"))); }), editable && h("button", { className: "secondary-button add-mask-rule", onClick: function () { updateRules(draftRules.concat([{ mask_with: "CUSTOM", regex_pattern: "" }])); } }, "＋ 新增脱敏规则")),
          detailTab === "ini" && h("textarea", { className: "config-ini-editor", value: draft, readOnly: !editable, spellCheck: false, onChange: function (event) { setDraft(event.target.value); } }),
          detailTab === "diff" && h("div", { className: "config-version-diff" }, diffRows.length === 0 ? h("div", { className: "empty-state" }, "与系统基线无差异") : diffRows.slice(0, 100).map(function (row) { return h("div", { className: "config-diff-row", key: row.index }, h("span", null, "L" + row.index), h("code", { className: "before" }, row.before || "∅"), h("code", { className: "after" }, row.after || "∅")); })),
          validation && h("div", { className: "config-validation " + (validation.valid ? "valid" : "invalid") }, validation.valid ? "配置校验通过：参数与 " + validation.masking_rules.length + " 条脱敏正则有效" : "配置校验失败"),
          h("div", { className: "config-governance-actions" }, selected.config_id === "baseline" ? h("button", { className: "primary-button", onClick: createCandidate }, "复制为候选") : h(React.Fragment, null, h("button", { className: "secondary-button", disabled: selected.version !== catalogSelected.version, onClick: save }, selected.version === catalogSelected.version ? "保存新版本" : "历史版本只读"), h("button", { className: "secondary-button", onClick: validate }, "配置校验"), h("select", { value: evalRunId, onChange: function (event) { setEvalRunId(event.target.value); } }, h("option", { value: "" }, matchingRuns.length ? "选择关联评测" : "暂无匹配评测"), matchingRuns.map(function (run) { return h("option", { key: run.run_id, value: run.run_id }, run.run_id + " · F1 " + ((run.metrics && run.metrics.labeled && run.metrics.labeled.pairwise_grouping_f1) || "—")); })), h("button", { className: "primary-button", disabled: !evalRunId, onClick: publish }, "人工发布"), h("button", { className: "text-button", onClick: rollback }, "回滚")))) : h("div", { className: "empty-state" }, "暂无 Drain3 配置"))));
  }

  function SemanticDictionaryGovernance(props) {
    const catalog = props.catalog || { items: [], active: {} };
    const items = catalog.items || [];
    const [selectedId, setSelectedId] = useState("");
    const [loaded, setLoaded] = useState(null);
    const [customRules, setCustomRules] = useState([]);
    const [validation, setValidation] = useState(null);
    const [testInput, setTestInput] = useState("NVRM: Xid 79, GPU has fallen off the bus");
    const [testComponent, setTestComponent] = useState("kernel");
    const [testResult, setTestResult] = useState(null);
    const catalogSelected = items.find(function (item) { return item.dictionary_id === selectedId; }) || items[0] || null;
    const selected = loaded && catalogSelected && loaded.dictionary_id === catalogSelected.dictionary_id ? loaded : catalogSelected;
    const editable = Boolean(selected && Number(selected.version) > 1 && Number(selected.version) === Number(catalogSelected.latest_version));
    useEffect(function () {
      if (!selected) return;
      setSelectedId(selected.dictionary_id);
      setCustomRules((selected.custom_rules || []).map(function (rule) { return Object.assign({}, rule); }));
      setValidation(null);
    }, [selected && selected.dictionary_id, selected && selected.version, selected && selected.content_hash]);
    useEffect(function () {
      if (!selected) return;
      const example = SEMANTIC_TEST_EXAMPLES[selected.dictionary_id];
      if (!example) return;
      setTestComponent(example.component);
      setTestInput(example.message);
      setTestResult(null);
    }, [selected && selected.dictionary_id]);
    function selectDictionary(id) { setLoaded(null); setSelectedId(id); }
    function selectVersion(version) { props.onLoadVersion(selected.dictionary_id, Number(version)).then(setLoaded).catch(function () {}); }
    function updateRule(index, key, value) {
      const next = customRules.slice();
      next[index] = Object.assign({}, next[index], { [key]: key === "priority" ? Number(value) : value });
      setCustomRules(next);
    }
    function addRule() {
      setCustomRules(customRules.concat([{
        rule_id: "custom-rule-" + (customRules.length + 1), field: "errno_name", pattern: "error_name=(?<value>[A-Z0-9_]+)", group: "value", value_type: "string", typed_mask: "ERRNO", tags: ["自定义语义"], priority: 50, source_types: [], components: [],
      }]));
    }
    function runTest() {
      props.onTest({ message_core: testInput, source_type: "unknown", component: testComponent }).then(setTestResult).catch(function () {});
    }
    return h("section", { className: "semantic-dictionary-governance" },
      h("div", { className: "semantic-summary-grid" },
        h("div", null, h("span", null, "独立词典"), h("b", null, items.length), h("small", null, "按领域独立发布")),
        h("div", null, h("span", null, "活动规则"), h("b", null, items.reduce(function (sum, item) { return sum + (item.rules || []).length; }, 0)), h("small", null, "内置 + 已发布扩展")),
        h("div", null, h("span", null, "候选版本"), h("b", null, items.filter(function (item) { return Number(item.latest_version) > Number(item.active_version); }).length), h("small", null, "校验后人工发布"))),
      h("div", { className: "semantic-governance-layout" },
        h("aside", { className: "surface semantic-dictionary-list" },
          h("div", { className: "surface-head" }, h("div", null, h("b", null, "语义词典"), h("span", null, "版本与活动状态"))),
          items.map(function (item) { return h("button", { key: item.dictionary_id, className: "semantic-dictionary-item " + (selected && selected.dictionary_id === item.dictionary_id ? "active" : ""), onClick: function () { selectDictionary(item.dictionary_id); } }, h("div", null, h("b", null, item.name), h("span", { className: "status-chip " + item.status }, item.status)), h("small", null, item.dictionary_id + " · v" + item.version), h("em", null, (item.rules || []).length + " 条规则 · " + shortHash(item.content_hash))); })),
        h("div", { className: "surface semantic-dictionary-detail" }, selected ? h(React.Fragment, null,
          h("div", { className: "surface-head" }, h("div", null, h("b", null, selected.name), h("span", null, selected.dictionary_id + " · " + shortHash(selected.content_hash))), h("div", { className: "semantic-version-actions" }, h("select", { value: selected.version, onChange: function (event) { selectVersion(event.target.value); } }, (catalogSelected.available_versions || [1]).map(function (version) { return h("option", { value: version, key: version }, "版本 v" + version); })), h("span", { className: "status-chip " + selected.status }, selected.status))),
          h("section", { className: "semantic-rule-section" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "内置规则（只读）"), h("p", null, "系统规则不可覆盖，只能通过自定义规则扩展。")), h("span", null, (selected.builtin_rules || []).length + " 条")), h("div", { className: "semantic-rule-table" }, h("div", { className: "semantic-rule-row head" }, h("span", null, "字段 / Typed Mask"), h("span", null, "匹配正则"), h("span", null, "范围")), (selected.builtin_rules || []).map(function (rule) { return h("div", { className: "semantic-rule-row", key: rule.rule_id }, h("div", null, h("b", null, rule.field), h("small", null, rule.rule_id + " · <" + rule.typed_mask + ">")), h("code", null, rule.pattern), h("span", null, (rule.components || []).join(", ") || "全部组件")); }))),
          h("section", { className: "semantic-rule-section custom" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "自定义扩展规则"), h("p", null, editable ? "当前候选可编辑，保存会追加新版本。" : "内置或历史版本只读，请先创建候选。")), h("span", null, customRules.length + " 条")), customRules.length === 0 && h("div", { className: "empty-state compact" }, "当前没有自定义规则"), customRules.map(function (rule, index) { return h("div", { className: "semantic-custom-rule", key: rule.rule_id + index }, h("input", { value: rule.rule_id, disabled: !editable, title: "规则 ID", onChange: function (event) { updateRule(index, "rule_id", event.target.value); } }), h("select", { value: rule.field, disabled: !editable, onChange: function (event) { updateRule(index, "field", event.target.value); } }, ["http_status", "errno", "errno_name", "exit_code", "signal", "xid_code", "k8s_reason"].map(function (field) { return h("option", { value: field, key: field }, field); })), h("input", { value: rule.typed_mask, disabled: !editable, title: "Typed Mask", onChange: function (event) { updateRule(index, "typed_mask", event.target.value); } }), h("input", { className: "rule-pattern-input", value: rule.pattern, disabled: !editable, title: "正则表达式", onChange: function (event) { updateRule(index, "pattern", event.target.value); } }), h("input", { type: "number", value: rule.priority, disabled: !editable, title: "优先级", onChange: function (event) { updateRule(index, "priority", event.target.value); } }), h("button", { className: "text-button danger-text", disabled: !editable, onClick: function () { setCustomRules(customRules.filter(function (_, ruleIndex) { return ruleIndex !== index; })); } }, "移除")); }), editable && h("button", { className: "secondary-button", onClick: addRule }, "＋ 新增规则")),
          h("section", { className: "semantic-test-bench" }, h("div", { className: "section-title" }, h("div", null, h("h3", null, "语义测试台"), h("p", null, "输入单条日志，检查结构化字段与 Typed Mask。"))), h("div", { className: "semantic-test-inputs" }, h("input", { value: testComponent, placeholder: "组件，例如 kernel", onChange: function (event) { setTestComponent(event.target.value); } }), h("textarea", { value: testInput, onChange: function (event) { setTestInput(event.target.value); } }), h("button", { className: "secondary-button", onClick: runTest }, "运行测试")), testResult && h("div", { className: "semantic-test-result" }, h("div", null, h("span", null, "字段"), h(CodeBlock, { value: testResult.semantic_fields })), h("div", null, h("span", null, "Typed Mask"), h("code", null, testResult.typed_message || "—")), h("div", null, h("span", null, "标签"), h("p", null, (testResult.semantic_tags || []).join(" · ") || "未命中")))),
          validation && h("div", { className: "config-validation " + (validation.valid ? "valid" : "invalid") }, validation.valid ? "配置校验通过：六类核心语义用例全部通过" : "配置校验失败：" + (validation.errors || []).join("；")),
          h("div", { className: "semantic-governance-actions" },
            h("span", null, "版本历史：" + (catalogSelected.available_versions || []).map(function (version) { return "v" + version; }).join(" → ")),
            Number(selected.version) === 1 && h("button", { className: "primary-button", onClick: function () { props.onCreate(selected.dictionary_id); } }, "创建候选"),
            editable && h("button", { className: "secondary-button", onClick: function () { props.onSave(selected.dictionary_id, selected.version, customRules); } }, "保存新版本"),
            Number(selected.version) > 1 && h("button", { className: "secondary-button", onClick: function () { props.onValidate(selected.dictionary_id, selected.version).then(setValidation).catch(function () {}); } }, "配置校验"),
            Number(selected.version) > 1 && h("button", { className: "primary-button", disabled: !(validation && validation.valid), onClick: function () { if (window.confirm("确认发布该词典版本给后续新任务？")) props.onPublish(selected.dictionary_id, selected.version); } }, "人工发布"),
            h("button", { className: "text-button", onClick: function () { const version = Number(window.prompt("回滚到哪个版本？", String(selected.active_version || 1))); if (version && window.confirm("确认回滚版本？")) props.onRollback(selected.dictionary_id, version); } }, "回滚版本"))) : h("div", { className: "empty-state" }, "暂无语义词典"))));
  }

  function DrainQualityPage(props) {
    const data = props.data || { datasets: [], annotations: [], evalRuns: [], profiles: [], templates: [] };
    const [tab, setTab] = useState("overview");
    const [selectedHash, setSelectedHash] = useState("");
    const [suspiciousFilter, setSuspiciousFilter] = useState("all");
    const [profileA, setProfileA] = useState("");
    const [profileB, setProfileB] = useState("");
    const [templateQuery, setTemplateQuery] = useState("");
    const [componentFilter, setComponentFilter] = useState("all");
    const [statusFilter, setStatusFilter] = useState("all");
    const latest = data.evalRuns[0] || {};
    const labeled = latest.metrics && latest.metrics.labeled || {};
    const unlabeled = latest.metrics && latest.metrics.unlabeled || {};
    const templates = data.templates || [];
    const suspicious = templates.filter(function (item) { return item.status !== "active" || (String(item.effective_template || "").match(/<[^>]+>/g) || []).length >= 2; });
    const selectedTemplate = templates.find(function (item) { return item.template_hash === selectedHash; }) || templates[0] || null;
    const profiles = data.profiles || [];
    const selectedProfileA = profiles.find(function (item) { return item.profile_id === profileA; }) || profiles[0] || null;
    const selectedProfileB = profiles.find(function (item) { return item.profile_id === profileB; }) || profiles[1] || profiles[0] || null;
    const components = Array.from(new Set(templates.map(function (item) { return item.component || "unknown"; }))).sort();
    const visibleSuspicious = suspicious.filter(function (item) {
      const wildcard = (String(item.effective_template || "").match(/<[^>]+>/g) || []).length >= 2;
      return suspiciousFilter === "all" || (suspiciousFilter === "wildcard" ? wildcard : item.status === suspiciousFilter);
    });
    const visibleTemplates = templates.filter(function (item) {
      const haystack = [item.component, item.template_hash, item.effective_template].join(" ").toLowerCase();
      return (!templateQuery || haystack.includes(templateQuery.toLowerCase())) && (componentFilter === "all" || item.component === componentFilter) && (statusFilter === "all" || item.status === statusFilter);
    });
    function percent(value) { return value == null ? "—" : Math.round(value * 1000) / 10 + "%"; }
    function profileValue(profile, key) {
      if (!profile || !profile.parameters) return "—";
      const value = profile.parameters[key];
      return typeof value === "boolean" ? (value ? "开启" : "关闭") : value == null || value === "" ? "—" : String(value);
    }
    function confirmedChange(item, action) {
      if (!window.confirm("确认对模板 " + item.template_hash + " 执行“" + action + "”？此操作会写入审计历史。")) return;
      const payload = { action: action, expected_version: item.version, confirmed: true, operator: "local-operator" };
      if (action === "edit") {
        const template = window.prompt("输入新的有效模板", item.effective_template);
        if (!template) return;
        payload.template = template;
      }
      if (action === "merge") {
        const target = window.prompt("输入目标 template_hash", "");
        if (!target) return;
        payload.target_template_hash = target;
      }
      props.onTemplateChange(item.template_hash, payload);
    }
    function rollback(item) {
      const version = Number(window.prompt("回滚到哪个版本？", "1"));
      if (!version || !window.confirm("确认回滚模板？回滚也会新增一条审计事件。")) return;
      props.onTemplateRollback(item.template_hash, { target_version: version, expected_version: item.version, confirmed: true, operator: "local-operator" });
    }
    const tabs = [["overview", "质量概览"], ["annotation", "标注工作台"], ["suspicious", "可疑模板"], ["compare", "配置对比"], ["templates", "模板管理"], ["configs", "Drain3 配置"], ["semantics", "语义词典"], ["release", "发布管理"]];
    const annotationActions = selectedTemplate && h("div", { className: "button-row annotation-actions" },
      h("button", { className: "primary-button", onClick: function () { props.onAnnotate({ cluster_id: selectedTemplate.template_hash, action: "accept", reviewer: "local-operator" }); } }, "接受当前簇"),
      h("button", { className: "secondary-button", onClick: function () { confirmedChange(selectedTemplate, "edit"); } }, "编辑模板"),
      h("button", { className: "secondary-button", onClick: function () { confirmedChange(selectedTemplate, "merge"); } }, "合并簇"),
      h("button", { className: "text-button danger-text", onClick: function () { props.onAnnotate({ cluster_id: selectedTemplate.template_hash, action: "ignore", reviewer: "local-operator" }); } }, "忽略"));
    return h("div", { className: "drain-quality-page" },
      h("p", { className: "review-save-feedback" }, "当前仅保存参考评测与候选配置；可信服务端 runner 尚未启用，调参未执行，配置及旧版 Profile 推广已关闭。"),
      h("div", { className: "page-head" }, h("div", null, h("h1", null, "评测中心 · 模板质量"), h("p", null, "评估 Drain3 分组、语义保留、稳定性及下游一致性")), h("div", { className: "button-row" }, h("button", { className: "secondary-button", onClick: props.onImport }, "导入当前结果模板"), h("button", { className: "primary-button", onClick: props.onRefresh }, "刷新"))),
      h("nav", { className: "quality-tabs" }, tabs.map(function (item) { return h("button", { key: item[0], className: tab === item[0] ? "active" : "", onClick: function () { setTab(item[0]); } }, item[1]); })),
      tab === "overview" && h(React.Fragment, null,
        h("section", { className: "metrics-grid" },
          h(Metric, { label: "Grouping F1", value: percent(labeled.pairwise_grouping_f1), tone: "orange" }),
          h(Metric, { label: "Over-merge", value: percent(labeled.over_merge_rate) }),
          h(Metric, { label: "Over-split", value: percent(labeled.over_split_rate) }),
          h(Metric, { label: "Singleton", value: percent(unlabeled.singleton_ratio) }),
          h(Metric, { label: "Wildcard", value: percent(unlabeled.wildcard_ratio) }),
          h(Metric, { label: "Churn", value: latest.metrics && latest.metrics.stability ? percent(latest.metrics.stability.template_churn || 0) : "—" })),
        h("section", { className: "surface quality-baseline" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "评测基线"), h("span", null, "当前质量资产与评测覆盖")), h("span", { className: "status-chip active" }, latest.run_id ? "已建立" : "待建立")), h("div", { className: "baseline-stats" }, h("div", null, h("b", null, data.datasets.length), h("span", null, "Gold Dataset")), h("div", null, h("b", null, data.evalRuns.length), h("span", null, "评测任务")), h("div", null, h("b", null, templates.length), h("span", null, "受管模板"))), !latest.run_id && h("div", { className: "empty-state" }, "创建 Gold Dataset 和评测任务后显示质量指标"))),
      tab === "annotation" && h("section", { className: "quality-annotation-layout" },
        h("div", { className: "surface annotation-queue" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "待标注模板"), h("span", null, "逐条选择并审核模板簇")), h("span", null, templates.length + " 条")), templates.length === 0 && h("div", { className: "empty-state" }, "导入模板后开始人工标注"), templates.slice(0, 100).map(function (item) { return h("button", { className: "annotation-queue-item " + (selectedTemplate && selectedTemplate.template_hash === item.template_hash ? "active" : ""), key: item.template_hash, onClick: function () { setSelectedHash(item.template_hash); } }, h("span", null, h("b", null, item.component || "unknown"), h("small", null, item.template_hash)), h("em", null, item.count + " 条"), h("code", null, item.effective_template)); })),
        h("div", { className: "surface annotation-detail" }, selectedTemplate ? h(React.Fragment, null, h("div", { className: "surface-head" }, h("div", null, h("b", null, "模板审核"), h("span", null, "确认分组语义与模板质量")), h("span", { className: "status-chip " + selectedTemplate.status }, selectedTemplate.status)), h("div", { className: "annotation-summary" }, h("div", null, h("span", null, "组件"), h("b", null, selectedTemplate.component || "unknown")), h("div", null, h("span", null, "日志量"), h("b", null, selectedTemplate.count || 0)), h("div", null, h("span", null, "版本"), h("b", null, "v" + selectedTemplate.version))), h("label", { className: "detail-label" }, "有效模板"), h("code", { className: "template-preview" }, selectedTemplate.effective_template), h("label", { className: "detail-label" }, "模板标识"), h("code", { className: "hash-value" }, selectedTemplate.template_hash), annotationActions) : h("div", { className: "empty-state" }, "请选择左侧模板"))),
      tab === "suspicious" && h("section", { className: "surface suspicious-panel" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "可疑模板"), h("span", null, "聚焦高通配符及非活跃模板")), h("span", null, visibleSuspicious.length + " 条")), h("div", { className: "suspicious-filters" }, [["all", "全部"], ["wildcard", "高通配符"], ["ignored", "已忽略"], ["merged", "已合并"], ["deleted", "软删除"]].map(function (filter) { return h("button", { key: filter[0], className: suspiciousFilter === filter[0] ? "active" : "", onClick: function () { setSuspiciousFilter(filter[0]); } }, filter[1]); })), visibleSuspicious.length === 0 && h("div", { className: "empty-state" }, "当前筛选条件下暂无可疑模板"), h("div", { className: "suspicious-list" }, visibleSuspicious.map(function (item) { const wildcardCount = (String(item.effective_template || "").match(/<[^>]+>/g) || []).length; return h("article", { className: "suspicious-item", key: item.template_hash }, h("div", null, h("span", { className: "issue-icon" }, "!"), h("div", null, h("b", null, item.component || "unknown"), h("small", null, item.template_hash + " · v" + item.version))), h("code", null, item.effective_template), h("div", { className: "issue-meta" }, h("span", null, wildcardCount + " 个通配符"), h("span", { className: "status-chip " + item.status }, item.status))); }))),
      tab === "compare" && h("section", { className: "surface profile-compare-panel" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "Profile 配置对比"), h("span", null, "并排检查候选 Drain3 参数差异"))), h("div", { className: "profile-compare-selectors" }, h("label", null, h("span", null, "Profile A"), h("select", { value: selectedProfileA && selectedProfileA.profile_id || "", onChange: function (event) { setProfileA(event.target.value); } }, profiles.map(function (profile) { return h("option", { key: profile.profile_id, value: profile.profile_id }, profile.name); }))), h("span", null, "对比"), h("label", null, h("span", null, "Profile B"), h("select", { value: selectedProfileB && selectedProfileB.profile_id || "", onChange: function (event) { setProfileB(event.target.value); } }, profiles.map(function (profile) { return h("option", { key: profile.profile_id, value: profile.profile_id }, profile.name); })))), profiles.length === 0 ? h("div", { className: "empty-state" }, "暂无可对比的 Profile") : h("div", { className: "profile-parameter-table" }, h("div", { className: "parameter-row head" }, h("span", null, "参数"), h("span", null, selectedProfileA.name), h("span", null, selectedProfileB.name)), [["sim_th", "相似度阈值"], ["depth", "树深度"], ["max_children", "最大子节点"], ["parametrize_numeric_tokens", "数字参数化"], ["extra_delimiters", "额外分隔符"]].map(function (entry) { const a = profileValue(selectedProfileA, entry[0]), b = profileValue(selectedProfileB, entry[0]); return h("div", { className: "parameter-row " + (a !== b ? "different" : ""), key: entry[0] }, h("span", null, h("b", null, entry[1]), h("small", null, entry[0])), h("code", null, a), h("code", null, b)); }))),
      tab === "templates" && h("section", { className: "surface template-management" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "Drain3 模板管理"), h("span", null, "搜索、筛选并执行受审计的模板操作")), h("span", null, visibleTemplates.length + " / " + templates.length)), h("div", { className: "template-toolbar" }, h("input", { value: templateQuery, placeholder: "搜索组件、Hash 或模板内容", onChange: function (event) { setTemplateQuery(event.target.value); } }), h("select", { value: componentFilter, onChange: function (event) { setComponentFilter(event.target.value); } }, h("option", { value: "all" }, "全部组件"), components.map(function (component) { return h("option", { value: component, key: component }, component); })), h("select", { value: statusFilter, onChange: function (event) { setStatusFilter(event.target.value); } }, h("option", { value: "all" }, "全部状态"), ["active", "ignored", "merged", "deleted"].map(function (status) { return h("option", { value: status, key: status }, status); }))), templates.length === 0 && h("div", { className: "empty-state" }, "导入分析结果中的脱敏模板后进行管理"), h("div", { className: "managed-template-table" }, h("div", { className: "managed-template-row head" }, h("span", null, "模板"), h("span", null, "有效内容"), h("span", null, "状态"), h("span", null, "操作")), visibleTemplates.map(function (item) { return h("div", { className: "managed-template-row", key: item.template_hash }, h("div", null, h("b", null, item.component || "unknown"), h("small", null, item.template_hash + " · v" + item.version + " · " + item.count + " 条")), h("code", null, item.effective_template), h("span", { className: "status-chip " + item.status }, item.status), h("div", { className: "row-actions" }, h("button", { className: "text-button", onClick: function () { confirmedChange(item, "edit"); } }, "编辑"), h("button", { className: "text-button", onClick: function () { confirmedChange(item, "merge"); } }, "合并"), h("button", { className: "text-button", onClick: function () { confirmedChange(item, item.status === "ignored" || item.status === "deleted" ? "restore" : "ignore"); } }, item.status === "ignored" || item.status === "deleted" ? "恢复" : "忽略"), h("button", { className: "text-button danger-text", onClick: function () { confirmedChange(item, "delete"); } }, "软删除"), h("button", { className: "text-button", onClick: function () { rollback(item); } }, "回滚"))); }))),
      tab === "configs" && h(DrainConfigGovernance, { configs: data.configs, evalRuns: data.evalRuns, onCreate: props.onConfigCreate, onLoadVersion: props.onConfigLoadVersion, onSave: props.onConfigSave, onValidate: props.onConfigValidate, onPublish: props.onConfigPublish, onRollback: props.onConfigRollback }),
      tab === "semantics" && h(SemanticDictionaryGovernance, { catalog: data.semantics, onCreate: props.onSemanticCreate, onLoadVersion: props.onSemanticLoadVersion, onSave: props.onSemanticSave, onValidate: props.onSemanticValidate, onPublish: props.onSemanticPublish, onRollback: props.onSemanticRollback, onTest: props.onSemanticTest }),
      tab === "release" && h("section", { className: "release-stage-grid" }, profiles.length === 0 && h("div", { className: "empty-state" }, "暂无待治理 Profile"), profiles.map(function (profile) { const promoted = profile.status === "promoted"; return h("article", { className: "surface release-card", key: profile.profile_id }, h("div", { className: "release-card-head" }, h("div", null, h("span", { className: "release-icon" }, promoted ? "✓" : "↑"), h("div", null, h("h3", null, profile.name), h("small", null, profile.profile_id))), h("span", { className: "status-chip " + profile.status }, profile.status)), h("div", { className: "release-flow" }, ["候选", "人工确认", "已发布"].map(function (stage, index) { return h("span", { className: index <= (promoted ? 2 : 0) ? "done" : "", key: stage }, stage); })), h("p", null, "发布仅记录旧版 Profile 决策；实际运行配置请在 Drain3 配置页评测并发布。"), h("div", { className: "button-row" }, h("button", { className: "primary-button", disabled: promoted, onClick: function () { if (window.confirm("确认发布 Profile " + profile.profile_id + "？")) props.onProfile(profile.profile_id, "promote"); } }, promoted ? "已发布" : "确认发布"), h("button", { className: "secondary-button", onClick: function () { if (window.confirm("确认回滚 Profile " + profile.profile_id + "？")) props.onProfile(profile.profile_id, "rollback"); } }, "回滚"))); })));
  }

  function NodeRiskPage(props) {
    const timezone = "Asia/Shanghai";
    function beijingDate(value) {
      const parts = new Intl.DateTimeFormat("en-CA", { timeZone: timezone, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(value || new Date());
      return ["year", "month", "day"].map(function (key) { return parts.find(function (part) { return part.type === key; }).value; }).join("-");
    }
    function shiftDate(value, offset) { const date = new Date(value + "T12:00:00Z"); date.setUTCDate(date.getUTCDate() + offset); return date.toISOString().slice(0, 10); }
    function defaults() { const today = beijingDate(); return { from: shiftDate(today, -6), to: today, timezone: timezone, level: "all", recovery: "all", q: "", page: 1, page_size: 20 }; }
    function initialHost() { const route = window.location.pathname.split("/"); return route.length === 4 && route[1] === "node-risks" ? { cluster: decodeURIComponent(route[2]), node_id: decodeURIComponent(route[3]) } : null; }
    function initialFilters() {
      const value = defaults(), params = new URLSearchParams(window.location.search);
      ["from", "to", "q"].forEach(function (key) { if (params.has(key)) value[key] = params.get(key); });
      if (["all", "high", "medium", "low", "unknown"].includes(params.get("level"))) value.level = params.get("level");
      if (["all", "unrecovered", "recovered", "unknown"].includes(params.get("recovery"))) value.recovery = params.get("recovery");
      ["page", "page_size"].forEach(function (key) { if (params.has(key)) { const number = Number(params.get(key)); value[key] = Number.isFinite(number) ? Math.max(1, Math.min(key === "page_size" ? 100 : 1000000, Math.trunc(number))) : value[key]; } });
      return value;
    }
    const [filters, setFilters] = useState(initialFilters), [preset, setPreset] = useState(function () { const params = new URLSearchParams(window.location.search); return params.has("from") || params.has("to") ? "custom" : "7"; }), [refresh, setRefresh] = useState(0);
    const [overview, setOverview] = useState(null), [loading, setLoading] = useState(true), [failure, setFailure] = useState("");
    const [host, setHost] = useState(initialHost), [detail, setDetail] = useState(null), [detailLoading, setDetailLoading] = useState(false), [detailFailure, setDetailFailure] = useState("");
    const [legacy, setLegacy] = useState(false);
    const listSequence = useRef(0), detailSequence = useRef(0), dialogRef = useRef(null), shadeRef = useRef(null), openerRef = useRef(null), headingRef = useRef(null), closeRef = useRef(null), pagePositionRef = useRef(null);
    const scope = JSON.stringify(filters), hostKey = host ? JSON.stringify([host.cluster, host.node_id]) : "";
    function validateRange() {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(filters.from) || !/^\d{4}-\d{2}-\d{2}$/.test(filters.to)) return "请选择完整的开始和结束日期。";
      const start = new Date(filters.from + "T00:00:00Z"), end = new Date(filters.to + "T00:00:00Z");
      if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start.toISOString().slice(0, 10) !== filters.from || end.toISOString().slice(0, 10) !== filters.to || start > end) return "日期范围无效，请检查开始和结束日期。";
      if ((end - start) / 86400000 >= 90) return "日期范围最多为90天。";
      return "";
    }
    function queryString(detailQuery) { const query = new URLSearchParams(); ["from", "to", "timezone", "level", "recovery"].concat(detailQuery ? [] : ["q", "page", "page_size"]).forEach(function (key) { query.set(key, filters[key]); }); return "?" + query.toString(); }
    const rangeError = validateRange();
    useEffect(function () { const params = new URLSearchParams(window.location.search); Object.keys(filters).forEach(function (key) { params.set(key, filters[key]); }); history.replaceState({}, "", window.location.pathname + "?" + params.toString()); }, [scope]);
    useEffect(function () {
      const request = ++listSequence.current; setOverview(null); setFailure(rangeError); setLoading(!rangeError);
      if (rangeError) return;
      api.serverRiskOverview(queryString(false)).then(function (value) { if (request === listSequence.current) { setOverview(value); if (value.pagination && value.pagination.page !== filters.page) setFilters(function (current) { return Object.assign({}, current, { page: value.pagination.page }); }); } }).catch(function (reason) { if (request === listSequence.current) setFailure(reason.message || "服务器风险加载失败"); }).finally(function () { if (request === listSequence.current) setLoading(false); });
      return function () { listSequence.current += 1; };
    }, [scope, refresh]);
    useEffect(function () {
      const request = ++detailSequence.current; setDetail(null); setDetailFailure(""); setDetailLoading(!!host && !rangeError);
      if (!host || rangeError) return;
      api.serverRiskOverviewDetail(host.cluster, host.node_id, queryString(true)).then(function (value) { if (request !== detailSequence.current) return; if (!value.host || value.host.cluster !== host.cluster || value.host.node_id !== host.node_id) throw new Error("服务器详情身份不匹配，请重新加载。"); setDetail(value); }).catch(function (reason) { if (request === detailSequence.current) setDetailFailure(reason.message || "服务器详情加载失败"); }).finally(function () { if (request === detailSequence.current) setDetailLoading(false); });
      return function () { detailSequence.current += 1; };
    }, [hostKey, scope, refresh]);
    useEffect(function () { if (props.selected) { setHost(props.selected); setLegacy(false); } }, [props.selected && props.selected.cluster, props.selected && props.selected.node_id]);
    function closeDrawer() { detailSequence.current += 1; setHost(null); setLegacy(false); history.replaceState({}, "", "/node-risks" + window.location.search); }
    closeRef.current = closeDrawer;
    useEffect(function () {
      if (!host) return;
      const opener = openerRef.current || document.activeElement, scroll = pagePositionRef.current || { x: window.scrollX, y: window.scrollY }, overflow = document.body.style.overflow;
      const changed = []; let branch = shadeRef.current;
      while (branch && branch.parentElement) { Array.from(branch.parentElement.children).forEach(function (sibling) { if (sibling !== branch && sibling instanceof HTMLElement) { changed.push([sibling, sibling.inert]); sibling.inert = true; } }); branch = branch.parentElement; if (branch === document.body) break; }
      document.body.style.overflow = "hidden";
      function focusable() { return Array.from(dialogRef.current.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex="0"]')).filter(function (element) { return element.getClientRects().length && !element.closest("[inert]"); }); }
      function keydown(event) { if (event.key === "Escape") { event.preventDefault(); closeRef.current(); } else if (event.key === "Tab") { const targets = focusable(), first = targets[0], last = targets[targets.length - 1]; if (!first) { event.preventDefault(); dialogRef.current.focus(); } else if (event.shiftKey && (document.activeElement === first || !dialogRef.current.contains(document.activeElement))) { event.preventDefault(); last.focus(); } else if (!event.shiftKey && (document.activeElement === last || !dialogRef.current.contains(document.activeElement))) { event.preventDefault(); first.focus(); } } }
      function containFocus(event) { if (dialogRef.current && !dialogRef.current.contains(event.target)) { const target = focusable()[0] || dialogRef.current; target.focus(); } }
      document.addEventListener("keydown", keydown); document.addEventListener("focusin", containFocus);
      const first = focusable()[0] || dialogRef.current; first.focus({ preventScroll: true }); window.scrollTo(scroll.x, scroll.y);
      return function () { document.removeEventListener("keydown", keydown); document.removeEventListener("focusin", containFocus); changed.forEach(function (entry) { entry[0].inert = entry[1]; }); document.body.style.overflow = overflow; const target = opener && opener.isConnected && opener !== document.body ? opener : headingRef.current; if (target) target.focus({ preventScroll: true }); window.scrollTo(scroll.x, scroll.y); openerRef.current = null; pagePositionRef.current = null; };
    }, [!!host]);
    function update(key, value) { setFilters(function (current) { return Object.assign({}, current, { [key]: value, page: 1 }); }); if (key === "from" || key === "to") setPreset("custom"); }
    function choosePreset(value) { setPreset(value); if (value === "custom") return; const today = beijingDate(), last = value === "yesterday" ? shiftDate(today, -1) : today; setFilters(function (current) { return Object.assign({}, current, { from: value === "7" ? shiftDate(last, -6) : last, to: last, page: 1 }); }); }
    function reset() { setFilters(defaults()); setPreset("7"); }
    function openDrawer(item, event) { pagePositionRef.current = { x: window.scrollX, y: window.scrollY }; openerRef.current = event.currentTarget; setHost(item); setLegacy(false); if (props.onSelect) props.onSelect(item); }
    function valueText(value) { return value == null ? "未知" : String(value); }
    function readable(value) { if (value == null) return "未提供"; if (typeof value === "object") return value.label || value.id || value.object_id || value.name || JSON.stringify(value); return String(value); }
    function timestamp(value) { if (!value) return "未知"; const date = new Date(value); return Number.isFinite(date.getTime()) ? new Intl.DateTimeFormat("zh-CN", { timeZone: timezone, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(date) : String(value); }
    const levels = { high: "高风险", medium: "中风险", low: "低风险", unknown: "风险未知" }, recoveries = { unrecovered: "已核实未恢复", recovered: "已恢复", unknown: "恢复未知" };
    const riskNames = { gpu_xid: "GPU Xid 异常", gpu_fallen_off_bus: "GPU 总线异常", oom: "内存不足", disk_io: "磁盘 I/O 异常", cni: "容器网络异常", kernel_panic: "内核异常" };
    function riskSummary(item) { return (item.risk_summaries && item.risk_summaries.length ? item.risk_summaries.map(function (risk) { return risk.title || riskNames[risk.risk_type] || risk.risk_type; }) : (item.risk_types || []).map(function (type) { return riskNames[type] || type; })).join("、") || "未提供异常类型"; }
    const summary = overview && overview.summary, counts = summary && summary.recovery_counts || {}, pagination = overview && overview.pagination || {}, items = overview && overview.items || [];
    const stats = [["风险服务器", summary && summary.host_count], ["高风险服务器", summary && summary.high_host_count], ["风险数", summary && summary.risk_count], ["已核实未恢复", summary && counts.unrecovered], ["恢复未知", summary && counts.unknown], ["已恢复", summary && counts.recovered]];
    const pageNumbers = []; for (let page = Math.max(1, (pagination.page || 1) - 2); page <= Math.min(pagination.total_pages || 1, (pagination.page || 1) + 2); page += 1) pageNumbers.push(page);
    function pageButton(page, text) { return h("button", { type: "button", key: text || page, disabled: loading || page < 1 || page > pagination.total_pages, "aria-label": text || "第" + page + "页", "aria-current": page === pagination.page && !text ? "page" : undefined, onClick: function () { setFilters(function (current) { return Object.assign({}, current, { page: page }); }); } }, text || page); }
    function field(label, key, options) { return h("label", null, h("span", { className: "r5-label" }, label), h("select", { value: filters[key], "aria-label": label, onChange: function (event) { update(key, event.target.value); } }, options.map(function (entry) { return h("option", { key: entry[0], value: entry[0] }, entry[1]); }))); }
    function evidenceList(refs) { return (refs || []).length ? h("ul", { className: "r5-evidence" }, refs.map(function (ref, index) { return h("li", { key: index }, readable(ref)); })) : h("p", null, "未提供可用证据引用"); }
    function legacySelection() {
      if (!host) return null;
      let latest = host.last_seen || null;
      if (!latest && detail && detail.host.cluster === host.cluster && detail.host.node_id === host.node_id) (detail.groups || []).forEach(function (group) { if (group.last_seen && Number.isFinite(new Date(group.last_seen).getTime()) && (!latest || new Date(group.last_seen) > new Date(latest))) latest = group.last_seen; });
      return { selected: Object.assign({}, host, { latest_risk_at: latest }), initialDate: latest ? null : filters.to };
    }
    return h("section", { className: "r5-page" },
      h("div", { className: "r5-background" },
        h("div", { className: "r5-heading" }, h("div", null, h("h1", { ref: headingRef, tabIndex: -1 }, "服务器风险"), h("p", null, "按发生时间定位风险，查看异常对象与恢复证据。")), h("button", { type: "button", onClick: function () { setRefresh(function (current) { return current + 1; }); } }, "刷新")),
        h("div", { className: "r5-source" }, h("span", null, "真实来源"), h("span", null, overview && overview.analysis_status && overview.analysis_status !== "not_analyzed" ? "分析状态：" + readable(overview.analysis_status) : "AI 未分析")),
        h("section", { className: "r5-filters", "aria-label": "风险筛选" },
          h("div", { className: "r5-date-top" }, h("div", null, h("span", { className: "r5-label" }, "发生时间（北京时间）"), h("div", { className: "r5-date-range" }, h("input", { type: "date", "aria-label": "开始日期", value: filters.from, onChange: function (event) { update("from", event.target.value); } }), h("span", null, "至"), h("input", { type: "date", "aria-label": "结束日期", value: filters.to, onChange: function (event) { update("to", event.target.value); } }))), h("div", { className: "r5-presets", role: "group", "aria-label": "日期快捷选择" }, [["today", "今天"], ["yesterday", "昨天"], ["7", "近7天"], ["custom", "自定义"]].map(function (entry) { return h("button", { type: "button", key: entry[0], "aria-pressed": preset === entry[0], onClick: function () { choosePreset(entry[0]); } }, entry[1]); })), h("span", { className: "r5-range-note" }, filters.from + " — " + filters.to + " · 北京时间")),
          h("div", { className: "r5-filter-bottom" }, field("风险等级", "level", [["all", "全部等级"], ["high", "高风险"], ["medium", "中风险"], ["low", "低风险"], ["unknown", "未知等级"]]), field("恢复状态", "recovery", [["all", "全部状态"], ["unrecovered", "已核实未恢复"], ["unknown", "未知"], ["recovered", "已恢复"]]), h("label", { className: "r5-search" }, h("span", { className: "r5-label" }, "服务器"), h("input", { type: "search", "aria-label": "服务器", placeholder: "搜索主机名", autoComplete: "off", value: filters.q, onChange: function (event) { update("q", event.target.value); } })), h("button", { type: "button", onClick: reset }, "重置筛选"))),
        failure && h("div", { className: "r5-error", role: "alert" }, failure, !rangeError && h("button", { type: "button", onClick: function () { setRefresh(function (current) { return current + 1; }); } }, "重试")),
        h("section", { className: "r5-stats", "aria-label": "全部筛选结果统计", "aria-busy": loading }, stats.map(function (entry) { return h("div", { className: "r5-stat", key: entry[0] }, h("span", null, entry[0]), h("strong", null, overview ? valueText(entry[1]) : "—")); })),
        h("section", { className: "r5-results", "aria-busy": loading }, h("div", { className: "r5-list-heading" }, h("h2", null, "风险服务器", overview && h("span", null, " · " + valueText(pagination.total))), h("span", null, "高风险优先 · 同等级最近发生优先")),
          h("div", { className: "r5-table-wrap" }, h("table", { className: "r5-server-table" }, h("thead", null, h("tr", null, ["服务器", "风险摘要", "最高风险", "风险数", "已核实未恢复", "恢复未知", "最近发生", "详情"].map(function (label) { return h("th", { key: label, scope: "col" }, label); }))), h("tbody", null, items.map(function (item) { const recovery = item.recovery_counts || {}; return h("tr", { key: JSON.stringify([item.cluster, item.node_id]) }, h("td", null, h("button", { type: "button", className: "r5-host", onClick: function (event) { openDrawer(item, event); } }, item.label || item.node_id), h("small", null, item.cluster)), h("td", null, h("span", { className: "r5-risk-summary", title: riskSummary(item) }, riskSummary(item)), h("small", null, "发生次数 " + valueText(item.occurrence_count) + " · 已知命中 " + valueText(item.known_occurrence_count))), h("td", null, h("span", { className: "r5-badge " + item.highest_level }, levels[item.highest_level] || levels.unknown)), h("td", { className: "r5-numeric" }, valueText(item.risk_count)), h("td", { className: "r5-numeric" }, valueText(recovery.unrecovered)), h("td", { className: "r5-numeric" }, valueText(recovery.unknown)), h("td", null, timestamp(item.last_seen)), h("td", null, h("button", { type: "button", className: "r5-row-open", "aria-label": "查看 " + item.node_id + " 详情", onClick: function (event) { openDrawer(item, event); } }, "↗"))); }))), loading && h("div", { className: "r5-empty", role: "status" }, "正在加载风险服务器…"), overview && !items.length && h("div", { className: "r5-empty", role: "status" }, h("p", null, "当前筛选没有风险服务器"), h("button", { type: "button", onClick: reset }, "重置筛选"))),
          overview && h("div", { className: "r5-pagination" }, h("span", { "aria-live": "polite" }, pagination.total ? "第 " + ((pagination.page - 1) * pagination.page_size + 1) + "–" + Math.min(pagination.page * pagination.page_size, pagination.total) + " 台，共 " + pagination.total + " 台" : "共 0 台"), h("nav", { className: "r5-pages", "aria-label": "服务器分页" }, pageButton(pagination.page - 1, "上一页"), pageNumbers[0] > 1 && pageButton(1), pageNumbers[0] > 2 && h("span", null, "…"), pageNumbers.map(function (page) { return pageButton(page); }), pageNumbers[pageNumbers.length - 1] < pagination.total_pages - 1 && h("span", null, "…"), pageNumbers[pageNumbers.length - 1] < pagination.total_pages && pageButton(pagination.total_pages), pageButton(pagination.page + 1, "下一页"))))),
      host && h("div", { className: "r5-shade", ref: shadeRef, onClick: function (event) { if (event.target === event.currentTarget) closeDrawer(); } }, h("aside", { className: "r5-drawer", ref: dialogRef, role: "dialog", "aria-modal": true, "aria-labelledby": "r5-drawer-title", tabIndex: -1 },
        h("div", { className: "r5-drawer-head" }, h("div", null, h("span", { className: "r5-eyebrow" }, "真实来源 · " + host.cluster), h("h2", { id: "r5-drawer-title" }, host.label || host.node_id), h("p", null, filters.from + " — " + filters.to + " · 北京时间")), h("button", { type: "button", className: "r5-close", "aria-label": "关闭服务器详情", onClick: closeDrawer }, "×")),
        h("div", { className: "r5-drawer-body", "aria-busy": detailLoading }, detailLoading && h("p", { role: "status" }, "正在加载服务器详情…"), detailFailure && h("div", { className: "r5-error", role: "alert" }, detailFailure, h("button", { type: "button", onClick: function () { setRefresh(function (current) { return current + 1; }); } }, "重试详情")), rangeError && h("p", { role: "alert" }, rangeError), detail && h(React.Fragment, null,
          h("div", { className: "r5-drawer-summary" }, h("span", null, detail.groups.length + " 类风险"), h("span", null, detail.analysis_status && detail.analysis_status !== "not_analyzed" ? "分析状态：" + readable(detail.analysis_status) : "AI 未分析")), !detail.groups.length && h("p", { role: "status" }, "所选范围没有风险明细"), detail.groups.map(function (group) { const association = group.association || {}; return h("details", { className: "r5-group", key: group.group_id, open: true }, h("summary", null, h("div", { className: "r5-group-title" }, h("h3", null, group.title || riskNames[group.risk_type] || group.risk_type), h("span", { className: "r5-badge " + group.level }, levels[group.level] || levels.unknown)), h("div", { className: "r5-group-meta" }, h("span", null, "对象：" + readable(group.object)), h("span", null, "发生次数 " + valueText(group.occurrence_count) + " · 已知命中 " + valueText(group.known_occurrence_count)), h("span", { className: "r5-badge " + group.recovery_state }, recoveries[group.recovery_state] || recoveries.unknown))), h("div", { className: "r5-group-body" }, h("p", { className: "r5-first-latest" }, "首次 " + timestamp(group.first_seen) + " · 最近 " + timestamp(group.last_seen)), h("div", { className: "r5-analysis" }, [["异常说明", group.description], ["可能影响", group.consequence], ["建议", group.recommendation], ["恢复依据", group.recovery_reason]].map(function (entry) { return h("section", { key: entry[0] }, h("h4", null, entry[0]), h("p", null, readable(entry[1]))); })), h("section", { className: "r5-association" }, h("h4", null, "关联依据"), h("p", null, association.status === "confirmed" ? "已确认关联" : "关联未验证"), h("p", null, readable(association.reason)), evidenceList(association.evidence_refs)), h("details", { className: "r5-proof" }, h("summary", null, "证据引用"), evidenceList(group.evidence_refs)), h("p", { className: "r5-analysis-status" }, group.analysis_status && group.analysis_status !== "not_analyzed" ? "分析状态：" + readable(group.analysis_status) : "AI 未分析"))); })),
          h("button", { type: "button", className: "r5-legacy-toggle", "aria-expanded": legacy, onClick: function () { setLegacy(!legacy); } }, legacy ? "收起每日风险与日报" : "每日风险与日报"), legacy && h("div", { className: "r5-legacy" }, h(LegacyNodeRiskPanel, Object.assign({}, props, legacySelection())))))));
  }

  function LegacyNodeRiskPanel(props) {
    const selected = props.selected;
    const [assessment, setAssessment] = useState(null), [series, setSeries] = useState(null), [dayEvidence, setDayEvidence] = useState(null);
    const [day, setDay] = useState(""), [from, setFrom] = useState(""), [to, setTo] = useState(""), [zone, setZone] = useState("Asia/Shanghai"), [zoneDraft, setZoneDraft] = useState("Asia/Shanghai");
    const [text, setText] = useState(""), [queryResult, setQueryResult] = useState(null), [run, setRun] = useState(null), [failure, setFailure] = useState(""), [busy, setBusy] = useState(false), [metric, setMetric] = useState("occurrences");
    const requestSequence = useRef(0), scopeRef = useRef("");
    function scopeKey(q) { return JSON.stringify([q.cluster, q.node_id, q.date, q.timezone]); }
    scopeRef.current = selected ? scopeKey({ cluster: selected.cluster, node_id: selected.node_id, date: day, timezone: zone }) : "";
    const items = props.catalog.items || [];
    const stateText = { present: "风险存在", recovering: "恢复观察中", clear: "观测范围内无当前风险", unknown: "未知" };
    const labels = { historical_context_only: "恢复依据属于历史回看；当前缺少有效观测", unknown: "未知", complete: "覆盖完整", partial: "覆盖不完整", known: "可定位计数", boundary_ambiguous: "跨日计数无法拆分", observed_interval: "可验证发生区间", legacy_unverified: "历史覆盖未经验证", source_coverage_unregistered: "缺少登记的完整采集覆盖", applicable_checks_unregistered: "尚未登记适用检查", required_observations_missing: "缺少必要对象观测", adverse_evidence_expired_or_historical: "异常证据已过期或仅为历史记录", evidence_expired: "观测已过有效期", projection_pending: "证据处理尚未完成", no_current_evidence: "缺少当前有效观测", source_unregistered: "来源未启用", recovery_candidate_not_authoritative: "恢复信号尚未得到权威验证", recovery_policy_unregistered: "恢复规则未登记", evidence_epoch_or_frontier_unverified: "来源版本或处理进度未确认", boot_incompatible: "重启身份与异常记录不一致", state_check_not_satisfied: "状态检查尚未满足", coverage_incomplete_or_activity_missing: "覆盖不足或缺少成功活动", active: "待处理", acknowledged: "已确认", recovered: "人工标记恢复", observed: "受控观测", critical: "严重", high: "高", medium: "中", low: "低" };
    function label(value) { return value == null ? "未知" : labels[value] || "证据不足"; }
    function localDate(timestamp) { const parts = new Intl.DateTimeFormat("en-CA", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date(timestamp)); return ["year", "month", "day"].map(function (key) { return parts.find(function (p) { return p.type === key; }).value; }).join("-"); }
    function backDays(value, amount) { const date = new Date(value + "T12:00:00Z"); date.setUTCDate(date.getUTCDate() - amount); return date.toISOString().slice(0, 10); }
    function ticket(target) { return { generation: requestSequence.current, scope: scopeKey({ cluster: selected.cluster, node_id: selected.node_id, date: target || day, timezone: zone }) }; }
    function currentRequest(value) { return value.generation === requestSequence.current && value.scope === scopeRef.current; }
    function begin(target) { requestSequence.current += 1; const value = ticket(target); scopeRef.current = value.scope; setDay(target); setRun(null); setQueryResult(null); setBusy(true); setFailure(""); return value; }
    function acceptRun(value, request) {
      if (!currentRequest(request) || scopeKey(value.query) !== request.scope) return;
      setRun(function (previous) { if (previous && previous.report_id === value.report_id && ((["completed", "failed", "cancelled"].includes(previous.status) && !["completed", "failed", "cancelled"].includes(value.status)) || previous.cancel_requested && !value.cancel_requested || previous.updated_at > value.updated_at)) return previous; return value; });
    }
    async function loadRange(first, last, target) {
      if (!selected) return;
      const request = begin(target); setAssessment(null);
      try { const values = await Promise.all([api.serverAssessment(selected.cluster, selected.node_id), api.serverDaily(selected.cluster, selected.node_id, first, last, zone), api.serverDay(selected.cluster, selected.node_id, target, zone)]); if (currentRequest(request) && scopeKey(values[2].query) === request.scope) { setAssessment(values[0]); setSeries(values[1]); setDayEvidence(values[2]); } }
      catch (reason) { if (currentRequest(request)) setFailure(reason.message + " · " + reason.code); }
      finally { if (currentRequest(request)) setBusy(false); }
    }
    useEffect(function () {
      requestSequence.current += 1; setRun(null); setQueryResult(null); setAssessment(null); setSeries(null); setDayEvidence(null);
      if (!selected) return;
      const target = props.initialDate || (selected.latest_risk_at ? localDate(selected.latest_risk_at) : localDate(new Date()));
      const first = backDays(target, 29); setDay(target); setFrom(first); setTo(target); loadRange(first, target, target);
      return function () { requestSequence.current += 1; };
    }, [selected && selected.cluster, selected && selected.node_id, selected && selected.latest_risk_at, props.initialDate, zone]);
    useEffect(function () {
      if (!assessment || !assessment.valid_until || assessment.status === "unknown") return;
      const request = ticket(), until = assessment.valid_until;
      const timer = setTimeout(function () { if (currentRequest(request)) setAssessment(function (previous) { return previous && previous.valid_until === until ? Object.assign({}, previous, { status: "unknown", valid_until: null, reasons: Array.from(new Set((previous.reasons || []).concat(["evidence_expired"]))) }) : previous; }); }, Math.max(0, new Date(until).getTime() - Date.now()));
      return function () { clearTimeout(timer); };
    }, [assessment && assessment.revision, assessment && assessment.valid_until, assessment && assessment.status, day, requestSequence.current]);
    useEffect(function () {
      if (!run || !["queued", "running"].includes(run.status)) return;
      const request = ticket(); let stopped = false, timer;
      function poll() { api.serverReportRun(run.report_id).then(function (value) { if (!stopped) acceptRun(value, request); }).catch(function (reason) { if (!stopped && currentRequest(request)) setFailure(reason.message); }).finally(function () { if (!stopped && currentRequest(request)) timer = setTimeout(poll, 1000); }); }
      timer = setTimeout(poll, 1000);
      return function () { stopped = true; clearTimeout(timer); };
    }, [run && run.report_id, run && run.status]);
    useEffect(function () {
      if (!selected || !day) return;
      const request = ticket(); let stopped = false, timer;
      function pollAssessment() { api.serverAssessment(selected.cluster, selected.node_id).then(function (value) { if (!stopped && currentRequest(request)) setAssessment(value); }).catch(function (reason) { if (!stopped && currentRequest(request)) setFailure(reason.message); }).finally(function () { if (!stopped && currentRequest(request)) timer = setTimeout(pollAssessment, 5000); }); }
      timer = setTimeout(pollAssessment, 5000);
      return function () { stopped = true; clearTimeout(timer); };
    }, [selected && selected.cluster, selected && selected.node_id, day, zone, requestSequence.current]);
    function explanationView(value) {
      if (!value) return null;
      return h("div", { className: "server-auto-explanation" }, h("small", null, "自动规则版本：" + (value.policy_version || "未登记") + " · " + (value.evaluation_mode === "historical" ? "历史事件时间回看" : "当前时间判断") + " · " + (value.as_of || "")), (value.checks || []).map(function (check) { return h("article", { key: check.subject_key, className: "server-auto-check" }, h("b", null, (check.identity && check.identity.object_id || check.risk_type) + " · " + stateText[check.status]), check.evidence_origin === "synthetic" && h("strong", { className: "server-history-note" }, "SYNTHETIC · 合成恢复链"), h("p", null, "观察进度 " + check.observed_seconds + " / " + (check.hold_seconds == null ? "未登记" : check.hold_seconds) + " 秒 · 剩余 " + (check.remaining_seconds == null ? "未知" : check.remaining_seconds) + " 秒"), h("small", null, "观察区间：" + (check.observed_interval && check.observed_interval.start || "未开始") + " → " + (check.observed_interval && check.observed_interval.end || "未提供")), h("p", null, "必要信号：" + (check.required_signals || []).join("、") + " · 缺失条件：" + ((check.missing_conditions || []).map(label).join("；") || (check.status === "clear" ? "已满足登记条件" : "无额外缺失项；观察条件见进度与状态"))), h("details", null, h("summary", null, "证据与决定引用"), h("code", null, "决定 " + check.decision_ref), h("p", null, "观测 " + (check.evidence_refs || []).join(" · ")), h("p", null, "轮次 " + (check.episode_refs || []).join(" · ")))); }));
    }
    async function pickDay(target) { const request = begin(target); setDayEvidence(null); try { const value = await api.serverDay(selected.cluster, selected.node_id, target, zone); if (currentRequest(request) && scopeKey(value.query) === request.scope) setDayEvidence(value); } catch (reason) { if (currentRequest(request)) setFailure(reason.message); } finally { if (currentRequest(request)) setBusy(false); } }
    async function refreshSelected() { if (!selected) { await props.onRefresh(); return; } const request = begin(day); setAssessment(null); try { await props.onRefresh(); if (currentRequest(request)) await loadRange(from, to, day); } catch (reason) { if (currentRequest(request)) { setFailure(reason.message); setBusy(false); } } }
    async function handleEvent(eventId, action) { const request = begin(day); try { await props.onEvent(eventId, action); if (currentRequest(request)) await loadRange(from, to, day); } catch (reason) { if (currentRequest(request)) { setFailure(reason.message); setBusy(false); } } }
    async function nextPage() {
      const request = ticket(), page = dayEvidence; setBusy(true);
      try { const value = await api.serverDay(selected.cluster, selected.node_id, day, zone, page.next_cursor); if (!currentRequest(request)) return; if (scopeKey(value.query) !== request.scope || value.evidence_revision !== page.evidence_revision) throw new Error("明细版本已变化，请刷新日期"); setDayEvidence(function (current) { if (!current || current.next_cursor !== page.next_cursor || current.evidence_revision !== page.evidence_revision || scopeKey(current.query) !== request.scope) return current; return Object.assign({}, value, { items: current.items.concat(value.items) }); }); }
      catch (reason) { if (currentRequest(request)) setFailure(reason.message + " · " + (reason.code || "")); }
      finally { if (currentRequest(request)) setBusy(false); }
    }
    async function ask() {
      let request = begin(day);
      try { const value = await api.serverQuery({ text: text, cluster: selected.cluster, node_id: selected.node_id, date: day, year: Number(day.slice(0, 4)), timezone: zone }); if (!currentRequest(request)) return;
        if (value.status === "resolved" && value.query.cluster === selected.cluster && value.query.node_id === selected.node_id && value.query.timezone === zone) { request = begin(value.query.date); setDayEvidence(null); const evidence = await api.serverDay(value.query.cluster, value.query.node_id, value.query.date, value.query.timezone); if (!currentRequest(request)) return; setDayEvidence(evidence); }
        if (currentRequest(request)) setQueryResult(value);
      } catch (reason) { if (currentRequest(request)) setFailure(reason.message + " · " + reason.code); } finally { if (currentRequest(request)) setBusy(false); }
    }
    async function makeReport() {
      const q = { cluster: selected.cluster, node_id: selected.node_id, date: day, timezone: zone }; const request = begin(day);
      try { const created = await api.serverReport(Object.assign({}, q, { schema_version: "node_risk_report_request_v1", model_profile_id: "ling_3_0_tiny_8b_q4km", idempotency_key: "node-report-" + (window.crypto && crypto.randomUUID ? crypto.randomUUID() : Date.now()) })); acceptRun(created, request); }
      catch (reason) { if (currentRequest(request)) setFailure(reason.code === "report_disabled" ? "风险日报功能未启用；日期查询仍可使用。" : reason.message + " · " + reason.code); }
      finally { if (currentRequest(request)) setBusy(false); }
    }
    async function cancelReport() { const request = ticket(), id = run.report_id; try { const value = await api.cancelServerReport(id); if (currentRequest(request)) acceptRun(value, request); } catch (reason) { if (currentRequest(request)) setFailure(reason.message); } }
    const summary = dayEvidence && dayEvidence.summary;
    const points = series && series.items || [];
    const maximum = Math.max(1, ...points.map(function (p) { return metric === "episodes" ? Number(p.known_episode_started_count || 0) : Number(p.known_occurrence_count || 0); }));
    const historical = day && day < localDate(new Date());
    return h("section", { className: "node-risk-page server-risk-page" },
      h("div", { className: "risk-page-hero" }, h("div", null, h("span", { className: "eyebrow" }, "SERVER RISK"), h("h2", null, "服务器风险"), h("p", null, "按登记来源与确定性规则判断；历史发生记录、处理记录和当前判断分别展示。")), h("button", { className: "secondary-button", onClick: refreshSelected }, "刷新节点")),
      h("div", { className: "server-risk-layout" },
        h("aside", { className: "surface server-risk-nodes" }, h("h3", null, "服务器目录"), items.length === 0 && h("p", null, "正在读取服务器目录；没有可定位事实时保持为空。"), items.map(function (item) { return h("button", { type: "button", key: item.cluster + "/" + item.node_id, className: selected && selected.cluster === item.cluster && selected.node_id === item.node_id ? "active" : "", onClick: function () { props.onSelect(item); } }, h("b", null, item.node_id), h("small", null, item.cluster + (item.evidence_origin === "synthetic" ? " · SYNTHETIC 合成夹具" : " · 历史记录")), h("small", null, item.latest_risk_at ? "最近发生 " + String(item.latest_risk_at).slice(0, 10) : "尚无异常发生记录")); }), props.catalog.next_cursor && h("button", { className: "secondary-button", onClick: props.onMore }, "更多服务器")),
        h("div", { className: "server-risk-main" }, !selected ? h("div", { className: "surface empty-state" }, "选择服务器，查看每日风险与完整明细。") : h(React.Fragment, null,
          h("section", { className: "surface server-assessment" }, h("div", { className: "surface-head" }, h("h3", null, selected.node_id), h("span", { className: "server-state " + (assessment && assessment.status || "unknown") }, stateText[assessment && assessment.status || "unknown"])), h("p", null, selected.cluster + " · 判断时间：" + (assessment && assessment.assessed_at || "正在刷新") + " · 最后有效观测：" + (assessment && assessment.evidence_at || "未提供")), h("p", null, "覆盖：" + label(assessment && assessment.coverage) + " · " + (assessment && assessment.status === "unknown" ? "最后已知严重度（当前待核实）：" : "未解决严重度：") + label(assessment && assessment.severity)), h("small", null, (assessment && assessment.reasons || []).map(label).join("；") || (assessment ? "自动判断：" + stateText[assessment.status] : "正在读取确定性判断")), explanationView(assessment), assessment && (assessment.episodes || []).length > 0 && h("div", { className: "server-episode-timeline" }, h("h4", null, "自动风险轮次时间线（历史结束保留）"), assessment.episodes.map(function (episode) { return h("article", { key: episode.episode_id }, h("b", null, episode.identity.object_id + " · " + (episode.resolved_at ? "已自动结束" : "仍未结束")), h("p", null, "异常 " + episode.first_adverse + " → " + episode.last_adverse), h("p", null, "恢复观察 " + (episode.candidate_start || "未开始") + " · 结束 " + (episode.resolved_at || "尚无结束依据")), h("small", null, "轮次 " + episode.episode_id + (episode.previous_episode_id ? " · 前一轮 " + episode.previous_episode_id : ""))); }))),
          failure && h("div", { className: "server-risk-error", role: "alert" }, failure),
          h("section", { className: "surface server-daily" }, h("div", { className: "surface-head" }, h("h3", null, "每日风险"), h("select", { "aria-label": "图表指标", value: metric, onChange: function (e) { setMetric(e.target.value); } }, h("option", { value: "occurrences" }, "已知日志命中"), h("option", { value: "episodes" }, "风险轮次开始"))),
            h("div", { className: "server-date-controls" }, h("label", null, "起始日", h("input", { type: "date", value: from, onChange: function (e) { setFrom(e.target.value); } })), h("label", null, "截止日", h("input", { type: "date", value: to, onChange: function (e) { setTo(e.target.value); } })), h("label", null, "IANA 时区", h("input", { value: zoneDraft, onChange: function (e) { setZoneDraft(e.target.value); }, onBlur: function () { try { new Intl.DateTimeFormat("en", { timeZone: zoneDraft }); setZone(zoneDraft); } catch (reason) { setFailure("IANA 时区无效"); } } })), h("button", { className: "secondary-button", disabled: busy, onClick: function () { loadRange(from, to, to); } }, "应用日期范围")),
            historical && h("p", { className: "server-history-note" }, "正在查看历史日期 " + day + "；图表不能证明服务器现在正常。"),
            h("div", { className: "server-day-chart", "aria-label": "每日风险图" }, points.map(function (point) { const value = metric === "episodes" ? point.known_episode_started_count : point.known_occurrence_count; const unknown = point.coverage !== "complete"; const severities = point.severity_counts || {}; return h("button", { type: "button", key: point.date, "aria-label": point.date + " 已知命中 " + point.known_occurrence_count + (unknown ? " 覆盖未知" : ""), className: (point.date === day ? "selected " : "") + (unknown ? "unknown" : "complete"), title: point.date + " · " + (value == null ? "未知" : value) + " · " + label(point.coverage), onClick: function () { pickDay(point.date); } }, h("div", { className: "server-bar", style: { height: value == null ? "4px" : Math.max(4, Number(value) / maximum * 110) + "px" } }, metric === "occurrences" ? ["critical", "high", "medium", "low"].map(function (sev) { return severities[sev] ? h("i", { key: sev, className: sev, style: { flex: severities[sev] } }) : null; }) : h("i", { className: "episode" })), h("small", null, point.date.slice(5)), point.assessed_score_peak != null && h("span", { className: "server-score-point", title: "真实评分采样峰值 " + point.assessed_score_peak }, "•")); })), h("small", null, "灰色标记表示覆盖不足；柱为已知命中，点仅表示真实评分采样。无观测日不计为0。")),
          h("section", { className: "surface server-day-evidence" }, h("div", { className: "surface-head" }, h("h3", null, "当天完整明细"), h("input", { type: "date", "aria-label": "明细日期", value: day, onChange: function (e) { pickDay(e.target.value); } })), summary && h("p", null, "当日判断（按当前已知证据回看）：" + stateText[summary.end_of_day_assessment] + " · 已知命中 " + summary.known_occurrence_count + " · 完整次数 " + (summary.occurrence_count == null ? "未知" : summary.occurrence_count) + " · 风险记录 " + dayEvidence.total),
            summary && h("small", null, (summary.missing_reasons || []).map(label).join("；")), summary && explanationView(summary.assessment_explanation), dayEvidence && !dayEvidence.total && h("p", null, summary.coverage === "complete" ? "登记覆盖完整，此日无风险命中。" : "此日没有可定位的风险记录，覆盖未知。"),
            dayEvidence && (dayEvidence.unfinished_episodes || []).length > 0 && h("div", { className: "server-evidence-list" }, h("h4", null, "跨日仍未结束的风险"), h("small", null, "这些轮次不增加当日发生次数。"), dayEvidence.unfinished_episodes.map(function (episode) { return h("article", { key: episode.episode_id }, h("b", null, episode.identity.object_id + " · " + episode.risk_type), h("span", { className: "risk-level " + episode.severity }, label(episode.severity)), h("small", null, "首次异常 " + episode.first_adverse + " · 最后异常 " + episode.last_adverse)); })),
            h("div", { className: "server-evidence-list" }, (dayEvidence && dayEvidence.items || []).map(function (fact) { return h("article", { key: fact.fact_ref }, h("div", null, h("b", null, fact.risk_type), h("span", { className: "risk-level " + fact.severity }, label(fact.severity))), h("p", null, fact.object_id + " · " + fact.count + " 次 · " + label(fact.count_quality)), h("small", null, fact.first_seen + " – " + fact.last_seen), h("details", { className: "server-audit-details" }, h("summary", null, "可选：人工处理审计详情"), h("small", null, "事件处理记录：" + label(fact.processing_status) + "；不代表当前健康"), fact.provenance !== "registered_observation" && fact.processing_status !== "recovered" && h("div", { className: "button-row" }, fact.processing_status === "active" && h("button", { className: "text-button", onClick: function () { handleEvent(fact.risk_ref, "acknowledge"); } }, "确认处理记录"), h("button", { className: "text-button", onClick: function () { handleEvent(fact.risk_ref, "recover"); } }, "人工标记恢复")))); })), dayEvidence && h("p", null, "已加载 " + dayEvidence.items.length + " / " + dayEvidence.total + " 条"), dayEvidence && dayEvidence.next_cursor && h("button", { className: "secondary-button", disabled: busy, onClick: nextPage }, "加载下一页")),
          h("section", { className: "surface server-report-assistant" }, h("h3", null, "风险日报助手"), h("p", null, day + " · " + zone + " · Ling 3.0 Tiny 8B"), h("textarea", { "aria-label": "风险查询", value: text, placeholder: "例如：8月31日这个服务器有什么风险", onChange: function (e) { setText(e.target.value); setQueryResult(null); } }), h("div", { className: "button-row" }, h("button", { className: "secondary-button", disabled: busy || !text, onClick: ask }, "查询风险"), h("button", { className: "primary-button", disabled: busy || !day || queryResult && (queryResult.status !== "resolved" || queryResult.query.cluster !== selected.cluster || queryResult.query.node_id !== selected.node_id || queryResult.query.date !== day || queryResult.query.timezone !== zone), onClick: makeReport }, "生成 HTML 日报")), queryResult && h("p", null, queryResult.status === "resolved" ? "已锁定：" + queryResult.query.cluster + " / " + queryResult.query.node_id + " · " + queryResult.query.date + " · " + queryResult.query.timezone : queryResult.status === "needs_clarification" ? "需要澄清：" + queryResult.fields.join("、") : "暂不支持该查询；请指定服务器与单日风险。"),
            run && h("div", { className: "server-report-run" }, h("b", null, "报告状态：" + run.status), h("p", null, "报告范围：" + run.query.cluster + " / " + run.query.node_id + " · " + run.query.date + " · " + run.query.timezone), run.cancel_requested && run.status === "running" && h("p", null, "已请求取消，等待当前调用在超时内收束。"), run.error && h("p", { role: "alert" }, run.error.code), ["queued", "running"].includes(run.status) && h("button", { className: "secondary-button", onClick: cancelReport }, "取消报告"), run.artifact && h(React.Fragment, null, h("a", { className: "secondary-button", href: apiUrl(run.artifact.url), download: "node-risk-report.html" }, "下载 HTML"), h("iframe", { title: "离线风险日报预览", sandbox: "", src: apiUrl(run.artifact.url) + "?preview=1" }))))))));
  }

  function SemanticLibraryPage(props) {
    const items = props.catalog.items || [], selected = items.find(function (item) { return item.id === props.selectedId; }) || items[0];
    const [draft, setDraft] = useState(selected ? JSON.stringify(selected, null, 2) : "");
    const [sample, setSample] = useState("NVRM: Xid (0000:65:00): 79, GPU has fallen off the bus.");
    const [testResult, setTestResult] = useState(null);
    useEffect(function () { setDraft(selected ? JSON.stringify(selected, null, 2) : ""); const positive = selected && selected.test_samples && selected.test_samples.positive; if (positive && positive[0]) setSample(positive[0]); }, [selected && selected.id, selected && selected.version]);
    function parsed() { return JSON.parse(draft); }
    return h("section", { className: "semantic-library-page" },
      h("div", { className: "risk-page-hero" }, h("div", null, h("span", { className: "eyebrow" }, "EDITABLE RISK SEMANTICS"), h("h2", null, "风险语义库"), h("p", null, "结构模板保持稳定，语义规则负责识别 Xid、OOM、磁盘、Kubernetes 等风险含义。内置规则只读，可创建覆盖版本。")), h("button", { className: "secondary-button", onClick: props.onRefresh }, "热加载状态")),
      h("div", { className: "semantic-library-tabs" }, [["published", "Effective"], ["builtin", "Built-in"], ["user", "User Overrides"], ["draft", "Drafts"], ["disabled", "Disabled"]].map(function (entry) { const count = items.filter(function (item) { return entry[0] === "published" ? item.status === "published" : (entry[0] === "builtin" || entry[0] === "user" ? item.source === entry[0] : item.status === entry[0]); }).length; return h("span", { key: entry[0] }, h("b", null, count), entry[1]); })),
      h("div", { className: "semantic-library-layout" },
        h("div", { className: "surface semantic-risk-list" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "语义目录"), h("span", null, items.length + " 条规则"))), items.map(function (item) { return h("button", { key: item.id, className: "semantic-risk-item " + (selected && selected.id === item.id ? "active" : ""), onClick: function () { props.onSelect(item.id); } }, h("div", null, h("b", null, item.display_name), h("span", { className: "status-chip " + item.status }, item.status)), h("code", null, item.risk_type), h("small", null, item.source + " · v" + item.version + " · " + item.classification.default_severity)); })),
        h("div", { className: "surface semantic-risk-editor" }, !selected ? h("div", { className: "empty-state" }, "暂无风险语义") : h(React.Fragment, null,
          h("div", { className: "surface-head" }, h("div", null, h("b", null, selected.display_name), h("span", null, selected.id)), h("span", { className: "status-chip " + selected.status }, selected.source === "builtin" ? "系统默认 · 只读" : selected.status)),
          h("div", { className: "semantic-editor-grid" }, h("label", null, h("span", null, "规则 JSON · 字段、正则、分级与去重配置"), h("textarea", { value: draft, onChange: function (event) { setDraft(event.target.value); }, spellCheck: false })), h("div", { className: "semantic-test-card" }, h("h3", null, "正则测试台"), h("p", null, "测试只验证规则命中和字段提取，不调用 AI。"), h("textarea", { value: sample, onChange: function (event) { setSample(event.target.value); } }), h("button", { className: "secondary-button", onClick: function () { props.onTest({ rule: parsed(), positive_samples: [sample], negative_samples: [] }).then(setTestResult); } }, "测试样例"), testResult && h("pre", { className: "code-block" }, JSON.stringify(testResult, null, 2)), h("div", { className: "semantic-history" }, h("h3", null, "Version History"), (props.versions || []).map(function (version) { return h("span", { key: version.version }, "v" + version.version + " · " + version.changed_by); }), !(props.versions || []).length && h("small", null, "暂无历史版本")), h("div", { className: "semantic-history" }, h("h3", null, "Unclassified Candidates"), h("b", null, (props.unclassified || []).filter(function (item) { return item.status === "open"; }).length + " 条待补充")))),
          h("div", { className: "semantic-editor-actions" }, h("button", { className: "primary-button", onClick: function () { props.onSave(selected, parsed()); } }, selected.source === "builtin" ? "创建覆盖草稿" : "保存新版本"), selected.source !== "builtin" && selected.status === "draft" && h("button", { className: "secondary-button", onClick: function () { props.onPublish(selected); } }, "验证并发布"), h("span", null, "发布后新匹配立即使用；历史事件保留原语义版本。")))))
    );
  }

  function StreamingPage(props) {
    const data = props.data || {}, tasks = data.tasks || [], sources = data.sources || {}, templates = data.templates || [];
    const [working, setWorking] = useState("");
    async function resume(taskId) {
      setWorking(taskId);
      try { await props.onResume(taskId); }
      finally { setWorking(""); }
    }
    function statusText(task) {
      const value = task.status || "queued";
      return { queued: "等待处理", running: "处理中", failed: "处理失败", interrupted: "服务中断", completed: "已完成", conflict: "恢复冲突" }[value] || value;
    }
    function cursorText(cursor) {
      const partitions = cursor && cursor.partitions;
      if (partitions && typeof partitions === "object") return Object.keys(partitions).sort(function (a, b) { return Number(a) - Number(b); }).map(function (partition) { return partition + ":" + partitions[partition]; }).join(", ") || "—";
      return String((cursor && cursor.offset) || 0);
    }
    return h("section", { className: "streaming-page" },
      h("section", { className: "streaming-hero" }, h("div", null,
        h("span", { className: "eyebrow" }, "STREAMING & INCREMENTAL PIPELINE"),
        h("h2", null, "流式处理"),
        h("p", null, "文件任务在已提交 Checkpoint 后可恢复；未知模板只保存 Drain3 脱敏模板和聚合统计。")),
        h("button", { className: "secondary-button", onClick: props.onRefresh }, "刷新状态")),
      h("section", { className: "streaming-source-grid" },
        h("article", { className: "surface" }, h("span", { className: "eyebrow" }, "FILE SOURCE"), h("h3", null, "文件增量来源"), h("p", null, "按文件身份、字节 Offset 和锁定的 Drain3 配置恢复；文件被替换或配置变化时停止恢复。"), h("span", { className: "status-chip active" }, sources.file && sources.file.resume_supported ? "支持恢复" : "加载中")),
        h("article", { className: "surface kafka-source-card" }, h("span", { className: "eyebrow" }, "KAFKA SOURCE"), h("h3", null, "Kafka 消费接口"), h("p", null, "Kafka 默认关闭；启用内置适配器后按 Topic、Consumer Group 和分区 Offset 流式消费，每批最多 10,000 条，读取本批高水位后结束。"), h("span", { className: "status-chip " + (sources.kafka && sources.kafka.enabled ? "active" : "disabled") }, sources.kafka && sources.kafka.enabled ? "适配器已注册" : "默认关闭"), h("small", null, "本地依赖：" + (sources.kafka && typeof sources.kafka.dependency_ready === "boolean" ? (sources.kafka.dependency_ready ? "就绪" : "未就绪") : "未知") + " · 连接：未检查 · 活动批次：" + (sources.kafka && sources.kafka.active_tasks != null ? sources.kafka.active_tasks : "—")))),
      h("section", { className: "surface streaming-task-table" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "流水线任务时间线"), h("span", null, "恢复只从最后一次成功提交的 Checkpoint 开始")), h("span", null, tasks.length + " 条")),
        !tasks.length && h("div", { className: "empty-state compact" }, "暂无流式任务。上传超过 10MB 的日志后会自动创建任务。"),
        tasks.map(function (task) { const cursor = task.cursor && task.cursor.value || {}; return h("article", { key: task.task_id }, h("div", null, h("b", null, task.task_id), h("small", null, (task.source && task.source.kind || "file") + " · " + timeText(task.updated_at))), h("span", { className: "status-chip " + task.status }, statusText(task)), h("div", { className: "streaming-task-progress" }, h("span", null, "窗口 " + (task.windows_committed || 0)), h("span", null, "Offset " + cursorText(cursor))), h("div", { className: "streaming-task-actions" }, task.error && h("small", null, task.error), ["failed", "interrupted"].includes(task.status) && (task.kafka_batch ? h("small", null, "连续批次请通过受控 CLI 恢复") : h("button", { className: "secondary-button", disabled: working === task.task_id, onClick: function () { resume(task.task_id); } }, working === task.task_id ? "恢复中…" : "从 Checkpoint 恢复")))); })),
      h("section", { className: "surface unknown-template-table" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "未知模板队列"), h("span", null, "未命中风险语义或风险规则的脱敏模板，供人工进入治理流程")), h("span", null, templates.length + " 条")),
        !templates.length && h("div", { className: "empty-state compact" }, "当前没有待治理的未知模板"),
        templates.map(function (item) { return h("article", { key: item.task_id + ":" + item.template_hash + ":" + item.window_start }, h("div", null, h("b", null, item.component || "unknown"), h("small", null, item.template_hash + " · " + item.window_start)), h("code", null, item.template && item.template.template || "—"), h("span", null, item.occurrence_count + " 次"), h("span", { className: "status-chip " + item.status }, item.status)); })))
  }

  function BenchmarkCenterPage(props) {
    const data = props.data || {};
    const suites = data.suites || [], runs = data.runs || [], leaderboard = data.leaderboard || [], trends = data.trends || [];
    const completedRuns = runs.filter(function (run) { return run.status === "completed"; });
    const [tab, setTab] = useState("overview"), [suiteId, setSuiteId] = useState(""), [mode, setMode] = useState("fake");
    const [caseLimit, setCaseLimit] = useState(1), [prompt, setPrompt] = useState(""), [profile, setProfile] = useState("");
    const [budget, setBudget] = useState(4000), [confirmed, setConfirmed] = useState(false), [baseline, setBaseline] = useState(""), [candidate, setCandidate] = useState("");
    const [working, setWorking] = useState(false), [gateResult, setGateResult] = useState(null);
    useEffect(function () {
      if (!suiteId && suites[0]) { setSuiteId(suites[0].suite_id); setCaseLimit(Math.max(1, suites[0].case_count || 1)); }
      if (!baseline && completedRuns[1]) setBaseline(completedRuns[1].run_id);
      if (!candidate && completedRuns[0]) setCandidate(completedRuns[0].run_id);
      if (!prompt && props.prompts && props.prompts[0]) setPrompt(props.prompts[0].prompt_id);
      if (!profile && props.profiles && props.profiles[0]) setProfile(props.profiles[0].profile_id);
    }, [suites.length, completedRuns.length, props.prompts && props.prompts.length, props.profiles && props.profiles.length]);
    const tabs = [["overview", "质量总览"], ["prompts", "Prompt 对比"], ["models", "模型排行榜"], ["failures", "失败 Case"], ["trends", "质量趋势"], ["gates", "发布门禁"]];
    const latest = data.overview && data.overview.latest_metrics || {};
    const assets = data.overview && data.overview.source_assets || {};
    const selectedProfile = (props.profiles || []).find(function (item) { return item.profile_id === profile; }) || {};
    const failures = data.selectedRun && data.selectedRun.cases && data.selectedRun.cases.items ? data.selectedRun.cases.items.filter(function (item) { return !item.passed; }) : [];
    function percent(value) { return Math.round(Number(value || 0) * 100) + "%"; }
    function diagnostic() {
      const value = JSON.stringify({ page: "benchmark-center", api_base: currentApiBase(), failure: data.failure || null }, null, 2);
      if (navigator.clipboard) navigator.clipboard.writeText(value);
    }
    async function createRun() {
      const suite = suites.find(function (item) { return item.suite_id === suiteId; }) || {};
      const payload = { suite_id: suiteId, mode: mode, case_limit: Math.min(Number(caseLimit), Number(suite.case_count || caseLimit)), prompt_id: prompt || null, model_profile_id: profile || null, timeout_seconds: 120, retry_count: 1, budget_units: Number(budget), confirmed: mode !== "real" || confirmed, idempotency_key: "ui-" + Date.now() };
      setWorking(true);
      try { await props.onCreateRun(payload); }
      finally { setWorking(false); }
    }
    async function evaluateGate() {
      setWorking(true);
      try { setGateResult(await props.onEvaluateGate({ baseline_run_id: baseline, candidate_run_id: candidate, thresholds: { min_pass_rate: 0.8, min_schema_valid_rate: 0.95, min_template_reference_accuracy: 0.95, max_pass_rate_drop: 0.05, max_latency_increase_percent: 20 }, operator: "local-reviewer" })); }
      finally { setWorking(false); }
    }
    if (data.loading) return h("div", { className: "benchmark-page" }, h("div", { className: "benchmark-state" }, h("b", null, "正在加载评测资产"), h("span", null, "统一读取 Eval、Trace、模型 Profile 与 Drain3 质量数据…")));
    if (data.failure) return h("div", { className: "benchmark-page" }, h("div", { className: "benchmark-state error" }, h("b", null, "Benchmark 数据加载失败"), h("span", null, data.failure), h("div", null, h("button", { className: "secondary-button", onClick: props.onRefresh }, "重试"), h("button", { className: "text-button", onClick: diagnostic }, "复制诊断信息"))));
    return h("div", { className: "benchmark-page" },
      h("section", { className: "benchmark-hero" }, h("div", null, h("span", { className: "eyebrow" }, "EVAL & BENCHMARK CENTER"), h("h2", null, "评测与基准"), h("p", null, "统一比较 Prompt、模型与版本质量；门禁只输出人工决策依据，不自动修改生产资产。")), h("button", { className: "secondary-button", onClick: props.onRefresh }, "刷新数据")),
      h("nav", { className: "benchmark-tabs" }, tabs.map(function (item) { return h("button", { key: item[0], className: tab === item[0] ? "active" : "", onClick: function () { setTab(item[0]); } }, item[1]); })),
      h("section", { className: "surface benchmark-launcher" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "新建 Benchmark Run"), h("span", null, "Fake/历史回放默认安全；真实模型必须锁定预算并人工确认")), h("span", { className: "status-chip active" }, working ? "执行中" : "待创建")),
        h("div", { className: "benchmark-form" },
          h("label", null, h("span", null, "Suite"), h("select", { value: suiteId, onChange: function (event) { const value = event.target.value; const suite = suites.find(function (item) { return item.suite_id === value; }) || {}; setSuiteId(value); setCaseLimit(Math.max(1, suite.case_count || 1)); } }, suites.map(function (suite) { return h("option", { value: suite.suite_id, key: suite.suite_id }, suite.name + " · " + suite.case_count + " cases"); }))),
          h("label", null, h("span", null, "运行模式"), h("select", { value: mode, onChange: function (event) { setMode(event.target.value); setConfirmed(false); } }, h("option", { value: "fake" }, "Fake Model"), h("option", { value: "history" }, "历史 Trace 回放"), h("option", { value: "real" }, "真实模型矩阵"))),
          h("label", null, h("span", null, "Case 数"), h("input", { type: "number", min: 1, value: caseLimit, onChange: function (event) { setCaseLimit(event.target.value); } })),
          h("label", null, h("span", null, "Prompt"), h("select", { value: prompt, onChange: function (event) { setPrompt(event.target.value); } }, h("option", { value: "" }, "未锁定"), (props.prompts || []).map(function (item) { return h("option", { value: item.prompt_id, key: item.prompt_id }, item.prompt_id); }))),
          h("label", null, h("span", null, "模型 Profile"), h("select", { value: profile, onChange: function (event) { setProfile(event.target.value); } }, h("option", { value: "" }, "未锁定"), (props.profiles || []).map(function (item) { return h("option", { value: item.profile_id, key: item.profile_id }, item.display_name || item.profile_id); }))),
          h("label", null, h("span", null, "运行连接"), h("div", { className: "benchmark-connection-state " + (selectedProfile.connection_ready ? "ready" : "unavailable") }, selectedProfile.connection_ready ? ((selectedProfile.provider || "Provider") + " · " + (selectedProfile.connection_id || "连接可用")) : "连接不可用，不能启动真实模型评测")),
          h("label", null, h("span", null, "预算单位"), h("input", { type: "number", min: 1, value: budget, onChange: function (event) { setBudget(event.target.value); } })),
          mode === "real" && h("label", { className: "benchmark-confirm" }, h("input", { type: "checkbox", checked: confirmed, onChange: function (event) { setConfirmed(event.target.checked); } }), h("span", null, "真实模型运行会产生调用成本，必须人工确认")),
          h("button", { className: "primary-button", disabled: working || !suiteId || (mode === "real" && (!confirmed || !prompt || !profile || !selectedProfile.connection_ready)), onClick: createRun }, working ? "创建中…" : "创建评测"))),
      !runs.length && h("div", { className: "benchmark-state" }, h("b", null, "暂无评测运行"), h("span", null, "先使用 Fake Model 建立第一条可比较基线。")),
      tab === "overview" && h(React.Fragment, null,
        h("section", { className: "benchmark-metrics" }, [[percent(latest.pass_rate), "通过率"], [percent(latest.schema_valid_rate), "Schema 有效率"], [percent(latest.template_reference_accuracy), "模板引用准确率"], [String(latest.latency_p95_ms || 0) + " ms", "P95 延迟"], [String(data.overview && data.overview.completed_run_count || 0), "已完成 Run"]].map(function (item) { return h("div", { key: item[1] }, h("b", null, item[0]), h("span", null, item[1])); })),
        h("section", { className: "surface benchmark-source-assets" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "统一资产来源"), h("span", null, "只统计脱敏评测资产，不读取或展示原始日志"))), h("div", null, [["AI Trace", assets.ai_traces], ["模型 Profile", assets.model_profiles], ["Prompt", assets.prompt_templates], ["Drain3 评测", assets.drain_eval_runs], ["Drain3 模板", assets.drain_templates], ["Canonical Case", assets.canonical_eval_cases]].map(function (item) { return h("span", { key: item[0] }, h("b", null, String(item[1] || 0)), h("small", null, item[0])); }))),
        h("section", { className: "surface benchmark-run-table" }, h("div", { className: "surface-head" }, h("b", null, "最近运行"), h("span", null, runs.length + " 条")), runs.slice(0, 8).map(function (run) { return h("button", { key: run.run_id, onClick: function () { props.onSelectRun(run.run_id); } }, h("span", null, h("b", null, run.run_id), h("small", null, run.mode + " · " + timeText(run.created_at))), h("span", { className: "status-chip " + run.status }, run.status), h("span", null, percent(run.metrics && run.metrics.pass_rate), h("small", null, "通过率")), h("span", null, run.progress.completed + "/" + run.progress.total)); }))),
      tab === "prompts" && h("section", { className: "surface benchmark-card-grid" }, completedRuns.map(function (run) { return h("article", { key: run.run_id }, h("span", { className: "eyebrow" }, "PROMPT SNAPSHOT"), h("h3", null, run.snapshot.prompt_id || "未锁定 Prompt"), h("p", null, (run.snapshot.model_profile_id || "未锁定模型") + " · " + run.run_id), h("b", null, percent(run.metrics.pass_rate)), h("small", null, "通过率 · Schema " + percent(run.metrics.schema_valid_rate))); })),
      tab === "models" && h("section", { className: "surface benchmark-leaderboard" }, h("div", { className: "surface-head" }, h("b", null, "模型排行榜"), h("span", null, "固定 Dataset 与 Prompt 后比较")), leaderboard.map(function (item, index) { return h("div", { key: item.run_id }, h("b", null, "#" + (index + 1)), h("span", null, h("strong", null, item.model_profile_id), h("small", null, item.prompt_id || "未锁定 Prompt")), h("span", null, percent(item.pass_rate)), h("span", null, item.latency_p95_ms + " ms")); })),
      tab === "failures" && h("section", { className: "surface benchmark-failures" }, h("div", { className: "surface-head" }, h("b", null, "失败 Case"), h("select", { value: data.selectedRun && data.selectedRun.run && data.selectedRun.run.run_id || "", onChange: function (event) { props.onSelectRun(event.target.value); } }, runs.map(function (run) { return h("option", { key: run.run_id, value: run.run_id }, run.run_id); }))), !failures.length && h("div", { className: "empty-state compact" }, "当前 Run 没有失败 Case"), failures.map(function (item) { return h("article", { key: item.case_id }, h("div", null, h("b", null, item.case_id), h("span", { className: "status-chip failed" }, item.error_type || "failed")), h("p", null, (item.result.errors || []).join("；") || "未记录失败详情"), h("small", null, "Schema " + (item.schema_valid ? "通过" : "失败") + " · Template Ref " + (item.template_reference_ok ? "通过" : "失败"))); })),
      tab === "trends" && h("section", { className: "surface benchmark-trends" }, h("div", { className: "surface-head" }, h("b", null, "质量趋势"), h("span", null, trends.length + " 个数据点")), trends.map(function (item) { const value = Number(item.metrics.pass_rate || 0); return h("div", { key: item.run_id }, h("span", null, timeText(item.created_at)), h("i", null, h("em", { style: { width: Math.round(value * 100) + "%" } })), h("b", null, percent(value)), h("small", null, item.snapshot.model_profile_id || item.run_id)); })),
      tab === "gates" && h("section", { className: "surface benchmark-gate" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "发布门禁"), h("span", null, "比较基线和候选；结果不会自动发布任何生产资产"))), h("div", { className: "gate-form" }, h("label", null, "基线 Run", h("select", { value: baseline, onChange: function (event) { setBaseline(event.target.value); } }, completedRuns.map(function (run) { return h("option", { value: run.run_id, key: run.run_id }, run.run_id); }))), h("span", null, "→"), h("label", null, "候选 Run", h("select", { value: candidate, onChange: function (event) { setCandidate(event.target.value); } }, completedRuns.map(function (run) { return h("option", { value: run.run_id, key: run.run_id }, run.run_id); }))), h("button", { className: "primary-button", disabled: working || !baseline || !candidate, onClick: evaluateGate }, "执行门禁")), gateResult && h("div", { className: "gate-result " + gateResult.decision }, h("b", null, gateResult.decision), h("p", null, (gateResult.reasons || []).join("；")), h("code", null, JSON.stringify(gateResult.deltas)))));
  }

  function runtimeBytes(value) {
    const bytes = Number(value || 0);
    if (bytes < 1024) return bytes + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let amount = bytes;
    let index = -1;
    do { amount /= 1024; index += 1; } while (amount >= 1024 && index < units.length - 1);
    return amount.toFixed(amount >= 10 ? 1 : 2) + " " + units[index];
  }

  function RuntimeCenterPage(props) {
    const data = props.data || {};
    const identity = data.identity || {};
    const readiness = data.readiness || {};
    const storage = data.storage || {};
    const retention = data.retention || {};
    const effective = retention.effective || retention.configured || {};
    const tasks = data.tasks && data.tasks.items || [];
    const audits = data.audits && data.audits.items || [];
    const [working, setWorking] = useState("");
    const [taskSort, setTaskSort] = useState("updated");
    const [retentionDays, setRetentionDays] = useState(String(effective.completed_days || 30));
    useEffect(function () { setRetentionDays(String(effective.completed_days || 30)); }, [effective.completed_days]);
    async function preview() {
      setWorking("preview");
      try { await props.onPreview(); }
      finally { setWorking(""); }
    }
    async function execute() {
      if (!window.confirm("确认按当前 Retention 策略清理已过期的文件产物？此操作不会删除数据库记录或原始日志。")) return;
      setWorking("execute");
      try { await props.onExecute(); }
      finally { setWorking(""); }
    }
    async function savePolicy() {
      setWorking("policy");
      try {
        await props.onSavePolicy({
          expected_version: Number(retention.policy && retention.policy.version || 0),
          policy: {
            enabled: !!effective.enabled,
            completed_days: Number(retentionDays),
            trace_days: Number(effective.trace_days || 30),
            cache_days: Number(effective.cache_days || 14),
          },
        });
      } finally { setWorking(""); }
    }
    function copyDiagnostic() {
      const value = JSON.stringify({ page: "runtime", api_base: currentApiBase(), readiness: readiness.status || "unknown", quota: storage.level || "unknown", failure: data.failure || null, failure_code: data.failureCode || null }, null, 2);
      if (navigator.clipboard) navigator.clipboard.writeText(value);
    }
    if (data.loading) return h("div", { className: "runtime-page" }, h("div", { className: "runtime-state" }, h("b", null, "正在读取运行状态"), h("span", null, "正在汇总任务、存储、保留策略和审计记录…")));
    if (data.failure) return h("div", { className: "runtime-page" }, h("div", { className: "runtime-state error" }, h("b", null, data.failureCode === "runtime_identity_required" ? "缺少外部身份上下文" : "运行中心数据加载失败"), h("span", null, data.failure), h("div", null, h("button", { className: "secondary-button", onClick: props.onRefresh }, "重试"), h("button", { className: "text-button", onClick: copyDiagnostic }, "复制诊断信息"))));
    const taskStatus = tasks.filter(function (item) { return ["running", "queued", "pending"].includes(item.status); }).length;
    const sortedTasks = tasks.slice().sort(function (left, right) {
      if (taskSort === "status") return String(left.status).localeCompare(String(right.status)) || String(right.updated_at).localeCompare(String(left.updated_at));
      if (taskSort === "kind") return String(left.kind).localeCompare(String(right.kind)) || String(right.updated_at).localeCompare(String(left.updated_at));
      return String(right.updated_at).localeCompare(String(left.updated_at));
    });
    return h("div", { className: "runtime-page" },
      h("section", { className: "runtime-hero" },
        h("div", null, h("span", { className: "eyebrow" }, "PRODUCTION RUNTIME"), h("h2", null, "运行中心"), h("p", null, "查看任务、存储配额、Retention 执行和审计记录；身份由外部 PACAS / RBAC 代理传入。")),
        h("div", { className: "runtime-identity" }, h("span", { className: identity.authenticated ? "status-chip completed" : "status-chip" }, identity.authenticated ? "身份已识别" : "身份未启用"), h("b", null, identity.actor || "未提供主体"), h("small", null, identity.source === "loopback" ? "本机开发绕过" : (identity.roles || []).join(" · ") || "由外部身份边界管理"))),
      h("section", { className: "runtime-metrics" },
        [[readiness.ready ? "Ready" : "Not ready", "就绪状态", readiness.ready ? "ok" : "risk"], [String(tasks.length), "已登记任务", ""], [String(taskStatus), "运行 / 排队", taskStatus ? "warning" : ""], [runtimeBytes(storage.total_bytes), "存储用量", storage.level || ""], [String(audits.length), "审计记录", ""]].map(function (item) { return h("article", { key: item[1], className: item[2] || "" }, h("b", null, item[0]), h("span", null, item[1])); })),
      h("section", { className: "surface runtime-task-table" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "任务中心"), h("span", null, "跨特征识别、流式处理、评测和回放的统一只读视图")), h("div", { className: "runtime-toolbar" }, h("label", null, h("span", null, "任务排序"), h("select", { value: taskSort, onChange: function (event) { setTaskSort(event.target.value); } }, h("option", { value: "updated" }, "最近更新"), h("option", { value: "status" }, "状态"), h("option", { value: "kind" }, "类型"))), h("button", { className: "text-button", onClick: props.onRefresh }, "刷新"))),
        !tasks.length && h("div", { className: "empty-state compact" }, "当前没有已登记任务"),
        sortedTasks.slice(0, 12).map(function (task) { return h("article", { key: task.kind + task.task_id }, h("div", null, h("b", null, task.kind), h("small", null, task.task_id), h("small", null, "阶段：" + task.stage)), h("span", { className: "status-chip " + task.status }, task.status), h("span", null, task.progress == null ? "—" : Math.round(Number(task.progress) * 100) + "%"), h("small", null, (task.actions || []).join(" · ") || "仅查看"), h("small", null, timeText(task.updated_at))); })),
      h("section", { className: "runtime-grid" },
        h("article", { className: "surface runtime-retention" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "Retention / Rotation"), h("span", null, "仅清理受控文件产物；预览不删除文件")), h("span", { className: effective.enabled ? "status-chip completed" : "status-chip" }, effective.enabled ? "已启用" : "未启用")),
          h("div", { className: "runtime-retention-body" }, h("label", null, h("span", null, "已完成任务保留天数"), h("input", { type: "number", min: 1, max: 3650, value: retentionDays, onChange: function (event) { setRetentionDays(event.target.value); } })), h("p", null, "Trace " + (effective.trace_days || "—") + " 天 · Cache " + (effective.cache_days || "—") + " 天 · 策略版本 " + (retention.policy && retention.policy.version || 0)), h("div", { className: "runtime-actions" }, h("button", { className: "secondary-button", disabled: !!working, onClick: savePolicy }, working === "policy" ? "保存中…" : "保存策略"), h("button", { className: "secondary-button", disabled: !!working, onClick: preview }, working === "preview" ? "计算中…" : "预览清理"), h("button", { className: "danger-button", disabled: !!working || !effective.enabled, onClick: execute }, working === "execute" ? "清理中…" : "执行清理")))),
        h("article", { className: "surface runtime-storage" },
          h("div", { className: "surface-head" },
            h("div", null, h("b", null, "存储用量"), h("span", null, "状态文件与输出文件；不包含原始日志内容")),
            h("span", { className: "status-chip " + (storage.level || "") }, storage.level || "unknown")),
          h("div", { className: "runtime-storage-body" },
            h("b", null, runtimeBytes(storage.total_bytes)),
            h("div", { className: "runtime-capacity" }, h("i", { style: { width: Math.min(100, Math.round(Number(storage.total_bytes || 0) / Math.max(1, Number(storage.hard_limit_bytes || 1)) * 100)) + "%" } })),
            h("span", null, "预警 " + runtimeBytes(storage.soft_limit_bytes) + " · 硬限制 " + runtimeBytes(storage.hard_limit_bytes)),
            h("small", null, "state " + runtimeBytes(storage.state_bytes) + " / " + (storage.state_files || 0) + " 个文件；output " + runtimeBytes(storage.output_bytes) + " / " + (storage.output_files || 0) + " 个文件"))),
      ),
      h("section", { className: "surface runtime-audit-table" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "审计日志"), h("span", null, "只记录脱敏操作元数据，不记录 API Key、Token 或原始日志")), h("span", null, audits.length + " 条")), !audits.length && h("div", { className: "empty-state compact" }, "尚无运行中心审计记录"), audits.slice(0, 12).map(function (item) { return h("article", { key: item.audit_id }, h("div", null, h("b", null, item.action), h("small", null, item.resource_type + (item.resource_id ? " · " + item.resource_id : ""))), h("span", null, item.actor || "系统"), h("span", { className: "status-chip " + (item.outcome === "success" ? "completed" : "failed") }, item.outcome), h("small", null, "request_id: " + (item.request_id || "—")), h("small", null, timeText(item.created_at))); })));
  }

  function ReleaseReadinessPage(props) {
    const data = props.data || {}, latest = data.latest || null, history = data.history || [];
    const [targetVersion, setTargetVersion] = useState(function () { return latest && latest.target_version || "1.30.0"; });
    const [working, setWorking] = useState(false), [notice, setNotice] = useState("");
    useEffect(function () { if (latest && latest.target_version) setTargetVersion(latest.target_version); }, [latest && latest.validation_id]);
    function statusText(status) { return { passed: "可发布", warning: "需复核", blocked: "已阻断" }[status] || "尚未校验"; }
    function copyDiagnostic() {
      const value = JSON.stringify({ page: "release-readiness", api_base: currentApiBase(), target_version: latest && latest.target_version || targetVersion, status: latest && latest.status || "not_validated", summary: latest && latest.summary || {}, checks: (latest && latest.checks || []).map(function (item) { return { check_id: item.check_id, status: item.status, code: item.code }; }) }, null, 2);
      if (navigator.clipboard) navigator.clipboard.writeText(value);
      setNotice("诊断信息已复制；内容不包含原始日志、Prompt 正文或凭据。");
    }
    async function validate() {
      setWorking(true); setNotice("");
      try {
        const result = await props.onValidate(targetVersion);
        setNotice("发布校验完成：" + statusText(result.status) + "。");
      } catch (reason) {
        setNotice(reason.message || "发布校验失败，请检查外部身份和运行状态。");
      } finally { setWorking(false); }
    }
    if (data.loading) return h("div", { className: "release-readiness-page" }, h("div", { className: "release-readiness-state" }, h("b", null, "正在读取发布就绪状态"), h("span", null, "仅汇总本地配置、运行时和已保存评测元数据，不调用模型。")));
    if (data.failure) return h("div", { className: "release-readiness-page" }, h("div", { className: "release-readiness-state error" }, h("b", null, "发布就绪数据加载失败"), h("span", null, data.failure), h("div", null, h("button", { className: "secondary-button", onClick: props.onRefresh }, "重试"), h("button", { className: "text-button", onClick: copyDiagnostic }, "复制诊断信息"))));
    const checks = latest && latest.checks || [];
    const summary = latest && latest.summary || {};
    const historyItems = history.slice(0, 12).map(function (item) {
      return h("article", { key: item.validation_id },
        h("div", null, h("b", null, item.target_version), h("small", null, item.validation_id)),
        h("span", { className: "status-chip " + item.status }, statusText(item.status)),
        h("span", null, "通过 " + (item.summary && item.summary.passed || 0) + " · 复核 " + (item.summary && item.summary.warnings || 0) + " · 阻断 " + (item.summary && item.summary.blocked || 0)),
        h("time", null, timeText(item.created_at)));
    });
    return h("div", { className: "release-readiness-page" },
      h("section", { className: "release-readiness-hero" },
        h("div", null, h("span", { className: "eyebrow" }, "RELEASE READINESS CENTER"), h("h2", null, "发布就绪中心"), h("p", null, "在发布前执行确定性、只读校验：不调用大模型、不迁移数据库、不修改运行配置，也不读取或展示原始日志。")),
        h("div", { className: "release-readiness-actions" }, h("label", null, h("span", null, "目标版本"), h("input", { value: targetVersion, inputMode: "decimal", pattern: "\\d+\\.\\d+\\.\\d+", onChange: function (event) { setTargetVersion(event.target.value); } })), h("button", { className: "secondary-button", onClick: props.onRefresh, disabled: working }, "刷新"), h("button", { className: "primary-button", onClick: validate, disabled: working }, working ? "校验中…" : "执行发布校验"))),
      h("section", { className: "release-readiness-metrics" },
        [[statusText(latest && latest.status), "总体状态", latest && latest.status || ""], [String(summary.passed || 0), "通过检查", "passed"], [String(summary.warnings || 0), "待人工复核", "warning"], [String(summary.blocked || 0), "阻断项", "blocked"], [latest ? timeText(latest.created_at) : "—", "最近校验", ""]].map(function (item) { return h("article", { className: item[2], key: item[1] }, h("b", null, item[0]), h("span", null, item[1])); })),
      notice && h("p", { className: "release-readiness-notice" }, notice),
      h("section", { className: "surface release-check-list" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "发布检查"), h("span", null, "每次校验结果会作为脱敏运行记录保存，便于追溯。")), h("button", { className: "text-button", onClick: copyDiagnostic }, "复制诊断信息")),
        !latest && h("div", { className: "empty-state compact" }, "尚未执行发布校验。选择目标版本后开始，系统不会自动发布。"),
        checks.map(function (item) { return h("article", { key: item.check_id, className: "release-check " + item.status }, h("span", { className: "status-chip " + item.status }, statusText(item.status)), h("div", null, h("b", null, item.title), h("small", null, item.message)), h("code", null, item.code)); })),
      h("section", { className: "surface release-history" }, h("div", { className: "surface-head" }, h("div", null, h("b", null, "校验历史"), h("span", null, "重试使用幂等键，不会重复写入同一条校验。")), h("span", null, history.length + " 条")),
        !history.length && h("div", { className: "empty-state compact" }, "暂无历史校验记录"),
        historyItems),
    );
  }

  function multiSourceRuleDraft(rule) {
    return {
      display_name: String(rule.display_name || ""),
      enabled: !!rule.enabled,
      source_pairs: (rule.source_pairs || []).map(function (pair) { return [String(pair[0] || ""), String(pair[1] || "")]; }),
      max_gap_seconds: String(rule.max_gap_seconds == null ? 300 : rule.max_gap_seconds),
      min_risk_score: String(rule.min_risk_score == null ? 40 : rule.min_risk_score),
      min_count: String(rule.min_count == null ? 1 : rule.min_count),
      confidence: String(rule.confidence == null ? 0.9 : rule.confidence),
    };
  }

  function MultiSourceRuleEditor(props) {
    const rules = props.rules || [];
    const [selectedRuleId, setSelectedRuleId] = useState(function () { return rules[0] && rules[0].rule_id || ""; });
    const [draft, setDraft] = useState(function () { return rules[0] ? multiSourceRuleDraft(rules[0]) : null; });
    const [busy, setBusy] = useState(false), [notice, setNotice] = useState("");
    const selectedRule = rules.find(function (rule) { return rule.rule_id === selectedRuleId; }) || rules[0] || null;

    useEffect(function () {
      const next = rules.find(function (rule) { return rule.rule_id === selectedRuleId; }) || rules[0] || null;
      setSelectedRuleId(next ? next.rule_id : "");
      setDraft(next ? multiSourceRuleDraft(next) : null);
      setNotice("");
    }, [rules]);

    function selectRule(rule) {
      setSelectedRuleId(rule.rule_id);
      setDraft(multiSourceRuleDraft(rule));
      setNotice("");
    }
    function update(field, value) { setDraft(function (current) { return Object.assign({}, current, { [field]: value }); }); }
    function updatePair(index, position, value) {
      setDraft(function (current) {
        return Object.assign({}, current, { source_pairs: current.source_pairs.map(function (pair, pairIndex) {
          if (pairIndex !== index) return pair;
          return position === 0 ? [value, pair[1]] : [pair[0], value];
        }) });
      });
    }
    function addPair() { setDraft(function (current) { return Object.assign({}, current, { source_pairs: current.source_pairs.concat([["", ""]]) }); }); }
    function removePair(index) { setDraft(function (current) { return Object.assign({}, current, { source_pairs: current.source_pairs.filter(function (_, pairIndex) { return pairIndex !== index; }) }); }); }
    async function save(event) {
      event.preventDefault();
      if (!selectedRule || !draft) return;
      setBusy(true);
      setNotice("");
      try {
        await props.onSave(selectedRule, {
          display_name: draft.display_name,
          enabled: draft.enabled,
          source_pairs: draft.source_pairs,
          max_gap_seconds: Number(draft.max_gap_seconds),
          min_risk_score: Number(draft.min_risk_score),
          min_count: Number(draft.min_count),
          confidence: Number(draft.confidence),
          expected_version: selectedRule.version,
        });
        setNotice("规则已保存，新版本已生效。");
      } catch (reason) {
        setNotice(reason.message || "保存失败，请检查字段后重试。");
      } finally {
        setBusy(false);
      }
    }

    if (!selectedRule || !draft) return h("section", { className: "surface multi-source-rule-editor empty" }, h("div", { className: "empty-state compact" }, "当前没有可编辑的关联规则。"));
    return h("section", { className: "surface multi-source-rule-editor" },
      h("div", { className: "surface-head" }, h("div", null, h("b", null, "关联规则编辑"), h("span", null, "修改后仅影响后续的确定性关联")), h("span", null, rules.length + " 条")),
      h("div", { className: "multi-source-rule-editor-body" },
        h("aside", { className: "multi-source-rule-list", "aria-label": "关联规则列表" }, rules.map(function (rule) {
          return h("button", { type: "button", key: rule.rule_id, className: rule.rule_id === selectedRule.rule_id ? "active" : "", onClick: function () { selectRule(rule); } },
            h("b", null, rule.display_name), h("small", null, rule.rule_id + " · v" + rule.version), h("span", { className: rule.enabled ? "status-chip completed" : "status-chip disabled" }, rule.enabled ? "启用" : "停用"));
        })),
        h("form", { className: "multi-source-rule-form", onSubmit: save },
          h("div", { className: "multi-source-rule-meta" }, h("span", null, "规则 ID：", h("code", null, selectedRule.rule_id)), h("span", null, "当前版本：v" + selectedRule.version)),
          h("div", { className: "multi-source-form-grid" },
            h("label", null, h("span", null, "规则名称"), h("input", { value: draft.display_name, maxLength: 80, onChange: function (event) { update("display_name", event.target.value); } })),
            h("label", { className: "multi-source-enabled" }, h("span", null, "启用状态"), h("input", { type: "checkbox", checked: draft.enabled, onChange: function (event) { update("enabled", event.target.checked); } }), h("b", null, draft.enabled ? "已启用" : "已停用"))),
            h("label", null, h("span", null, "最大时间窗口（秒）"), h("input", { type: "number", min: 1, max: 86400, value: draft.max_gap_seconds, onChange: function (event) { update("max_gap_seconds", event.target.value); } })),
            h("label", null, h("span", null, "最低风险分（0–100）"), h("input", { type: "number", min: 0, max: 100, step: 0.1, value: draft.min_risk_score, onChange: function (event) { update("min_risk_score", event.target.value); } })),
            h("label", null, h("span", null, "最低出现次数"), h("input", { type: "number", min: 1, max: 1000000, value: draft.min_count, onChange: function (event) { update("min_count", event.target.value); } })),
            h("label", null, h("span", null, "关联置信度（0–1）"), h("input", { type: "number", min: 0, max: 1, step: 0.01, value: draft.confidence, onChange: function (event) { update("confidence", event.target.value); } }))),
          h("div", { className: "multi-source-pairs-head" }, h("div", null, h("b", null, "来源组合"), h("small", null, "仅允许配置的两类来源在同一实体、同一集群内关联")), h("button", { type: "button", className: "secondary-button", onClick: addPair }, "＋ 添加组合")),
          h("div", { className: "multi-source-pair-list" }, draft.source_pairs.map(function (pair, index) {
            return h("div", { className: "multi-source-pair", key: index },
              h("input", { value: pair[0], placeholder: "例如 kernel", "aria-label": "第 " + (index + 1) + " 组来源一", onChange: function (event) { updatePair(index, 0, event.target.value); } }),
              h("span", null, "↔"),
              h("input", { value: pair[1], placeholder: "例如 kubelet", "aria-label": "第 " + (index + 1) + " 组来源二", onChange: function (event) { updatePair(index, 1, event.target.value); } }),
              h("button", { type: "button", className: "text-button", disabled: draft.source_pairs.length === 1, onClick: function () { removePair(index); } }, "删除"));
          })),
          notice && h("p", { className: notice.indexOf("已保存") === 0 ? "multi-source-form-notice success" : "multi-source-form-notice error" }, notice),
          h("div", { className: "multi-source-form-actions" }, h("button", { type: "button", className: "secondary-button", disabled: busy, onClick: function () { setDraft(multiSourceRuleDraft(selectedRule)); setNotice(""); } }, "撤销编辑"), h("button", { type: "submit", className: "primary-button", disabled: busy }, busy ? "保存中…" : "保存规则"))));
  }

  function MultiSourcePage(props) {
    const data = props.data || {}, summary = data.summary || {}, entities = data.entities || [], rules = data.rules || [], timeline = data.timeline || [], correlations = data.correlations || [];
    const selected = data.selected || null;
    if (data.loading) return h("div", { className: "multi-source-state" }, h("b", null, "正在汇总跨来源证据"), h("span", null, "正在读取实体、时间线和关联规则…"));
    if (data.failure) return h("div", { className: "multi-source-state error" }, h("b", null, "多来源关联数据加载失败"), h("span", null, data.failure), h("button", { className: "secondary-button", onClick: props.onRefresh }, "重试"));
    return h("div", { className: "multi-source-page" },
      h("section", { className: "multi-source-hero" },
        h("div", null, h("span", { className: "eyebrow" }, "DETERMINISTIC CORRELATION"), h("h2", null, "多来源关联"), h("p", null, "按确定实体、显式层级和时间窗口关联日志特征；不进行模糊匹配，也不输出 RCA 结论。")),
        h("button", { className: "secondary-button", onClick: props.onRefresh }, "刷新")),
      h("section", { className: "multi-source-metrics" },
        h("article", null, h("b", null, summary.observation_count || 0), h("span", null, "脱敏观察")),
        h("article", null, h("b", null, summary.correlation_count || 0), h("span", null, "跨来源证据链")),
        h("article", null, h("b", null, entities.length), h("span", null, "可路由实体")),
        h("article", null, h("b", null, (summary.source_coverage || []).length), h("span", null, "来源覆盖"))),
      h("section", { className: "multi-source-layout" },
        h("article", { className: "surface multi-source-entities" },
          h("div", { className: "surface-head" }, h("div", null, h("b", null, "实体目录"), h("span", null, "同集群内的规范实体标识")), h("span", null, entities.length + " 个")),
          !entities.length && h("div", { className: "empty-state compact" }, "完成一次包含明确节点、Pod 或容器标识的分析后，这里会显示实体。"),
          entities.map(function (item) {
            const parts = String(item.entity_key).split("/"), cluster = parts.shift(), type = parts.shift(), entityId = parts.join("/");
            return h("button", { key: item.entity_key, className: "multi-source-entity " + (selected && selected.entity_key === item.entity_key ? "active" : ""), onClick: function () { props.onSelect({ entity_key: item.entity_key, cluster: cluster, entity_type: type, entity_id: entityId }); } },
              h("div", null, h("b", null, entityId), h("small", null, cluster + " · " + type)),
              h("span", null, item.observation_count + " 条"),
              h("small", null, (item.source_families || []).join(" · ") || "unknown"),
              h("em", null, Number(item.max_risk_score || 0).toFixed(1)));
          })),
        h("article", { className: "surface multi-source-timeline" },
          h("div", { className: "surface-head" }, h("div", null, h("b", null, "跨来源时间线"), h("span", null, selected ? selected.entity_key : "选择左侧实体查看证据")), h("span", null, timeline.length + " 条")),
          !selected && h("div", { className: "empty-state compact" }, "请选择一个实体。"),
          selected && !timeline.length && h("div", { className: "empty-state compact" }, "当前实体暂无可展示的脱敏模板观察。"),
          correlations.map(function (item) {
            return h("div", { className: "multi-source-correlation", key: item.correlation_id },
              h("div", null, h("b", null, "跨来源证据链"), h("small", null, item.rule_id + " · v" + item.rule_version)),
              h("span", null, (item.source_families || []).join(" ↔ ")),
              h("em", null, "置信度 " + Number(item.confidence || 0).toFixed(2)));
          }),
          timeline.map(function (item) {
            return h("div", { className: "multi-source-event", key: item.observation_id },
              h("i", { className: String(item.risk_level || "low") }),
              h("div", null, h("b", null, item.template), h("small", null, item.source_family + " · " + item.component + " · " + (item.severity || "UNKNOWN"))),
              h("span", null, item.count + " 次"),
              h("time", null, timeText(item.window_start)));
          }))),
      h(MultiSourceRuleEditor, { rules: rules, onSave: props.onRule }));
  }

  function packageBytes(value) {
    const bytes = Number(value || 0);
    if (!bytes) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    if (bytes < 1024 * 1024 * 1024) return (bytes / 1024 / 1024).toFixed(1) + " MB";
    return (bytes / 1024 / 1024 / 1024).toFixed(1) + " GB";
  }

  function packageStatusLabel(status) {
    return ({ uploaded: "待预览", validated: "可安装", installed: "已安装", rejected: "校验失败", retired: "已退休", disabled: "默认禁用", materialized: "已登记候选", failed: "处理失败" })[status] || status || "未知";
  }

  function KnowledgePackagesPage() {
    const [packages, setPackages] = useState([]), [selectedPackage, setSelectedPackage] = useState(null), [selectedVersion, setSelectedVersion] = useState(null);
    const [upload, setUpload] = useState(null), [preview, setPreview] = useState(null), [audit, setAudit] = useState([]);
    const [busy, setBusy] = useState(false), [notice, setNotice] = useState(""), [failure, setFailure] = useState("");
    async function refresh() {
      const values = await Promise.all([api.knowledgePackages(), api.knowledgePackageAudit()]);
      setPackages(values[0].items || []); setAudit(values[1].items || []);
    }
    useEffect(function () { refresh().catch(function (reason) { setFailure(reason.message); }); }, []);
    async function selectPackage(item) {
      setFailure("");
      try {
        const value = await api.knowledgePackage(item.package_id);
        setSelectedPackage(value);
        const versions = value.versions || [];
        if (versions.length) setSelectedVersion(versions[0]);
      } catch (reason) { setFailure(reason.message); }
    }
    async function selectVersion(packageId, version) {
      try { setSelectedVersion(await api.knowledgePackageVersion(packageId, version)); } catch (reason) { setFailure(reason.message); }
    }
    async function chooseFile(event) {
      const file = event.target.files && event.target.files[0];
      event.target.value = "";
      if (!file) return;
      setBusy(true); setFailure(""); setNotice(""); setPreview(null); setUpload(null);
      try {
        const record = await api.knowledgePackageUpload(file);
        const inspected = await api.knowledgePackageUploadStatus(record.upload_id);
        setUpload(inspected); setPreview(inspected.inspection || inspected.report || null);
        setNotice(inspected.status === "validated" ? "知识包已通过预览校验，可以安装。" : "知识包已上传，请查看校验结果。 ");
      } catch (reason) { setFailure(reason.message); }
      finally { setBusy(false); }
    }
    async function install() {
      if (!upload || !preview || !preview.package_sha256) return;
      if (!window.confirm("确认安装该知识包？安装只写入知识包注册表，资产仍保持默认禁用。")) return;
      setBusy(true); setFailure("");
      try {
        const result = await api.installKnowledgePackage(upload.upload_id, preview.package_sha256);
        setSelectedVersion(result); setNotice("知识包已安装，资产尚未进入生产配置。"); await refresh();
        const detail = await api.knowledgePackage(result.package_id); setSelectedPackage(detail);
      } catch (reason) { setFailure(reason.message); }
      finally { setBusy(false); }
    }
    async function materialize(asset) {
      if (!selectedVersion) return;
      setBusy(true); setFailure("");
      try {
        const result = await api.materializeKnowledgePackageAsset(selectedVersion.package_id, selectedVersion.version, asset.asset_id);
        setSelectedVersion(function (current) { return Object.assign({}, current, { assets: (current.assets || []).map(function (item) { return item.asset_id === result.asset_id ? result : item; }) }); });
        setNotice("已登记为候选资源，未自动发布到生产配置。"); await refresh();
      } catch (reason) { setFailure(reason.message); }
      finally { setBusy(false); }
    }
    async function retire() {
      if (!selectedVersion || !window.confirm("确认退休该版本？已登记的候选资源不会被自动删除。")) return;
      setBusy(true); setFailure("");
      try { const result = await api.retireKnowledgePackage(selectedVersion.package_id, selectedVersion.version); setSelectedVersion(result); setNotice("版本已退休。"); await refresh(); } catch (reason) { setFailure(reason.message); }
      finally { setBusy(false); }
    }
    const manifest = preview && preview.manifest || {};
    const previewAssets = manifest.assets || preview && preview.assets || [];
    const selectedAssets = selectedVersion && selectedVersion.assets || [];
    return h("section", { className: "knowledge-packages-page" },
      h("div", { className: "knowledge-packages-hero" },
        h("div", null, h("span", { className: "eyebrow" }, "KNOWLEDGE PACKAGE GOVERNANCE"), h("h2", null, "知识包中心"), h("p", null, "知识包上传、预览与安装：管理可审计的规则、Prompt、语义词典与评测数据。知识包只登记候选资源，不执行代码，也不会自动改写生产配置。")),
        h("div", { className: "knowledge-packages-hero-actions" }, h("label", { className: "primary-button" }, busy ? "处理中…" : "上传知识包", h("input", { type: "file", disabled: busy, onChange: chooseFile })), h("a", { className: "secondary-button", href: apiUrl("/api/knowledge-packages/example") }, "下载示例包"))),
      notice && h("p", { className: "knowledge-package-notice success" }, notice),
      failure && h("p", { className: "knowledge-package-notice error" }, failure),
      h("div", { className: "knowledge-package-safety" },
        h("article", null, h("b", null, "只读预览"), h("span", null, "安装前展示 SHA256、兼容范围、依赖和资产清单。")),
        h("article", null, h("b", null, "导入候选区 · 默认禁用"), h("span", null, "资产需人工登记为候选，不能绕过审批进入生产。")),
        h("article", null, h("b", null, "安全边界"), h("span", null, "拒绝脚本、插件、远程地址和原始日志字段。"))),
      h("div", { className: "knowledge-package-layout" },
        h("div", { className: "surface knowledge-package-catalog" },
          h("div", { className: "surface-head" }, h("b", null, "已登记知识包"), h("span", null, packages.length + " 个包")),
          packages.length ? packages.map(function (item) { return h("button", { className: "knowledge-package-card " + (selectedPackage && selectedPackage.package_id === item.package_id ? "active" : ""), key: item.package_id, onClick: function () { selectPackage(item); } }, h("div", null, h("b", null, item.name || item.package_id), h("small", null, item.package_id), h("span", null, item.version_count + " 个版本")), h("em", null, item.latest_updated_at ? timeText(item.latest_updated_at) : "—")); }) : h("div", { className: "empty-state" }, "尚未安装知识包")),
        h("div", { className: "knowledge-package-detail" },
          preview && h("div", { className: "surface knowledge-package-preview" },
            h("div", { className: "surface-head" }, h("b", null, "安装前确认"), h("span", { className: "status-chip " + (upload && upload.status === "validated" ? "approved" : "rejected") }, packageStatusLabel(upload && upload.status))),
            h("div", { className: "knowledge-package-summary" }, h("strong", null, manifest.name || "未命名知识包"), h("span", null, (manifest.package_id || "—") + " · " + (manifest.version || "—")), h("code", null, "SHA256 " + (preview.package_sha256 || "—"))),
            h("div", { className: "knowledge-package-meta" }, h("span", null, "压缩 " + packageBytes(preview.compressed_bytes)), h("span", null, "展开 " + packageBytes(preview.expanded_bytes)), h("span", null, "资产 " + previewAssets.length + " 个")),
            h("p", { className: "knowledge-package-compat " + (preview.compatibility && preview.compatibility.compatible ? "ok" : "bad") }, preview.compatibility ? (preview.compatibility.compatible ? "兼容当前平台 " : "不兼容当前平台 ") + preview.compatibility.current_version + " · " + preview.compatibility.min_version + " ≤ version < " + preview.compatibility.max_version_exclusive : "未完成兼容性校验"),
            preview.conflicts && preview.conflicts.length ? h("p", { className: "knowledge-package-compat bad" }, preview.conflicts.map(function (item) { return item.message; }).join("；")) : null,
            h("div", { className: "knowledge-package-asset-list" }, previewAssets.map(function (asset) { return h("div", { key: asset.asset_id }, h("b", null, asset.asset_id), h("span", null, asset.type + " · " + asset.path), h("code", null, shortHash(asset.sha256 || asset.asset_sha256))); })),
            h("button", { className: "primary-button", disabled: busy || !upload || upload.status !== "validated", onClick: install }, "确认安装")),
          selectedVersion ? h("div", { className: "surface knowledge-package-version" },
            h("div", { className: "surface-head" }, h("b", null, (selectedPackage && selectedPackage.name || selectedVersion.package_id) + " · v" + selectedVersion.version), h("span", { className: "status-chip " + (selectedVersion.status === "installed" ? "approved" : "disabled") }, packageStatusLabel(selectedVersion.status))),
            h("p", { className: "knowledge-package-description" }, "版本状态、资产登记和审计轨迹均由数据库保存；原始包文件只保留为受控 Artifact。"),
            h("div", { className: "knowledge-package-asset-list installed" }, selectedAssets.map(function (asset) { return h("div", { key: asset.asset_id }, h("div", null, h("b", null, asset.asset_id), h("span", null, asset.asset_type + " · " + asset.asset_path)), h("span", { className: "status-chip " + (asset.status === "materialized" ? "approved" : asset.status === "failed" ? "failed" : "disabled") }, packageStatusLabel(asset.status)), h("button", { className: "secondary-button", disabled: busy || asset.status !== "disabled", onClick: function () { materialize(asset); } }, asset.status === "materialized" ? "已登记" : "登记候选")); })),
            h("div", { className: "knowledge-package-version-actions" }, h("button", { className: "secondary-button", disabled: busy || selectedVersion.status !== "installed", onClick: retire }, "退休版本"))) : h("div", { className: "surface empty-state knowledge-package-empty" }, "选择左侧知识包查看版本和资产"))),
      h("div", { className: "surface knowledge-package-audit" }, h("div", { className: "surface-head" }, h("b", null, "最近审计事件"), h("span", null, "只显示操作元数据")), audit.length ? audit.slice(0, 8).map(function (item) { return h("div", { className: "knowledge-package-audit-row", key: item.audit_id }, h("span", null, timeText(item.created_at)), h("b", null, item.action), h("span", null, item.package_id + (item.asset_id ? " · " + item.asset_id : "")), h("em", null, item.outcome)); }) : h("div", { className: "empty-state" }, "暂无知识包审计事件")));
  }

  function EntityAnalysisPanel(props) {
    const [view, setView] = useState(null), [error, setError] = useState("");
    useEffect(function () { let active = true; setView(null); setError(""); if (props.jobId && props.entityId) api.entityAnalysis(props.jobId, props.entityId, props.runId, props.entityKey).then(function (value) { if (active) setView(value); }).catch(function (reason) { if (active) setError(reason.message); }); return function () { active = false; }; }, [props.jobId, props.entityId, props.runId, props.entityKey]);
    if (!props.jobId || !props.entityId) return null;
    const labels = { not_analyzed: "AI 未分析", running: "AI 分析中", analysis_failed: "AI 分析失败", partial: "AI 分析未完成", analysis_available_pending_review: "已分析，待人工核查" };
    return h("section", { className: "surface", "aria-label": "真实问题与AI分析" }, h("h3", null, "真实日志事实"), h("p", null, "事实独立于AI分析保存；日志次数不等于对象数。"), error && h("p", { role: "alert" }, error), !view && !error && h("p", { role: "status" }, "正在读取已有事实…"), view && h(React.Fragment, null,
      h("p", { role: "status" }, labels[view.ai_state] || view.ai_state), h("p", null, [view.facts.entity.cluster, view.facts.entity.type, view.facts.entity.id].filter(Boolean).join(" / ") + " · " + (view.facts.window.start || "未知时间") + " 至 " + (view.facts.window.end || "未知时间")),
      view.entity_key && h("details", null, h("summary", null, "实体键"), h("code", null, view.entity_key)),
      view.observed_problems.map(function (problem) { return h("article", { key: problem.fact_ref }, h("b", null, "日志出现次数 " + problem.log_occurrence_count + " · 可证实对象数 " + (problem.proven_object_count === "unknown" ? "未知" : problem.proven_object_count + "（仅已见标识）")), h("pre", { style: { whiteSpace: "pre-wrap", wordBreak: "break-word" } }, problem.description), h("small", null, "模板 " + problem.fact_ref)); }),
      h("h4", null, "AI 待核查解释"), view.opinions.map(function (opinion) { return h("div", { key: opinion.role_id }, h("b", null, opinion.role_id + " · " + (labels[opinion.state] || opinion.state)), opinion.error_code && h("p", null, "失败原因：" + opinion.error_code), opinion.opinion && (opinion.opinion.analyses || []).map(function (block, index) { return h("section", { key: index }, h("p", null, "待核查（" + block.status + "） · " + block.text), h("p", null, "依据：" + block.fact_refs.join("、")), h("p", null, "缺失证据：" + block.missing_evidence.join("、")), h("p", null, "人工核查：" + block.manual_checks.join("、"))); })); })));
  }

  function AgentRunsPage(props) {
    const runs = props.data.items || [], selected = props.data.selected;
    const toolNames = ["get_sanitized_evidence", "find_approved_rules", "inspect_knowledge_assets", "evaluate_candidate", "register_feature_candidate"];
    const query = new URLSearchParams(window.location.search);
    const [draft, setDraft] = useState({ source_job_id: query.get("source_job_id") || "", entity_id: query.get("entity_id") || "", entity_key: query.get("entity_key") || "", model_profile_id: "", prompt_id: "agent_plan_v1", max_steps: 6, max_tool_calls: 10, timeout_seconds: 120, allowed_tools: toolNames });
    const [showCreate, setShowCreate] = useState(false), [creating, setCreating] = useState(false);
    function field(name, value) { setDraft(function (current) { return Object.assign({}, current, { [name]: value }); }); }
    async function create() { setCreating(true); try { await props.onCreate(Object.assign({}, draft, { entity_key: draft.entity_key || undefined })); setShowCreate(false); } finally { setCreating(false); } }
    function actionsFor(status) {
      const items = [];
      if (["queued", "planning", "running"].includes(status)) items.push("pause");
      if (status === "paused") items.push("resume");
      if (["queued", "planning", "running", "paused", "awaiting_human"].includes(status)) items.push("cancel");
      if (["failed", "cancelled"].includes(status)) items.push("retry");
      items.push("replay");
      return items;
    }
    return h("section", { className: "agent-runs-page" },
      h("div", { className: "agent-runs-hero" }, h("div", null, h("span", { className: "eyebrow" }, "GOVERNED AGENT RUNTIME"), h("h2", null, "Agent 运行"), h("p", null, "受限规划、白名单工具、预算与人工闸门。Agent 只能生成待审批候选，不能自动批准、导出或执行 RCA。")), h("div", { className: "agent-runs-hero-actions" }, h("button", { className: "secondary-button", onClick: props.onRefresh }, "刷新"), h("button", { className: "primary-button", onClick: function () { setShowCreate(!showCreate); } }, showCreate ? "收起创建" : "新建 Run"))),
      showCreate && h("section", { className: "surface agent-run-create" }, h("div", { className: "section-title" }, h("h3", null, "创建受控 Run"), h("span", null, "配置将锁定为运行快照")), h("div", { className: "agent-run-create-grid" },
        h("label", null, "来源任务", h("input", { value: draft.source_job_id, onChange: function (event) { field("source_job_id", event.target.value); } })),
        h("label", null, "风险实体", h("input", { value: draft.entity_id, onChange: function (event) { field("entity_id", event.target.value); } })),
        h("label", null, "实体键（同名时必填）", h("input", { value: draft.entity_key, onChange: function (event) { field("entity_key", event.target.value); } })),
        h("label", null, "模型 Profile", h("select", { value: draft.model_profile_id, onChange: function (event) { field("model_profile_id", event.target.value); } }, h("option", { value: "" }, "请选择"), (props.profiles || []).map(function (profile) { return h("option", { key: profile.profile_id, value: profile.profile_id }, (profile.display_name || profile.profile_id) + " · " + profile.provider); }))),
        h("label", null, "规划 Prompt", h("select", { value: draft.prompt_id, onChange: function (event) { field("prompt_id", event.target.value); } }, (props.prompts || []).map(function (prompt) { return h("option", { key: prompt.prompt_id, value: prompt.prompt_id }, prompt.display_name || prompt.prompt_id); }))),
        h("label", null, "最大步骤", h("input", { type: "number", min: 1, max: 20, value: draft.max_steps, onChange: function (event) { field("max_steps", Number(event.target.value)); } })),
        h("label", null, "工具预算", h("input", { type: "number", min: 1, max: 100, value: draft.max_tool_calls, onChange: function (event) { field("max_tool_calls", Number(event.target.value)); } })),
        h("label", null, "超时秒数", h("input", { type: "number", min: 1, max: 3600, value: draft.timeout_seconds, onChange: function (event) { field("timeout_seconds", Number(event.target.value)); } })),
        h("fieldset", { className: "agent-run-tools" }, h("legend", null, "允许工具"), toolNames.map(function (tool) { return h("label", { key: tool }, h("input", { type: "checkbox", checked: draft.allowed_tools.includes(tool), onChange: function (event) { field("allowed_tools", event.target.checked ? draft.allowed_tools.concat([tool]) : draft.allowed_tools.filter(function (item) { return item !== tool; })); } }), tool); }))),
        h("div", { className: "agent-run-create-note" }, h("b", null, "运行边界"), h("span", null, "模型计划 → 确定性工具 → 质量门禁 → 人工 Gate；不展示思考过程，不自动批准。")),
        h("button", { className: "primary-button", disabled: creating || !draft.source_job_id || !draft.entity_id || !draft.model_profile_id, onClick: create }, creating ? "创建中…" : "创建并执行")),
      h(EntityAnalysisPanel, { jobId: query.get("source_job_id") || (selected && selected.source_job_id),
        entityId: query.get("entity_id") || (selected && selected.entity_id),
        entityKey: query.get("source_job_id") ? query.get("entity_key") : (selected && (selected.locked_snapshot || {}).evidence_summary || {}).entity_key,
        runId: query.get("source_job_id") ? null : (selected && selected.run_id) }),
      props.data.failure && h("p", { className: "agent-runs-notice error" }, props.data.failure),
      h("div", { className: "agent-runs-metrics" },
        h("article", null, h("b", null, runs.length), h("span", null, "Run 总数")),
        h("article", null, h("b", null, runs.filter(function (run) { return ["queued", "planning", "running"].includes(run.status); }).length), h("span", null, "运行中")),
        h("article", null, h("b", null, runs.filter(function (run) { return run.status === "paused"; }).length), h("span", null, "已暂停")),
        h("article", null, h("b", null, runs.filter(function (run) { return run.status === "awaiting_human"; }).length), h("span", null, "等待人工审批")),
        h("article", null, h("b", null, runs.filter(function (run) { return run.status === "failed"; }).length), h("span", null, "失败")),
        h("article", null, h("b", null, runs.reduce(function (sum, run) { return sum + Number(run.used_tool_calls || 0); }, 0)), h("span", null, "工具调用"))),
      h("div", { className: "agent-runs-layout" },
        h("section", { className: "surface agent-run-list" }, h("div", { className: "section-title" }, h("h3", null, "运行记录"), h("span", null, runs.length + " 个")), runs.length ? runs.map(function (run) {
          const completed = (run.steps || []).filter(function (step) { return step.status === "completed"; }).length;
          return h("button", { key: run.run_id, className: "agent-run-row " + (selected && selected.run_id === run.run_id ? "active" : ""), onClick: function () { props.onSelect(run.run_id); } }, h("div", null, h("b", null, run.entity_id || "—"), h("small", null, shortHash(run.run_id) + " · " + (run.model_profile_id || "—") + " · " + (run.actor || "—") + " · " + timeText(run.created_at))), h("span", { className: "status-chip " + run.status }, run.status), h("em", null, completed + "/" + ((run.steps || []).length || run.max_steps) + " · " + (run.used_tool_calls || 0) + "/" + (run.max_tool_calls || 0)));
        }) : h("div", { className: "empty-state" }, "尚无 Agent Run")),
        h("section", { className: "surface agent-run-detail" }, selected ? h(React.Fragment, null,
          h("div", { className: "section-title" }, h("h3", null, "Run 详情"), h("span", { className: "status-chip " + selected.status }, selected.status)),
          h("div", { className: "agent-run-summary" }, h("div", null, h("span", null, "实体"), h("b", null, selected.entity_type + " / " + selected.entity_id)), h("div", null, h("span", null, "步骤预算"), h("b", null, (selected.steps || []).length + " / " + selected.max_steps)), h("div", null, h("span", null, "工具预算"), h("b", null, selected.used_tool_calls + " / " + selected.max_tool_calls)), h("div", null, h("span", null, "Prompt"), h("b", null, selected.prompt_id))),
          h("div", { className: "agent-run-actions" }, actionsFor(selected.status).map(function (action) { return h("button", { key: action, className: action === "cancel" ? "danger-button" : "secondary-button", onClick: function () { props.onAction(selected.run_id, action); } }, { pause: "暂停", resume: "继续", cancel: "取消", retry: "重试", replay: "只读回放" }[action]); }), selected.status === "awaiting_human" && h("button", { className: "primary-button", onClick: props.onReview }, "进入人工审批")),
          selected.error_code && h("div", { className: "agent-run-failure" }, h("b", null, "运行失败 · " + selected.error_code), h("span", null, selected.error_summary || "请查看审计事件并按原快照重试")),
          h("h4", null, "模型计划与确定性工具"), h("div", { className: "agent-step-list" }, (selected.steps || []).map(function (step) { const kind = step.tool_name === "evaluate_candidate" ? "质量门禁" : step.tool_name === "register_feature_candidate" ? "人工 Gate" : "确定性工具"; return h("article", { key: step.step_id }, h("i", { className: step.status }), h("div", null, h("b", null, step.tool_name), h("small", null, kind + " · " + step.step_id)), h("span", null, step.status)); })),
          h("h4", null, "ToolCall"), h("div", { className: "agent-tool-list" }, (selected.tool_calls || []).length ? selected.tool_calls.map(function (call) { return h("article", { key: call.tool_call_id }, h("div", null, h("b", null, call.tool_name), h("small", null, "成本 " + call.cost_units + " · " + (call.latency_ms || 0) + "ms")), h("span", { className: "status-chip " + call.status }, call.status)); }) : h("div", { className: "empty-state compact" }, "暂无工具调用")),
          h("h4", null, "Artifact"), h("div", { className: "agent-artifact-list" }, (selected.artifacts || []).length ? selected.artifacts.map(function (artifact) { return h("article", { key: artifact.artifact_id }, h("b", null, artifact.artifact_type), h("span", null, artifact.step_id || "Run 级产物"), artifact.payload && artifact.payload.candidate_id && h("em", null, "Candidate " + shortHash(artifact.payload.candidate_id))); }) : h("div", { className: "empty-state compact" }, "暂无受控产物")),
          h("h4", null, "审计事件"), h("div", { className: "agent-event-list" }, (selected.events || []).slice().reverse().map(function (event) { return h("article", { key: event.event_id }, h("b", null, event.type), h("time", null, timeText(event.created_at))); }))
        ) : h("div", { className: "empty-state" }, "选择一条 Run 查看只读计划、步骤、工具调用与审计事件")))
    );
  }

  function AgentWorkflowsPage(props) {
    const workflows = props.data.workflows || [], runs = props.data.runs || [], selected = props.data.selected;
    const roles = [
      { role_id: "evidence_specialist", name: "证据专家", kind: "确定性工具", description: "读取聚合脱敏 Evidence" },
      { role_id: "rule_specialist", name: "规则专家", kind: "确定性工具", description: "查询批准规则与知识资产" },
      { role_id: "feature_specialist", name: "特征专家", kind: "模型推断", description: "校验并登记待审批资产" },
    ];
    const defaultNodes = [{ node_id: "evidence", role_id: "evidence_specialist", depends_on: [] }, { node_id: "rules", role_id: "rule_specialist", depends_on: [] }, { node_id: "feature", role_id: "feature_specialist", depends_on: ["evidence", "rules"] }];
    const [definition, setDefinition] = useState({ name: "节点风险特征协作", description: "固定角色并行收集证据后生成待审批候选", nodes: defaultNodes, max_concurrency: 2, max_tool_calls: 20, timeout_seconds: 300, max_attempts: 2 });
    const [runDraft, setRunDraft] = useState({ workflow_id: "", source_job_id: "", entity_id: "", entity_key: "", model_profile_id: "", prompt_id: "agent_plan_v1" });
    function createWorkflow() { return props.onCreateWorkflow({ schema_version: "1.0", name: definition.name, description: definition.description, nodes: definition.nodes, budget: { max_nodes: definition.nodes.length, max_concurrency: definition.max_concurrency, max_tool_calls: definition.max_tool_calls, timeout_seconds: definition.timeout_seconds }, retry_policy: { max_attempts: definition.max_attempts } }); }
    function createRun() { return props.onCreateRun(runDraft.workflow_id, Object.assign({}, runDraft, { entity_key: runDraft.entity_key || undefined })); }
    function nodeId(roleId) { return { evidence_specialist: "evidence", rule_specialist: "rules", feature_specialist: "feature" }[roleId]; }
    function toggleRole(roleId) { const id = nodeId(roleId), exists = definition.nodes.some(function (node) { return node.node_id === id; }); let nodes = exists ? definition.nodes.filter(function (node) { return node.node_id !== id; }).map(function (node) { return Object.assign({}, node, { depends_on: node.depends_on.filter(function (dependency) { return dependency !== id; }) }); }) : definition.nodes.concat([{ node_id: id, role_id: roleId, depends_on: [] }]); setDefinition(Object.assign({}, definition, { nodes: nodes })); }
    function toggleDependency(targetId, dependencyId) { const nodes = definition.nodes.map(function (node) { if (node.node_id !== targetId) return node; const exists = node.depends_on.includes(dependencyId); return Object.assign({}, node, { depends_on: exists ? node.depends_on.filter(function (item) { return item !== dependencyId; }) : node.depends_on.concat([dependencyId]) }); }); setDefinition(Object.assign({}, definition, { nodes: nodes })); }
    function actionLabel(action) { return { pause: "暂停", resume: "继续", cancel: "取消", retry: "重试", replay: "只读回放" }[action]; }
    function actions(status) { const value = []; if (["queued", "running"].includes(status)) value.push("pause"); if (status === "paused") value.push("resume"); if (["queued", "running", "paused", "failed", "awaiting_human"].includes(status)) value.push("cancel"); if (["failed", "cancelled"].includes(status)) value.push("retry"); value.push("replay"); return value; }
    function statusLabel(run) {
      if (run.status === "completed") return "已完成";
      if (run.status === "awaiting_human") return run.pending_candidate_count > 0 ? "等待人工" : "审批状态未知";
      return run.status;
    }
    return h("section", { className: "agent-workflows-page" },
      h("div", { className: "agent-runs-hero" }, h("div", null, h("span", { className: "eyebrow" }, "CONTROLLED ROLE DAG"), h("h2", null, "工作流编排"), h("p", null, "固定角色、显式依赖、并行调度与人工 Gate。不能动态创建 Agent、修改运行中 DAG 或绕过审批。")), h("button", { className: "secondary-button", onClick: props.onRefresh }, "刷新")),
      h("div", { className: "workflow-legend" }, h("span", null, "模型推断"), h("span", null, "确定性工具"), h("span", null, "人工 Gate"), h("span", null, "待审批资产")),
      h("div", { className: "workflow-grid" },
        h("section", { className: "surface workflow-designer" }, h("div", { className: "section-title" }, h("h3", null, "Workflow Designer"), h("span", null, "固定角色")),
          h("label", null, "名称", h("input", { value: definition.name, onChange: function (event) { setDefinition(Object.assign({}, definition, { name: event.target.value })); } })),
          h("div", { className: "workflow-role-cards" }, roles.map(function (role) { const node = definition.nodes.find(function (item) { return item.role_id === role.role_id; }), candidates = definition.nodes.filter(function (item) { return node && item.node_id !== node.node_id; }); return h("article", { key: role.role_id, className: "workflow-role-card " + (node ? "enabled" : "disabled") }, h("label", { className: "workflow-role-toggle" }, h("input", { type: "checkbox", checked: Boolean(node), onChange: function () { toggleRole(role.role_id); } }), h("b", null, role.name)), h("span", null, role.kind), h("p", null, role.description), node && h("div", { className: "workflow-dependencies" }, h("small", null, "依赖节点"), candidates.length ? candidates.map(function (candidate) { return h("label", { key: candidate.node_id }, h("input", { type: "checkbox", checked: node.depends_on.includes(candidate.node_id), onChange: function () { toggleDependency(node.node_id, candidate.node_id); } }), candidate.node_id); }) : h("em", null, "无可选依赖"))); })),
          h("div", { className: "workflow-budget-fields" }, h("label", null, "并发上限", h("input", { type: "number", value: definition.max_concurrency, onChange: function (event) { setDefinition(Object.assign({}, definition, { max_concurrency: Number(event.target.value) })); } })), h("label", null, "ToolCall 预算", h("input", { type: "number", value: definition.max_tool_calls, onChange: function (event) { setDefinition(Object.assign({}, definition, { max_tool_calls: Number(event.target.value) })); } })), h("label", null, "重试次数", h("input", { type: "number", value: definition.max_attempts, onChange: function (event) { setDefinition(Object.assign({}, definition, { max_attempts: Number(event.target.value) })); } }))),
          h("button", { className: "primary-button", disabled: !definition.nodes.length, onClick: createWorkflow }, "保存工作流")),
        h("section", { className: "surface workflow-run-create" }, h("div", { className: "section-title" }, h("h3", null, "启动工作流"), h("span", null, workflows.length + " 个定义")),
          h("label", null, "工作流", h("select", { value: runDraft.workflow_id, onChange: function (event) { setRunDraft(Object.assign({}, runDraft, { workflow_id: event.target.value })); } }, h("option", { value: "" }, "请选择"), workflows.map(function (workflow) { return h("option", { key: workflow.workflow_id, value: workflow.workflow_id }, workflow.name); }))),
          [["source_job_id", "来源任务"], ["entity_id", "风险实体"], ["entity_key", "实体键（同名时必填）"]].map(function (field) { return h("label", { key: field[0] }, field[1], h("input", { value: runDraft[field[0]], onChange: function (event) { setRunDraft(Object.assign({}, runDraft, { [field[0]]: event.target.value })); } })); }),
          h("label", null, "模型 Profile", h("select", { value: runDraft.model_profile_id, onChange: function (event) { setRunDraft(Object.assign({}, runDraft, { model_profile_id: event.target.value })); } }, h("option", { value: "" }, "请选择"), (props.profiles || []).map(function (profile) { return h("option", { key: profile.profile_id, value: profile.profile_id }, profile.display_name || profile.profile_id); }))),
          h("button", { className: "primary-button", disabled: !runDraft.workflow_id || !runDraft.source_job_id || !runDraft.entity_id || !runDraft.model_profile_id, onClick: createRun }, "创建并调度"))),
      h("div", { className: "agent-runs-layout workflow-runs-layout" },
        h("section", { className: "surface agent-run-list" }, h("div", { className: "section-title" }, h("h3", null, "运行记录"), h("span", null, runs.length + " 个")), runs.map(function (run) { return h("button", { key: run.workflow_run_id, className: "agent-run-row " + (selected && selected.workflow_run_id === run.workflow_run_id ? "active" : ""), onClick: function () { props.onSelect(run.workflow_run_id); } }, h("div", null, h("b", null, run.entity_id), h("small", null, shortHash(run.workflow_run_id) + " · " + timeText(run.created_at))), h("span", { className: "status-chip " + run.status }, statusLabel(run)), h("em", null, run.used_tool_calls + "/" + run.max_tool_calls)); })),
        h("section", { className: "surface agent-run-detail workflow-run-detail" }, selected ? h(React.Fragment, null,
          h("div", { className: "section-title" }, h("h3", null, "DAG 运行图"), h("span", { className: "status-chip " + selected.status }, statusLabel(selected))),
          h("div", { className: "workflow-run-actions" }, actions(selected.status).map(function (action) { return h("button", { key: action, className: action === "cancel" ? "danger-button" : "secondary-button", onClick: function () { props.onAction(selected.workflow_run_id, action); } }, actionLabel(action)); }), selected.status === "awaiting_human" && selected.pending_candidate_count > 0 && h("button", { className: "primary-button", onClick: props.onReview }, "去人工审批")),
          h("div", { className: "workflow-dag" }, (selected.nodes || []).map(function (node) { const role = roles.find(function (item) { return item.role_id === node.role_id; }) || {}; return h("article", { key: node.node_id, className: "workflow-node " + node.status }, h("span", { className: "dependency-line" }, node.dependencies.length ? node.dependencies.join(" + ") + " →" : "起点"), h("b", null, role.name || node.role_id), h("small", null, node.node_id + " · attempt " + node.attempt), h("em", null, node.status), node.status === "failed" && h("button", { className: "text-button", onClick: function () { props.onRetryNode(selected.workflow_run_id, node.node_id); } }, "重试节点")); })),
          selected.error_code && h("div", { className: "agent-run-failure" }, h("b", null, selected.error_code), h("span", null, selected.error_summary)),
          h("h4", null, "Artifact 与 Gate"),
          selected.pending_candidate_count === 0 && h("p", null, "无待审批候选"),
          h("div", { className: "agent-artifact-list workflow-artifacts" }, (selected.artifacts || []).length ? selected.artifacts.map(function (artifact) { return h("article", { key: artifact.artifact_id }, h("div", null, h("b", null, artifact.artifact_type), h("small", null, artifact.role_id + " · " + artifact.node_id)), h("span", null, artifact.payload && artifact.payload.candidate_id ? "Candidate " + shortHash(artifact.payload.candidate_id) : "受控节点结果")); }) : h("div", { className: "empty-state compact" }, "暂无受控产物")),
          h("h4", null, "节点日志与事件"), h("div", { className: "agent-event-list" }, (selected.events || []).slice().reverse().map(function (event) { return h("div", { key: event.event_id }, h("span", null, "#" + event.sequence), h("b", null, event.type), h("small", null, event.node_id || "Run")); }))) : h("div", { className: "empty-state" }, "选择工作流 Run 查看 DAG、节点日志和预算"))),
      h("p", { className: "workflow-security-note" }, "安全边界：工作流只编排注册角色；所有 Candidate 经过确定性 Evaluator 和人工 Gate 后才可能成为批准规则。"));
  }

  function App() {
    const [view, setView] = useState(pathToView(window.location.pathname)), [model, setModel] = useState("qwen3:1.7b"), [threshold, setThreshold] = useState(40), [promptId, setPromptId] = useState("feature_extract_v3_compact_strict_json_en"), [retryCount, setRetryCount] = useState(1);
    const [ollama, setOllama] = useState({ online: false }), [result, setResult] = useState(null), [fileName, setFileName] = useState("");
    const [snapshot, setSnapshot] = useState(null), [jobId, setJobId] = useState(null), [rules, setRules] = useState([]);
    const [ruleLoading, setRuleLoading] = useState(false), [ruleReviewQueue, setRuleReviewQueue] = useState({ items: [], total: 0 });
    const [approvalQueue, setApprovalQueue] = useState({ items: [], total_groups: 0, total_candidates: 0 });
    const [approvalInitialLoading, setApprovalInitialLoading] = useState(false);
    const [approvalRefreshing, setApprovalRefreshing] = useState(false);
    const [selectedReviewKey, setSelectedReviewKey] = useState(function () { return new URLSearchParams(window.location.search).get("review_key") || ""; });
    const [reviewDirty, setReviewDirty] = useState(false);
    const [reviewSubmissions, setReviewSubmissions] = useState({});
    const reviewNavigation = useRef(null);
    reviewNavigation.current = { view: view, dirty: reviewDirty, key: selectedReviewKey, firstKey: (approvalQueue.items[0] || {}).review_key || "" };
    const reviewSender = useRef(null);
    if (!reviewSender.current) reviewSender.current = createReviewSubmissionQueue(async function (entry) {
      try {
        return await api.update(entry.representative.job_id, entry.representative.candidate_id, Object.assign({}, entry.changes, {
          expected_updated_at: entry.representative.updated_at, request_key: entry.request_key,
        }));
      } catch (reason) {
        if (reason.status === 409) {
          try {
            const job = await api.job(entry.representative.job_id);
            const features = Array.isArray(job.features) ? job.features : Object.values(job.features || {});
            reason.latest = features.find(function (feature) { return feature.candidate_id === entry.representative.candidate_id; });
          } catch (_) { /* Preserve the conflict and draft if the latest decision is unavailable. */ }
        }
        throw reason;
      }
    }, setReviewSubmissions);
    const reviewSaving = Object.values(reviewSubmissions).some(function (entry) { return entry.phase === "queued" || entry.phase === "saving"; });
    useEffect(function () {
      function guard(event) {
        if (reviewSender.current.hasUnfinished()) { event.preventDefault(); event.returnValue = ""; }
      }
      window.addEventListener("beforeunload", guard);
      return function () { window.removeEventListener("beforeunload", guard); };
    }, []);
    const [systemMetrics, setSystemMetrics] = useState({ today_llm_logs: 0 });
    const [harness, setHarness] = useState({ trace_enabled: true, current_prompt_id: "feature_extract_v3_compact_strict_json_en" }), [prompts, setPrompts] = useState([]), [traces, setTraces] = useState([]);
    const [modelProfiles, setModelProfiles] = useState({ default_profile_id: "", profiles: [] }), [modelProfileId, setModelProfileId] = useState("");
    const [obsSummary, setObsSummary] = useState({}), [obsProgress, setObsProgress] = useState(null), [obsEvents, setObsEvents] = useState([]);
    const [traceFilters, setTraceFilters] = useState(traceFiltersFromSearch(window.location.search));
    const [drawer, setDrawer] = useState({ type: null, item: null });
    const [selectedId, setSelectedId] = useState(null), [busy, setBusy] = useState(false), [error, setError] = useState("");
    const [selectedTemplate, setSelectedTemplate] = useState(null);
    const [ruleFocus, setRuleFocus] = useState("");
    const [uploadProgress, setUploadProgress] = useState(null), [preprocessProgress, setPreprocessProgress] = useState(null);
    const [drainQuality, setDrainQuality] = useState({ datasets: [], annotations: [], evalRuns: [], profiles: [], templates: [], configs: { items: [], active: null }, semantics: { items: [], active: {} } });
    const [nodeRiskCatalog, setNodeRiskCatalog] = useState({ items: [], total: 0 }), [selectedNodeRisk, setSelectedNodeRisk] = useState(null);
    const nodeCatalogSequence = useRef(0);
    const [riskSemanticCatalog, setRiskSemanticCatalog] = useState({ items: [] }), [selectedRiskSemanticId, setSelectedRiskSemanticId] = useState("");
    const [riskSemanticVersions, setRiskSemanticVersions] = useState([]), [unclassifiedRiskSemantics, setUnclassifiedRiskSemantics] = useState([]);
    const [benchmarkData, setBenchmarkData] = useState({ overview: {}, suites: [], runs: [], trends: [], leaderboard: [], selectedRun: null, loading: false, failure: "" });
    const [streamingData, setStreamingData] = useState({ tasks: [], sources: {}, templates: [] });
    const [runtimeData, setRuntimeData] = useState({ identity: {}, health: {}, readiness: {}, tasks: { items: [] }, storage: {}, retention: {}, audits: { items: [] }, loading: false, failure: "", failureCode: "" });
    const [releaseReadinessData, setReleaseReadinessData] = useState({ latest: null, history: [], loading: false, failure: "" });
    const [multiSourceData, setMultiSourceData] = useState({ summary: {}, entities: [], rules: [], timeline: [], correlations: [], selected: null, loading: false, failure: "" });
    const [agentRunData, setAgentRunData] = useState({ items: [], selected: null, loading: false, failure: "" });
    const [agentWorkflowData, setAgentWorkflowData] = useState({ workflows: [], runs: [], selected: null, loading: false, failure: "" });
    const [sidebarCollapsed, setSidebarCollapsed] = useState(false), [mobileMenuOpen, setMobileMenuOpen] = useState(false);
    const [narrowSidebar, setNarrowSidebar] = useState(function () { return window.matchMedia("(max-width: 900px)").matches; });
    const events = useRef(null);
    const legacyInitialized = useRef(false);
    const approvalRequestSequence = useRef(0);
    const selected = useMemo(function () { return snapshot && snapshot.features && snapshot.features.find(function (feature) { return feature.candidate_id === selectedId; }) || null; }, [snapshot, selectedId]);
    const selectedReview = useMemo(function () { return (approvalQueue.items || []).find(function (group) { return group.review_key === selectedReviewKey; }) || null; }, [approvalQueue, selectedReviewKey]);
    useEffect(function () {
      const features = snapshot && snapshot.features || [];
      setSelectedId(function (current) {
        if (current && features.some(function (feature) { return feature.candidate_id === current; })) return current;
        return features.length ? features[0].candidate_id : null;
      });
    }, [snapshot]);
    useEffect(function () {
      const items = approvalQueue.items || [];
      setSelectedReviewKey(function (current) {
        if (current && items.some(function (group) { return group.review_key === current; })) return current;
        return items.length ? items[0].review_key : "";
      });
    }, [approvalQueue]);
    useEffect(function () {
      const media = window.matchMedia("(max-width: 900px)");
      function updateSidebarMode(event) { setNarrowSidebar(event.matches); setMobileMenuOpen(false); }
      media.addEventListener("change", updateSidebarMode);
      return function () { media.removeEventListener("change", updateSidebarMode); };
    }, []);
    function changeView(next) {
      if (view === "review" && next !== "review" && reviewDirty && !window.confirm("当前审批草稿尚未保存，确定离开吗？")) return;
      setView(next);
      if (next !== "review") setReviewDirty(false);
      setMobileMenuOpen(false);
      history.pushState({}, "", routeForView(next));
      if (next === "drainQuality") loadDrainQuality().catch(function (reason) { setError(reason.message); });
      if (next === "rules") loadRules().catch(function (reason) { setError(reason.message); });
      if (next === "nodeRisks") loadNodeRisks().catch(function (reason) { setError(reason.message); });
      if (next === "semanticLibrary") loadRiskSemantics().catch(function (reason) { setError(reason.message); });
      if (next === "streaming") loadStreaming().catch(function (reason) { setError(reason.message); });
      if (next === "benchmarkCenter") loadBenchmark().catch(function () {});
      if (next === "runtime") loadRuntime().catch(function () {});
      if (next === "releaseReadiness") loadReleaseReadiness().catch(function () {});
      if (next === "multiSource") loadMultiSource().catch(function () {});
      if (next === "agentWorkflows") loadAgentWorkflows().catch(function (reason) { setError(reason.message); });
    }
    function toggleSidebar() {
      if (narrowSidebar) setMobileMenuOpen(function (open) { return !open; });
      else setSidebarCollapsed(function (collapsed) { return !collapsed; });
    }
    function applyTraceFilters(next) {
      const query = traceFilterQuery(next);
      setTraceFilters(next);
      setView("traces");
      history.pushState({}, "", "/ai-traces" + (query === "?limit=50" ? "" : query));
      loadHarness(query).catch(function (reason) { setError(reason.message); });
    }
    async function loadHarness(query) { const values = await Promise.all([api.harnessStatus(), api.prompts(), api.traces(query || "?limit=50"), api.modelProfiles()]); setHarness(values[0]); setPrompts(values[1].items || []); setPromptId(values[1].current_prompt_id || "feature_extract_v3_compact_strict_json_en"); setTraces(values[2].items || []); setModelProfiles(values[3]); setModelProfileId(function (current) { return current || values[3].default_profile_id || ""; }); }
    async function loadApprovalQueue(options) {
      if (reviewSaving || (reviewDirty && !(options && options.mode === "more"))) return;
      const requestId = ++approvalRequestSequence.current;
      const mode = options && options.mode || "initial";
      setApprovalInitialLoading(mode === "initial");
      setApprovalRefreshing(mode !== "initial");
      try {
        const value = await api.featureApprovals(mode === "more" ? approvalQueue.next_cursor : null, mode === "more" ? null : new URLSearchParams(window.location.search).get("review_key"));
        if (requestId !== approvalRequestSequence.current) return value;
        const items = mode === "more" ? approvalQueue.items.concat(value.items || []).filter(function (item, index, all) {
          return all.findIndex(function (other) { return other.review_key === item.review_key; }) === index;
        }) : value.items || [];
        if (value.selected_group && !items.some(function (item) { return item.review_key === value.selected_group.review_key; })) items.push(value.selected_group);
        if (mode !== "more") {
          reviewSender.current.clearSaved();
          const failed = Object.keys(reviewSubmissions).filter(function (key) { return ["error", "conflict"].includes(reviewSubmissions[key].phase); });
          const jobIds = Array.from(new Set(failed.map(function (key) { return reviewSubmissions[key].representative.job_id; })));
          for (const id of jobIds) {
            try {
              const job = await api.job(id);
              const features = Array.isArray(job.features) ? job.features : Object.values(job.features || {});
              failed.forEach(function (key) {
                const entry = reviewSubmissions[key];
                const latest = features.find(function (feature) { return feature.candidate_id === entry.representative.candidate_id; });
                if (entry.representative.job_id === id && latest) reviewSender.current.confirm(key, latest);
              });
            } catch (_) { /* Keep uncertain submissions available for retry or editing. */ }
          }
        }
        if (requestId !== approvalRequestSequence.current) return value;
        // Keep failed submissions visible so a refresh cannot discard their draft.
        Object.keys(reviewSubmissions).forEach(function (key) {
          if (["error", "conflict"].includes(reviewSubmissions[key].phase) && !items.some(function (item) { return item.review_key === key; })) items.unshift(reviewSubmissions[key].group);
        });
        setApprovalQueue(Object.assign({}, value, { items: items }));
        return value;
      } catch (reason) {
        if (requestId === approvalRequestSequence.current) setError(reason.message);
        throw reason;
      } finally {
        if (requestId === approvalRequestSequence.current) {
          setApprovalInitialLoading(false);
          setApprovalRefreshing(false);
        }
      }
    }
    async function loadAgentRuns(selectedId) {
      setAgentRunData(function (current) { return Object.assign({}, current, { loading: true, failure: "" }); });
      try {
        const value = await api.agentRuns(), items = value.items || [];
        const target = selectedId || (agentRunData.selected && agentRunData.selected.run_id) || (items[0] && items[0].run_id);
        const detail = target ? await api.agentRun(target) : null;
        setAgentRunData({ items: items, selected: detail, loading: false, failure: "" });
      } catch (reason) {
        setAgentRunData({ items: [], selected: null, loading: false, failure: reason.message || "Agent Run 加载失败" });
      }
    }
    async function changeAgentRun(runId, action) { const result = await api.agentRunAction(runId, action); await loadAgentRuns(action === "retry" ? result.run_id : runId); return result; }
    async function loadAgentWorkflows(selectedId) {
      setAgentWorkflowData(function (current) { return Object.assign({}, current, { loading: true, failure: "" }); });
      try {
        const values = await Promise.all([api.agentWorkflows(), api.agentWorkflowRuns()]), runs = values[1].items || [];
        const target = selectedId || (agentWorkflowData.selected && agentWorkflowData.selected.workflow_run_id) || (runs[0] && runs[0].workflow_run_id);
        const detail = target ? await api.agentWorkflowRun(target) : null;
        setAgentWorkflowData({ workflows: values[0].items || [], runs: runs, selected: detail, loading: false, failure: "" });
      } catch (reason) { setAgentWorkflowData({ workflows: [], runs: [], selected: null, loading: false, failure: reason.message }); throw reason; }
    }
    async function changeAgentWorkflow(runId, action) { const result = await api.agentWorkflowAction(runId, action); await loadAgentWorkflows(action === "retry" ? result.workflow_run_id : runId); return result; }
    async function loadMultiSource() {
      setMultiSourceData(function (current) { return Object.assign({}, current, { loading: true, failure: "" }); });
      try {
        const values = await Promise.all([api.multiSourceSummary(), api.multiSourceEntities(), api.multiSourceRules()]);
        setMultiSourceData(function (current) { return Object.assign({}, current, { summary: values[0], entities: values[1].items || [], rules: values[2].items || [], loading: false, failure: "" }); });
      } catch (reason) {
        setMultiSourceData(function (current) { return Object.assign({}, current, { loading: false, failure: reason.message }); });
        throw reason;
      }
    }
    async function selectMultiSourceEntity(entity) {
      const value = await api.multiSourceTimeline(entity.entity_type, entity.entity_id, entity.cluster);
      setMultiSourceData(function (current) { return Object.assign({}, current, { selected: entity, timeline: value.items || [], correlations: value.correlations || [] }); });
    }
    async function changeMultiSourceRule(rule, payload) {
      await api.updateMultiSourceRule(rule.rule_id, payload);
      await loadMultiSource();
    }
    async function loadDrainQuality() {
      const values = await Promise.all([api.drainDatasets(), api.drainAnnotations(), api.drainEvalRuns(), api.drainProfiles(), api.drainTemplates(), api.drainConfigs(), api.semanticDictionaries()]);
      setDrainQuality({ datasets: values[0].items || [], annotations: values[1].items || [], annotationState: values[1].state || {}, evalRuns: values[2].items || [], profiles: values[3].items || [], templates: values[4].items || [], configs: values[5], semantics: values[6] });
    }
    async function loadNodeRisks() {
      const sequence = ++nodeCatalogSequence.current, path = window.location.pathname, route = path.split("/");
      const value = await api.serverRiskNodes(); if (sequence !== nodeCatalogSequence.current || path !== window.location.pathname) return value;
      setNodeRiskCatalog(value);
      if (route.length === 4 && route[1] === "node-risks") {
        const cluster = decodeURIComponent(route[2]), node = decodeURIComponent(route[3]);
        let item = value.items.find(function (n) { return n.cluster === cluster && n.node_id === node; });
        if (!item) { const assessment = await api.serverAssessment(cluster, node); item = { cluster: cluster, node_id: node, label: node, latest_risk_at: assessment.latest_risk_at }; }
        if (sequence === nodeCatalogSequence.current && path === window.location.pathname) setSelectedNodeRisk(Object.assign({}, item));
      }
      return value;
    }
    async function moreNodeRisks() { const sequence = nodeCatalogSequence.current, path = window.location.pathname, cursor = nodeRiskCatalog.next_cursor; const value = await api.serverRiskNodes(cursor); if (sequence === nodeCatalogSequence.current && path === window.location.pathname) setNodeRiskCatalog(function (current) { return current.next_cursor === cursor ? Object.assign({}, value, { items: current.items.concat(value.items) }) : current; }); }
    async function selectNodeRisk(item) { nodeCatalogSequence.current += 1; setSelectedNodeRisk(Object.assign({}, item)); history.replaceState({}, "", "/node-risks/" + encodeURIComponent(item.cluster) + "/" + encodeURIComponent(item.node_id) + window.location.search); }
    async function changeNodeEvent(eventId, action) { const path = window.location.pathname; await (action === "acknowledge" ? api.acknowledgeNodeEvent : api.recoverNodeEvent)(eventId, { operator: "local-operator", reason: action === "acknowledge" ? "人工确认风险事件" : "人工确认风险已恢复" }); if (path === window.location.pathname) await loadNodeRisks(); }
    async function selectRiskSemantic(id) { setSelectedRiskSemanticId(id); const value = await api.riskSemanticVersions(id); setRiskSemanticVersions(value.items || []); }
    async function loadRiskSemantics() { const values = await Promise.all([api.riskSemantics(), api.unclassifiedRiskSemantics()]); const value = values[0]; setRiskSemanticCatalog(value); setUnclassifiedRiskSemantics(values[1].items || []); const target = selectedRiskSemanticId || value.items && value.items[0] && value.items[0].id; if (target) await selectRiskSemantic(target); return value; }
    async function loadBenchmark(selectedRunId) {
      setBenchmarkData(function (current) { return Object.assign({}, current, { loading: true, failure: "" }); });
      try {
        const values = await Promise.all([api.benchmarkOverview(), api.benchmarkSuites(), api.benchmarkRuns(), api.benchmarkTrends(), api.benchmarkLeaderboard()]);
        const runs = values[2].items || [];
        const target = selectedRunId || (benchmarkData.selectedRun && benchmarkData.selectedRun.run && benchmarkData.selectedRun.run.run_id) || (runs[0] && runs[0].run_id);
        const detail = target ? await api.benchmarkRun(target) : null;
        setBenchmarkData({ overview: values[0], suites: values[1].items || [], runs: runs, trends: values[3].items || [], leaderboard: values[4].items || [], selectedRun: detail, loading: false, failure: "" });
        return detail;
      } catch (reason) {
        setBenchmarkData(function (current) { return Object.assign({}, current, { loading: false, failure: reason.message || "未知错误" }); });
        throw reason;
      }
    }
    async function loadStreaming() {
      const values = await Promise.all([api.streamingTasks(), api.streamingSources(), api.unknownTemplates()]);
      setStreamingData({ tasks: values[0].tasks || [], sources: values[1].sources || {}, templates: values[2].items || [] });
      return values[0];
    }
    async function loadRuntime() {
      setRuntimeData(function (current) { return Object.assign({}, current, { loading: true, failure: "", failureCode: "" }); });
      try {
        const values = await Promise.all([api.runtimeIdentity(), api.runtimeHealth(), api.runtimeReadiness(), api.runtimeTasks(), api.runtimeStorage(), api.runtimeRetention(), api.runtimeAudit()]);
        const next = { identity: values[0].identity || {}, health: values[1] || {}, readiness: values[2] || {}, tasks: values[3] || { items: [] }, storage: values[4] || {}, retention: values[5] || {}, audits: values[6] || { items: [] }, loading: false, failure: "", failureCode: "" };
        setRuntimeData(next);
        return next;
      } catch (reason) {
        setRuntimeData(function (current) { return Object.assign({}, current, { loading: false, failure: reason.message || "未知错误", failureCode: reason.code || "" }); });
        throw reason;
      }
    }
    async function loadReleaseReadiness() {
      setReleaseReadinessData(function (current) { return Object.assign({}, current, { loading: true, failure: "" }); });
      try {
        const value = await api.releaseReadiness();
        const next = { latest: value.latest || null, history: value.history || [], loading: false, failure: "" };
        setReleaseReadinessData(next);
        return next;
      } catch (reason) {
        setReleaseReadinessData(function (current) { return Object.assign({}, current, { loading: false, failure: reason.message || "未知错误" }); });
        throw reason;
      }
    }
    async function validateReleaseReadiness(targetVersion) {
      const result = await api.validateReleaseReadiness(targetVersion);
      await loadReleaseReadiness();
      return result;
    }
    async function resumeStreamingTask(taskId) { await api.resumeStreamingTask(taskId); await loadStreaming(); }
    async function createBenchmarkRun(payload) { const created = await api.createBenchmarkRun(payload); await loadBenchmark(created.run_id); return created; }
    async function evaluateBenchmarkGate(payload) { const gate = await api.evaluateBenchmarkGate(payload); await loadBenchmark(payload.candidate_run_id); return gate; }
    async function saveRiskSemantic(selectedRule, content) { let target = selectedRule.id; if (selectedRule.source === "builtin") { const override = Object.assign({}, content, { id: "user." + selectedRule.id.replace(/^builtin\./, ""), source: "user", override_of: selectedRule.id, operator: "local-operator", reason: "创建内置语义覆盖" }); await api.createRiskSemantic(override); target = override.id; setSelectedRiskSemanticId(target); } else { await api.updateRiskSemantic(selectedRule.id, { changes: content, expected_version: selectedRule.version, operator: "local-operator", reason: "编辑风险语义" }); } await loadRiskSemantics(); await selectRiskSemantic(target); }
    async function publishRiskSemantic(rule) { await api.publishRiskSemantic(rule.id, { expected_version: rule.version, confirmed: true, operator: "local-operator", reason: "人工验证后发布" }); await loadRiskSemantics(); }
    async function loadRules() {
      setRuleLoading(true);
      try { const values = await Promise.all([api.governedRules("?page_size=100"), api.ruleReviewQueue()]); setRules(values[0].items || []); setRuleReviewQueue(values[1]); return values[0]; }
      finally { setRuleLoading(false); }
    }
    async function loadObservability(id) {
      const summary = await api.observabilitySummary();
      const target = id || new URLSearchParams(window.location.search).get("job_id") || summary.current_job_id;
      setObsSummary(summary);
      if (!target) { setObsProgress(null); setObsEvents((await api.observabilityRecentEvents()).items || []); return; }
      const values = await Promise.all([api.observabilityProgress(target), api.observabilityEvents(target)]);
      setObsProgress(values[0]);
      setObsEvents(values[1].items || []);
    }
    async function refresh(id) { const next = await api.job(id || jobId); setSnapshot(next); if (["completed", "completed_with_errors"].includes(next.status) && events.current) events.current.close(); loadHarness().catch(function () {}); }
    useEffect(function () {
      if (window.location.pathname === "/ai-observability") loadObservability().catch(function (reason) { setError(reason.message); });
      if (window.location.pathname === "/agent-runs") loadAgentRuns();
      if (window.location.pathname === "/agent-workflows") loadAgentWorkflows().catch(function () {});
      if (window.location.pathname === "/drain-quality") loadDrainQuality().catch(function (reason) { setError(reason.message); });
      if (window.location.pathname.startsWith("/node-risks")) loadNodeRisks().catch(function (reason) { setError(reason.message); });
      if (window.location.pathname === "/multi-source") loadMultiSource().catch(function () {});
      if (window.location.pathname === "/semantic-library") loadRiskSemantics().catch(function (reason) { setError(reason.message); });
      if (window.location.pathname === "/streaming-tasks") loadStreaming().catch(function (reason) { setError(reason.message); });
      if (window.location.pathname === "/benchmark-center") loadBenchmark().catch(function () {});
      if (window.location.pathname === "/runtime") loadRuntime().catch(function () {});
      if (window.location.pathname === "/release-readiness") loadReleaseReadiness().catch(function () {});
      const legacyJobId = window.location.pathname === "/" && new URLSearchParams(window.location.search).get("job_id");
      if (legacyJobId) { setJobId(legacyJobId); api.job(legacyJobId).then(setSnapshot).catch(function (reason) { setError(reason.message); }); }
      function onPop() {
        const currentReview = reviewNavigation.current;
        if (currentReview.view === "review" && currentReview.dirty && !window.confirm("当前审批草稿尚未保存，确定离开吗？")) {
          history.pushState({}, "", "/review?review_key=" + encodeURIComponent(currentReview.key));
          return;
        }
        setReviewDirty(false);
        if (window.location.pathname === "/review") setSelectedReviewKey(new URLSearchParams(window.location.search).get("review_key") || currentReview.firstKey);
        const filters = traceFiltersFromSearch(window.location.search); setView(pathToView(window.location.pathname)); setTraceFilters(filters); if (window.location.pathname === "/ai-traces") loadHarness(traceFilterQuery(filters)).catch(function () {}); if (window.location.pathname === "/ai-observability") loadObservability().catch(function () {}); if (window.location.pathname === "/agent-runs") loadAgentRuns(); if (window.location.pathname === "/agent-workflows") loadAgentWorkflows().catch(function () {}); if (window.location.pathname === "/drain-quality") loadDrainQuality().catch(function () {}); if (window.location.pathname === "/rules") loadRules().catch(function () {}); if (window.location.pathname.startsWith("/node-risks")) loadNodeRisks().catch(function () {}); if (window.location.pathname === "/multi-source") loadMultiSource().catch(function () {}); if (window.location.pathname === "/semantic-library") loadRiskSemantics().catch(function () {}); if (window.location.pathname === "/streaming-tasks") loadStreaming().catch(function () {}); if (window.location.pathname === "/benchmark-center") loadBenchmark().catch(function () {}); if (window.location.pathname === "/runtime") loadRuntime().catch(function () {}); if (window.location.pathname === "/release-readiness") loadReleaseReadiness().catch(function () {}); if (window.location.pathname === "/knowledge-packages") { /* page owns its refresh */ } }
      window.addEventListener("popstate", onPop);
      return function () { window.removeEventListener("popstate", onPop); if (events.current) events.current.close(); };
    }, []);
    useEffect(function () {
      if (view === "streamOverview" || legacyInitialized.current) return;
      legacyInitialized.current = true;
      const query = window.location.pathname === "/ai-traces" ? traceFilterQuery(traceFiltersFromSearch(window.location.search)) : "?limit=50";
      Promise.allSettled([api.config(), api.status(), api.governedRules("?page_size=100"), api.ruleReviewQueue(), api.metrics(), api.harnessStatus(), api.prompts(), api.traces(query), api.modelProfiles()]).then(function (values) {
        function value(index) { return values[index].status === "fulfilled" ? values[index].value : null; }
        if (value(0) && value(0).default_model) setModel(value(0).default_model);
        if (value(1)) setOllama(value(1));
        if (value(2)) setRules(value(2).items || []);
        if (value(3)) setRuleReviewQueue(value(3));
        if (value(4)) setSystemMetrics(value(4));
        if (value(5)) setHarness(value(5));
        if (value(6)) { setPrompts(value(6).items || []); setPromptId(value(6).current_prompt_id || (value(5) && value(5).current_prompt_id) || "feature_extract_v3_compact_strict_json_en"); }
        if (value(7)) setTraces(value(7).items || []);
        if (value(8)) { setModelProfiles(value(8)); setModelProfileId(value(8).default_profile_id || ""); }
      });
    }, [view]);
    useEffect(function () {
      if (view !== "observability") return;
      loadObservability().catch(function (reason) { setError(reason.message); });
      if (document.hidden || !obsProgress || !["queued", "running", "partial_failed", "waiting_review"].includes(obsProgress.status)) return;
      const timer = setInterval(function () { if (!document.hidden) loadObservability(obsProgress.job_id).catch(function (reason) { setError(reason.message); }); }, 2000);
      return function () { clearInterval(timer); };
    }, [view, obsProgress && obsProgress.job_id, obsProgress && obsProgress.status]);
    useEffect(function () {
      if (view !== "benchmarkCenter" || !(benchmarkData.runs || []).some(function (run) { return run.status === "pending" || run.status === "running"; })) return;
      const timer = setInterval(function () { if (!document.hidden) loadBenchmark().catch(function () {}); }, 1500);
      return function () { clearInterval(timer); };
    }, [view, (benchmarkData.runs || []).map(function (run) { return run.run_id + ":" + run.status; }).join("|")]);
    useEffect(function () {
      if (view !== "streaming" || !(streamingData.tasks || []).some(function (task) { return task.status === "running" || task.status === "queued"; })) return;
      const timer = setInterval(function () { if (!document.hidden) loadStreaming().catch(function () {}); }, 1500);
      return function () { clearInterval(timer); };
    }, [view, (streamingData.tasks || []).map(function (task) { return task.task_id + ":" + task.status + ":" + task.updated_at; }).join("|")]);
    useEffect(function () {
      if (view !== "review") return;
      loadApprovalQueue({ mode: "initial" }).catch(function () {});
      return function () {
        approvalRequestSequence.current += 1;
      };
    }, [view]);
    async function loadFile(file) { if (!file) return; setBusy(true); setError(""); setUploadProgress(null); setPreprocessProgress(null); try { const next = await api.analyzeFile(file, { onUploadProgress: setUploadProgress, onPreprocessProgress: setPreprocessProgress }); setResult(next); setFileName(file.name); setSnapshot(null); setJobId(null); changeView("overview"); } catch (reason) { setError(reason.message); } finally { setBusy(false); } }
    async function start() { if (!result) return; setBusy(true); setError(""); try { const created = await api.createJob(result, model, threshold, promptId, modelProfileId, retryCount); setJobId(created.job_id); changeView("queue"); await refresh(created.job_id); if (events.current) events.current.close(); events.current = api.subscribe(created.job_id, function () { refresh(created.job_id).catch(function (reason) { setError(reason.message); }); }); } catch (reason) { setError(reason.message); } finally { setBusy(false); } }
    async function save(changes) { try { await api.update(jobId, selectedId, changes); await refresh(); await loadRules(); } catch (reason) { setError(reason.message); } }
    function selectReviewGroup(reviewKey) {
      if (reviewKey !== selectedReviewKey && reviewDirty && !window.confirm("当前审批草稿尚未保存，确定切换吗？")) return;
      setReviewDirty(false);
      setSelectedReviewKey(reviewKey);
      history.pushState({}, "", "/review?review_key=" + encodeURIComponent(reviewKey));
    }
    function reviewFailureMessage(reason) {
      if (reason && reason.name === "AbortError") return "保存等待超时，请重试或刷新核对结果。";
      if (reason && (reason.code === "candidate_state_conflict" || reason.status === 409)) return "该候选已被其他审核者更新，请刷新审批队列后重试。";
      if (reason && (reason.code === "candidate_not_found" || reason.status === 404)) return "该候选已不存在，请刷新审批队列。";
      return reason && reason.message || "审批保存失败，请稍后重试。";
    }
    function editFailedReview() {
      const entry = reviewSubmissions[selectedReviewKey];
      if (entry && entry.latest) {
        setApprovalQueue(function (current) {
          return Object.assign({}, current, { items: current.items.map(function (group) {
            return group.review_key === selectedReviewKey ? Object.assign({}, group, { representative: entry.latest }) : group;
          }) });
        });
      }
      if (reviewSender.current.editFailed(selectedReviewKey)) setReviewDirty(true);
    }
    function dismissFailedReview() {
      if (!reviewSender.current.editFailed(selectedReviewKey)) return;
      setReviewDirty(false);
      setApprovalQueue(function (current) { return Object.assign({}, current, { items: current.items.filter(function (item) { return item.review_key !== selectedReviewKey; }) }); });
    }
    function saveReview(changes) {
      const representative = selectedReview && selectedReview.representative;
      if (!representative || approvalRefreshing || approvalInitialLoading) return false;
      return reviewSender.current.submit(selectedReview.review_key, {
        group: selectedReview,
        representative: representative,
        changes: Object.assign({}, changes, { review_scope: "approval_identity" }),
      });
    }
    function retry(entityId, entityKey) { api.retry(jobId, entityId, entityKey).then(function () { return refresh(); }).catch(function (reason) { setError(reason.message); }); }
    function openTrace(traceId) { api.trace(traceId).then(function (item) { setDrawer({ type: "trace", item: item }); applyTraceFilters({ job_id: "", trace_id: traceId, status: "", prompt_id: "" }); }).catch(function (reason) { setError(reason.message); }); }
    function openPrompt(id) { api.prompt(id).then(function (item) { setDrawer({ type: "prompt", item: item }); setView("prompts"); history.pushState({}, "", "/prompts?prompt_id=" + encodeURIComponent(id)); }).catch(function (reason) { setError(reason.message); }); }
    function savePrompt(id, content, note) { api.savePrompt(id, content, note).then(function (item) { setDrawer({ type: "prompt", item: item }); return loadHarness(); }).catch(function (reason) { setError(reason.message); }); }
    async function saveModelProfile(profile) { try { const saved = await api.saveModelProfile(profile); setModelProfileId(saved.profile_id); setModel(saved.model || model); setPromptId(saved.default_prompt_id || promptId); await loadHarness(); setError(""); return saved; } catch (reason) { setError(reason.message); throw reason; } }
    function openTraceList(query) { const filters = traceFiltersFromSearch(query || ""); applyTraceFilters(filters); }
    function openObservability(id) { setView("observability"); history.pushState({}, "", "/ai-observability" + (id ? "?job_id=" + encodeURIComponent(id) : "")); loadObservability(id).catch(function (reason) { setError(reason.message); }); }
    function openRule(ruleId) { setDrawer({ type: null, item: null }); setRuleFocus(ruleId); changeView("rules"); }
    async function importCurrentTemplates() {
      const templates = (result && result.top_templates || []).map(function (item) { return { template_hash: item.template_hash, template_fingerprint: item.template_fingerprint, template: item.template, component: item.component, count: item.count || 0, risk_levels: item.risk_levels || [], semantic_fields: item.semantic_fields || {}, semantic_tags: item.semantic_tags || [], typed_parameters: item.typed_parameters || [], semantic_dictionary_versions: item.semantic_dictionary_versions || {}, semantic_extractor_version: item.semantic_extractor_version || null }; }).filter(function (item) { return item.template_hash && item.template; });
      if (!templates.length) { setError("当前分析结果没有可导入的 Drain3 模板"); return; }
      try { await api.importDrainTemplates(templates); await loadDrainQuality(); } catch (reason) { setError(reason.message); }
    }
    async function annotateTemplate(payload) { try { await api.annotateDrainTemplate(payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function changeTemplate(templateHash, payload) { try { await api.changeDrainTemplate(templateHash, payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function rollbackTemplate(templateHash, payload) { try { await api.rollbackDrainTemplate(templateHash, payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function changeDrainProfile(profileId, action) { try { await api.promoteDrainProfile(profileId, action, { confirmed: true, reviewer: "local-operator" }); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function createDrainConfig(payload) { try { await api.createDrainConfig(payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function loadDrainConfigVersion(configId, version) { try { return await api.drainConfigVersion(configId, version); } catch (reason) { setError(reason.message); throw reason; } }
    async function saveDrainConfig(configId, payload) { try { await api.saveDrainConfig(configId, payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function validateDrainConfig(configId, payload) { try { return await api.validateDrainConfig(configId, payload); } catch (reason) { setError(reason.message); throw reason; } }
    async function publishDrainConfig(configId, payload) { try { await api.publishDrainConfig(configId, payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function rollbackDrainConfig(configId, payload) { try { await api.rollbackDrainConfig(configId, payload); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function createSemanticCandidate(dictionaryId) { try { await api.createSemanticCandidate(dictionaryId); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function loadSemanticDictionaryVersion(dictionaryId, version) { try { return await api.semanticDictionaryVersion(dictionaryId, version); } catch (reason) { setError(reason.message); throw reason; } }
    async function saveSemanticDictionary(dictionaryId, version, rules) { try { await api.saveSemanticDictionary(dictionaryId, version, rules); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function validateSemanticDictionary(dictionaryId, version) { try { return await api.validateSemanticDictionary(dictionaryId, version); } catch (reason) { setError(reason.message); throw reason; } }
    async function publishSemanticDictionary(dictionaryId, version) { try { await api.publishSemanticDictionary(dictionaryId, version); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function rollbackSemanticDictionary(dictionaryId, version) { try { await api.rollbackSemanticDictionary(dictionaryId, version); await loadDrainQuality(); } catch (reason) { setError(reason.message); } }
    async function testSemanticDictionary(payload) { try { return await api.testSemanticDictionary(payload); } catch (reason) { setError(reason.message); throw reason; } }
    const workspace = h(Workspace, { snapshot: snapshot, selectedId: selectedId, onSelect: setSelectedId, onRetry: retry, onOpenTraces: openTraceList, onOpenObservability: openObservability, onNextPage: function () { api.job(jobId, snapshot.next_cursor).then(setSnapshot).catch(function (reason) { setError(reason.message); }); } });
    const activePrompts = prompts.filter(function (prompt) { return prompt.analysis_type === "feature_extract" && prompt.status === "active"; });
    const activeProfiles = modelProfiles.profiles || [];
    const selectedModelProfile = activeProfiles.find(function (profile) { return profile.profile_id === modelProfileId; }) || {};
    const selectedRepresentative = selectedReview && selectedReview.representative || null;
    const topbarModel = view === "review" ? (selectedRepresentative && selectedRepresentative.model || "—") : model;
    const traceRule = drawer.item && rules.find(function (rule) { return rule.lineage && rule.lineage.trace_id === drawer.item.trace_id; });
    const drawerContent = !drawer.item ? null : (drawer.type === "prompt" ? h(PromptDrawer, { item: drawer.item, onSave: savePrompt, onOpenTrace: openTrace }) : h(TraceDrawer, { item: drawer.item, rule: traceRule, onOpenRule: openRule }));
    return h("div", { className: "app-shell" + (sidebarCollapsed ? " sidebar-collapsed" : "") + (mobileMenuOpen ? " mobile-menu-open" : "") },
      h("header", { className: "topbar" }, h("div", { className: "topbar-left" }, h("button", { className: "sidebar-toggle", type: "button", "aria-label": narrowSidebar ? (mobileMenuOpen ? "关闭菜单" : "打开菜单") : (sidebarCollapsed ? "展开菜单" : "折叠菜单"), "aria-controls": "primary-navigation", "aria-expanded": narrowSidebar ? mobileMenuOpen : !sidebarCollapsed, onClick: toggleSidebar }, h("i"), h("i"), h("i")), h("div", { className: "brand" }, h("img", { className: "brand-logo", src: "/assets/logrisk-app-icon-orange-v2.png", alt: "LOGRISK" }), h("div", null, h("b", null, "LOGRISK"), h("span", null, "Feature review console")))), h("div", { className: "topbar-actions" }, h("a", { className: "help-button", href: apiUrl("/help"), target: "_blank", rel: "noreferrer" }, "? 帮助"), view !== "streamOverview" && h("div", { className: "system-status" }, h("span", { className: ollama.online ? "online" : "offline" }, "● Ollama " + (ollama.online ? "在线" : "离线")), h("span", null, topbarModel), h("button", { className: "prompt-pill", onClick: function () { changeView("prompts"); } }, "Prompt " + (harness.current_prompt_id || promptId)), h("span", { className: harness.trace_enabled ? "trace-on" : "trace-off" }, "● Trace " + (harness.trace_enabled ? "ON" : "OFF"))))),
      h(Sidebar, { active: view, onChange: changeView }),
      h("button", { className: "sidebar-overlay", type: "button", "aria-label": "关闭菜单", onClick: function () { setMobileMenuOpen(false); } }),
      h("main", null,
        !["streamOverview", "drainQuality", "benchmarkCenter", "streaming", "runtime", "releaseReadiness", "settings", "rules", "nodeRisks", "multiSource", "semanticLibrary", "agentRuns", "agentWorkflows"].includes(view) && view !== "knowledgePackages" && h("div", { className: "page-head" }, h("div", null, h("h1", null, "日志特征工作台"), h("p", null, "上传日志、复用规则、识别未知特征并人工审批")), view === "overview" && h("label", { className: "new-analysis" }, "＋ 新建分析", h("input", { type: "file", onChange: function (event) { loadFile(event.target.files && event.target.files[0]); } }))),
        view !== "streamOverview" && error && h("div", { className: "error-banner" }, error, h("button", { onClick: function () { setError(""); } }, "×")),
        view === "streamOverview" && h(window.LOGRISKStreamingObservability, { request: jsonRequest, onTasks: function () { changeView("streaming"); }, onNavigate: changeView }),
        view === "overview" && h(React.Fragment, null,
          h("section", { className: "upload-panel" }, h("div", null, h("b", null, fileName || "选择 result.json、JSONL、TXT、LOG、GZ 或无后缀日志"), h("span", null, result ? (result.complete === false ? "预览 " + (result.risk_entities || []).length + " / " + Number(result.summary && result.summary.total_risk_entities || 0) + " 个风险实体；" + (result.next_cursor ? "可继续分页" : "当前页已结束") + "，完整结果由服务器引用处理" : (result.risk_entities || []).length + " 个风险实体，完整结果已加载") : "10MB 以内直接分析；超过 10MB 自动分片上传，Linux messages / syslog 无后缀文件也支持上传")), busy && h("div", { className: "upload-progress" }, uploadProgress && h("span", null, "上传进度：" + Math.round((uploadProgress.progress || 0) * 100) + "%（" + uploadProgress.received_chunks + " / " + uploadProgress.total_chunks + " chunks）"), preprocessProgress && h("span", null, "预处理阶段：" + (preprocessProgress.stage || "queued") + "，记录 " + (preprocessProgress.records_parsed || 0) + (preprocessProgress.drain3_partitions_total ? "，Drain3 分片 " + (preprocessProgress.drain3_partitions_completed || 0) + " / " + preprocessProgress.drain3_partitions_total : ""))), h("div", { className: "analysis-config" }, h("label", null, "分析流程", h("select", { value: "feature_extract", disabled: true }, h("option", { value: "feature_extract" }, "日志特征识别"))), h("label", null, "模型 Profile", h("select", { value: modelProfileId, onChange: function (event) { const profile = activeProfiles.find(function (item) { return item.profile_id === event.target.value; }) || {}; setModelProfileId(event.target.value); if (profile.model) setModel(profile.model); if (profile.default_prompt_id && activePrompts.some(function (prompt) { return prompt.prompt_id === profile.default_prompt_id; })) setPromptId(profile.default_prompt_id); } }, activeProfiles.map(function (profile) { return h("option", { value: profile.profile_id, key: profile.profile_id }, (profile.display_name || profile.profile_id) + " · " + profile.provider); }))), h("label", null, "Provider / 连接", h("input", { value: (selectedModelProfile.provider || "—") + " / " + (selectedModelProfile.connection_id || "—"), disabled: true })), h("label", null, "模型", h("input", { value: model, onChange: function (event) { setModel(event.target.value); } })), h("label", null, "Prompt", h("select", { value: promptId, onChange: function (event) { setPromptId(event.target.value); } }, activePrompts.map(function (prompt) { return h("option", { value: prompt.prompt_id, key: prompt.prompt_id }, prompt.prompt_id); }))), h("label", null, "重试次数", h("select", { value: retryCount, onChange: function (event) { setRetryCount(Number(event.target.value)); } }, [0, 1, 2, 3].map(function (count) { return h("option", { value: count, key: count }, count + " 次"); }))), h("label", null, "阈值", h("input", { type: "number", value: threshold, onChange: function (event) { setThreshold(event.target.value); } })), h("button", { className: "primary-button", disabled: !result || busy, onClick: start }, busy ? "处理中…" : "开始识别"))), h(MetricsGrid, { snapshot: snapshot, result: result, daily: systemMetrics }), h(LiveProcessing, { snapshot: snapshot, result: result })),
        view === "queue" && h(React.Fragment, null, h(MetricsGrid, { snapshot: snapshot, result: result, daily: systemMetrics }), h(LiveProcessing, { snapshot: snapshot, result: result }), workspace),
        view === "observability" && h(AIObservabilityPage, { summary: obsSummary, progress: obsProgress, events: obsEvents, onRefresh: function () { loadObservability(obsProgress && obsProgress.job_id).catch(function (reason) { setError(reason.message); }); }, onOpenTrace: openTrace, onOpenPrompt: openPrompt, onModels: function () { changeView("modelProfiles"); }, onReview: function () { changeView("review"); }, onRules: function () { changeView("rules"); }, onNewAnalysis: function () { changeView("overview"); } }),
        view === "traces" && h(AITracePage, { traces: traces, harness: harness, traceFilters: traceFilters, onFilter: applyTraceFilters, onOpenTrace: openTrace }),
        view === "prompts" && h(PromptManagement, { prompts: prompts, currentPrompt: harness.current_prompt_id || promptId, onOpenPrompt: openPrompt }),
        view === "modelProfiles" && h(ModelProfilesPage, { profiles: modelProfiles, selectedProfileId: modelProfileId, onSelect: function (profile) { setModelProfileId(profile.profile_id); setModel(profile.model || model); setPromptId(profile.default_prompt_id || promptId); }, onSave: saveModelProfile }),
        view === "agentRuns" && h(AgentRunsPage, { data: agentRunData, profiles: activeProfiles, prompts: prompts.filter(function (prompt) { return prompt.analysis_type === "agent_plan" && prompt.status === "active"; }), onRefresh: loadAgentRuns, onSelect: loadAgentRuns, onReview: function () { changeView("review"); }, onCreate: function (payload) { return api.createAgentRun(payload).then(function (created) { return loadAgentRuns(created.run_id); }).catch(function (reason) { setError(reason.message); throw reason; }); }, onAction: function (runId, action) { return changeAgentRun(runId, action).catch(function (reason) { setError(reason.message); throw reason; }); } }),
        view === "agentWorkflows" && h(AgentWorkflowsPage, { data: agentWorkflowData, profiles: activeProfiles, onRefresh: loadAgentWorkflows, onSelect: loadAgentWorkflows, onReview: function () { changeView("review"); }, onCreateWorkflow: function (definition) { return api.createAgentWorkflow(definition).then(function () { return loadAgentWorkflows(); }); }, onCreateRun: function (workflowId, payload) { return api.createAgentWorkflowRun(workflowId, payload).then(function (created) { return loadAgentWorkflows(created.workflow_run_id); }); }, onAction: changeAgentWorkflow, onRetryNode: function (runId, nodeId) { return api.retryNode(runId, nodeId).then(function () { return loadAgentWorkflows(runId); }); } }),
        view === "review" && h("section", { className: "approval-workspace" },
          h(ReviewGroupList, {
            groups: approvalQueue.items,
            totalGroups: approvalQueue.total_groups,
            totalCandidates: approvalQueue.total_candidates,
            loading: approvalInitialLoading,
            refreshing: approvalRefreshing,
            saving: reviewSaving || reviewDirty,
            submissions: reviewSubmissions,
            hasMore: !!approvalQueue.next_cursor,
            onLoadMore: function () { return loadApprovalQueue({ mode: "more" }).catch(function () {}); },
            selectedKey: selectedReviewKey,
            onSelect: selectReviewGroup,
            onRefresh: function () { return loadApprovalQueue({ mode: "refresh" }).catch(function () {}); },
          }),
          h("div", { className: "approval-detail" },
            h(ExpertOpinionsPanel, { feature: selectedRepresentative }),
            h("div", { className: "approval-detail-fields" },
              h(FeatureEvidence, { feature: selectedRepresentative, onSelectTemplate: setSelectedTemplate }),
              h(ReviewEditor, { feature: selectedRepresentative, submission: reviewSubmissions[selectedReviewKey], onDismissFailed: dismissFailedReview, loading: approvalRefreshing || approvalInitialLoading, failureMessage: reviewFailureMessage(reviewSubmissions[selectedReviewKey] && reviewSubmissions[selectedReviewKey].error), onEditFailed: editFailedReview, onRetry: function () { reviewSender.current.retry(selectedReviewKey); }, selectedTemplate: selectedTemplate, onSave: saveReview, onOpenTrace: openTrace, onDirtyChange: setReviewDirty })))),
        view === "rules" && h(RuleLibrary, { rules: rules, reviewQueue: ruleReviewQueue, loading: ruleLoading, focusRuleId: ruleFocus, onOpenTrace: openTrace, onChanged: loadRules }),
        view === "nodeRisks" && h(NodeRiskPage, { catalog: nodeRiskCatalog, selected: selectedNodeRisk, onRefresh: loadNodeRisks, onMore: moreNodeRisks, onSelect: function (item) { selectNodeRisk(item).catch(function (reason) { setError(reason.message); }); }, onEvent: function (eventId, action) { return changeNodeEvent(eventId, action).catch(function (reason) { setError(reason.message); }); } }),
        view === "multiSource" && h(MultiSourcePage, { data: multiSourceData, onRefresh: function () { loadMultiSource().catch(function () {}); }, onSelect: function (entity) { selectMultiSourceEntity(entity).catch(function (reason) { setError(reason.message); }); }, onRule: function (rule, enabled) { changeMultiSourceRule(rule, enabled).catch(function (reason) { setError(reason.message); }); } }),
        view === "semanticLibrary" && h(SemanticLibraryPage, { catalog: riskSemanticCatalog, selectedId: selectedRiskSemanticId, versions: riskSemanticVersions, unclassified: unclassifiedRiskSemantics, onSelect: function (id) { selectRiskSemantic(id).catch(function (reason) { setError(reason.message); }); }, onRefresh: loadRiskSemantics, onSave: function (rule, content) { saveRiskSemantic(rule, content).catch(function (reason) { setError(reason.message); }); }, onPublish: function (rule) { publishRiskSemantic(rule).catch(function (reason) { setError(reason.message); }); }, onTest: api.testRiskSemantic }),
        view === "drainQuality" && h(DrainQualityPage, { data: drainQuality, onRefresh: loadDrainQuality, onImport: importCurrentTemplates, onAnnotate: annotateTemplate, onTemplateChange: changeTemplate, onTemplateRollback: rollbackTemplate, onProfile: changeDrainProfile, onConfigCreate: createDrainConfig, onConfigLoadVersion: loadDrainConfigVersion, onConfigSave: saveDrainConfig, onConfigValidate: validateDrainConfig, onConfigPublish: publishDrainConfig, onConfigRollback: rollbackDrainConfig, onSemanticCreate: createSemanticCandidate, onSemanticLoadVersion: loadSemanticDictionaryVersion, onSemanticSave: saveSemanticDictionary, onSemanticValidate: validateSemanticDictionary, onSemanticPublish: publishSemanticDictionary, onSemanticRollback: rollbackSemanticDictionary, onSemanticTest: testSemanticDictionary }),
        view === "streaming" && h(StreamingPage, { data: streamingData, onRefresh: function () { loadStreaming().catch(function (reason) { setError(reason.message); }); }, onResume: function (taskId) { return resumeStreamingTask(taskId).catch(function (reason) { setError(reason.message); throw reason; }); } }),
        view === "benchmarkCenter" && h(BenchmarkCenterPage, { data: benchmarkData, prompts: activePrompts, profiles: activeProfiles, onRefresh: loadBenchmark, onCreateRun: createBenchmarkRun, onSelectRun: loadBenchmark, onEvaluateGate: evaluateBenchmarkGate }),
        view === "runtime" && h(RuntimeCenterPage, { data: runtimeData, onRefresh: loadRuntime, onPreview: function () { return api.previewRuntimeRetention().then(loadRuntime); }, onExecute: function () { return api.executeRuntimeRetention().then(loadRuntime); }, onSavePolicy: function (payload) { return api.saveRuntimeRetention(payload).then(loadRuntime); } }),
        view === "releaseReadiness" && h(ReleaseReadinessPage, { data: releaseReadinessData, onRefresh: loadReleaseReadiness, onValidate: validateReleaseReadiness }),
        view === "settings" && h(BackendSettings, { onSaved: function () { setError(""); } }),
        view === "knowledgePackages" && h(KnowledgePackagesPage),
        view === "export" && h("section", { className: "surface export-surface" }, h("h2", null, "导出记录"), h("p", null, "导出包只包含人工批准或历史规则复用的脱敏特征，不包含原始日志和 RCA 结论。"), h("button", { className: "primary-button", disabled: !jobId || !(snapshot && snapshot.features || []).some(function (feature) { return feature.status === "approved"; }), onClick: function () { api.exportApproved(jobId).catch(function (reason) { setError(reason.message); }); } }, "导出已批准特征 JSON"))),
      h(Drawer, { title: drawer.type === "prompt" ? "Prompt 详情" : "Trace 详情", subtitle: drawer.item && (drawer.item.prompt_id || drawer.item.trace_id), item: drawer.item, onClose: function () { setDrawer({ type: null, item: null }); } }, drawerContent));
  }

  ReactDOM.createRoot(document.getElementById("root")).render(h(React.StrictMode, null, h(App)));
}());
