// Fetch wrappers for all CTI-Verify /api/v1/* endpoints.

const JSON_HEADERS = { "Content-Type": "application/json" };

export function fetchHealth() {
  return fetch("/api/v1/health");
}

export function fetchCatalog() {
  return fetch("/api/v1/advisories");
}

export function fetchAdvisoryAnalysis(docId, queryString, signal) {
  return fetch(`/api/v1/advisories/${encodeURIComponent(docId)}?${queryString}`, { signal });
}

export function fetchAdvisoryCasePack(docId, queryString) {
  return fetch(`/api/v1/advisories/${encodeURIComponent(docId)}/case-pack?${queryString}`);
}

export function postAnalyze(payload, signal) {
  return fetch("/api/v1/analyze", {
    method: "POST",
    signal,
    headers: JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

export function postAnalyzeCasePack(payload) {
  return fetch("/api/v1/analyze/case-pack", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

export function postAnalyzeFile(formData, signal) {
  return fetch("/api/v1/analyze/file", { method: "POST", body: formData, signal });
}

export function fetchBenchmarks() {
  return fetch("/api/v1/benchmarks");
}

export function fetchCorrelation(scope) {
  return fetch(`/api/v1/correlation?scope=${encodeURIComponent(scope)}`);
}

export function fetchWorkspaceCases() {
  return fetch("/api/v1/workspace/cases");
}

export function fetchWorkspaceCase(caseId) {
  return fetch(`/api/v1/workspace/cases/${encodeURIComponent(caseId)}`);
}

export function postWorkspaceCase(payload) {
  return fetch("/api/v1/workspace/cases", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

export function deleteWorkspaceCase(caseId) {
  return fetch(`/api/v1/workspace/cases/${encodeURIComponent(caseId)}`, { method: "DELETE" });
}

export function postTriageOverride(payload) {
  return fetch("/api/v1/workspace/triage", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

export function fetchAllowlist() {
  return fetch("/api/v1/workspace/allowlist");
}

export function postAllowlistEntry(payload) {
  return fetch("/api/v1/workspace/allowlist", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

export function postAllowlistImport(entries) {
  return fetch("/api/v1/workspace/allowlist/import", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ entries }),
  });
}

export function deleteAllowlistEntry(entryId) {
  return fetch(`/api/v1/workspace/allowlist/${encodeURIComponent(entryId)}`, { method: "DELETE" });
}

export function fetchPlugins() {
  return fetch("/api/v1/plugins");
}

export function postPluginToggle(pluginId, enabled) {
  return fetch(`/api/v1/plugins/${encodeURIComponent(pluginId)}/toggle`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ enabled }),
  });
}

export function postSoarPush(webhookUrl, payload) {
  return fetch("/api/v1/plugins/soar_webhook/push", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ webhook_url: webhookUrl, payload }),
  });
}

export function fetchLocalModels() {
  return fetch("/api/v1/providers/local-models");
}

export function fetchKbStatus() {
  return fetch("/api/v1/kb/status");
}
