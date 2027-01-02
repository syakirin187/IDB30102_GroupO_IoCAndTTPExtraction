// 4-Tab Execution & Platform Policy modal, Workspace Save/Delete, Triage Overrides & Org Allowlist.

import {
  deleteAllowlistEntry,
  deleteWorkspaceCase,
  fetchAllowlist,
  fetchKbStatus,
  fetchLocalModels,
  fetchPlugins,
  fetchWorkspaceCase,
  fetchWorkspaceCases,
  postAllowlistEntry,
  postAllowlistImport,
  postPluginToggle,
  postTriageOverride,
  postWorkspaceCase,
} from "./api.js";
import { switchCorrelationScope } from "./graph.js";
import {
  $,
  ENGINE_META,
  actions,
  esc,
  extractErrorText,
  getSelectedVerifier,
  hidePopoverTip,
  markDirty,
  setLoading,
  state,
  toast,
  triggerBlobDownload,
} from "./state.js";

export function syncPolicyCards(mode) {
  state.policyMode = mode;
  const isExt = mode === "external";
  const isCustom = mode === "custom";
  $("policy-card-local").classList.toggle("active", !isExt && !isCustom);
  $("policy-card-custom")?.classList.toggle("active", isCustom);
  $("policy-card-external").classList.toggle("active", isExt);
  $("policy-custom-panel")?.classList.toggle("hidden", !isCustom);
  $("policy-external-panel").classList.toggle("hidden", !isExt);
}

export function updatePrivacyUI() {
  const verifier = getSelectedVerifier();
  const isCloud = verifier === "hybrid_llm";
  const meta = ENGINE_META[verifier] || ENGINE_META.tfidf;
  $("engine-caption").textContent = meta.caption;
  $("mode-d-egress").classList.toggle("hidden", !isCloud);

  const hasSession = Boolean(state.sessionApiKey);
  const hasEnv = Boolean(state.health.openrouter_key_configured);

  const eBadge = $("egress-key-badge");
  if (hasSession) {
    eBadge.textContent = "✓ Session key active";
    eBadge.classList.remove("warn");
  } else if (hasEnv) {
    eBadge.textContent = "✓ Server .env ready";
    eBadge.classList.remove("warn");
  } else {
    eBadge.textContent = "Key required";
    eBadge.classList.add("warn");
  }

  const vBadge = $("vault-status-badge");
  if (hasSession) {
    vBadge.className = "badge amber";
    vBadge.textContent = "Session credential active (memory only)";
  } else if (hasEnv) {
    vBadge.className = "badge emerald";
    vBadge.textContent = "✓ Server .env configured";
  } else {
    vBadge.className = "badge sky";
    vBadge.textContent = "No credential configured — Local only";
  }

  const pill = $("global-status-pill");
  const text = $("global-status-text");
  const k = state.analysis?.kpis || {};
  const allOk =
    !state.analysis ||
    ((k.stix_schema_errors ?? 1) === 0 && Boolean(state.analysis.yara_x_compiled) && Boolean(state.analysis.sigma_compiled));

  if (isCloud) {
    pill.className = "status-pill cloud";
    text.textContent = "External Hybrid · Opt-In";
  } else if (!allOk) {
    pill.className = "status-pill err";
    text.textContent = "Check Compiler Gate";
  } else {
    pill.className = "status-pill ok";
    text.textContent = "Local Air-Gapped · 0 Errors";
  }
}

export function populateVaultAllowlist() {
  const models = state.health.allowed_free_models || [];
  $("vault-model-list").innerHTML = models.map((m) => `<li>${esc(m)}<span>$0/M FREE</span></li>`).join("");
}

export function rebuildAdvisorySelects() {
  const groups = new Map();
  if (state.workspaceCases.length) {
    groups.set(
      "Saved Workspace Cases",
      state.workspaceCases.map((c) => ({
        value: `ws::${c.case_id}`,
        label: `${c.title || c.doc_id}${c.tags?.length ? ` [${c.tags.join(", ")}]` : ""}`,
      }))
    );
  }
  state.catalog.forEach((a) => {
    if (!groups.has(a.group_label)) groups.set(a.group_label, []);
    groups.get(a.group_label).push({
      value: a.doc_id,
      label: `${a.doc_id}${a.group === "holdout_non_cisa" ? ` · ${a.agency}` : ""}`,
    });
  });
  const optsHtml = Array.from(groups.entries())
    .map(
      ([gLabel, items]) =>
        `<optgroup label="${esc(gLabel)} (${items.length})">${items
          .map((i) => `<option value="${esc(i.value)}">${esc(i.label)}</option>`)
          .join("")}</optgroup>`
    )
    .join("");
  $("top-advisory-select").innerHTML = optsHtml;
  $("rail-advisory-select").innerHTML = optsHtml;
  const selVal = state.currentCaseId ? `ws::${state.currentCaseId}` : state.currentDocId;
  if (selVal) {
    $("top-advisory-select").value = selVal;
    $("rail-advisory-select").value = selVal;
  }
}

export function updateAdvisoryMetaHint(docId) {
  const item = state.catalog.find((a) => a.doc_id === docId);
  $("selected-advisory-meta").textContent = item
    ? `${item.group_label} · ${item.agency} · ${(item.size_bytes / 1024).toFixed(1)} KB`
    : "";
}

export async function loadWorkspaceCases() {
  try {
    const res = await fetchWorkspaceCases();
    if (!res.ok) return;
    const data = await res.json();
    state.workspaceCases = data.cases || [];
    if (state.catalog.length) rebuildAdvisorySelects();
  } catch {
    // non-fatal during cold boot
  }
}

export async function loadWorkspaceCase(caseId) {
  setLoading(true);
  try {
    const res = await fetchWorkspaceCase(caseId);
    if (!res.ok) throw new Error(await extractErrorText(res));
    const c = await res.json();
    state.currentCaseId = caseId;
    state.currentDocId = c.doc_id;
    $("btn-delete-ws-case")?.classList.remove("hidden");
    $("selected-advisory-meta").textContent = `Workspace Case · ${c.source_type} · ${c.tags?.join(", ") || "no tags"}`;
    if (c.result && c.result.doc_id) {
      actions.applyAnalysisPayload?.(c.result);
    }
    $("top-advisory-select").value = `ws::${caseId}`;
    $("rail-advisory-select").value = `ws::${caseId}`;
    toast(`Opened workspace case: ${c.title || c.doc_id}`);
  } catch (err) {
    toast(`Workspace load failed: ${err.message}`, true);
  } finally {
    setLoading(false);
  }
}

export async function saveCurrentToWorkspace() {
  if (!state.analysis) {
    toast("Run analysis before saving to workspace.", true);
    return;
  }
  const tagsRaw = ($("ws-save-tags")?.value || "").trim();
  const tags = tagsRaw ? tagsRaw.split(",").map((t) => t.trim()).filter(Boolean) : [];
  try {
    const res = await postWorkspaceCase({
      doc_id: state.analysis.doc_id,
      title: state.analysis.doc_id,
      source_type: state.inputMode,
      tags,
      raw_text: state.analysis.raw_text || "",
      result: state.analysis,
    });
    if (!res.ok) throw new Error(await extractErrorText(res));
    const saved = await res.json();
    state.currentCaseId = saved.case_id;
    await loadWorkspaceCases();
    $("btn-delete-ws-case")?.classList.remove("hidden");
    toast(`Saved "${saved.doc_id}" to Workspace`);
    if (state.corrScope === "live") state.corrDataLive = null;
  } catch (err) {
    toast(`Save failed: ${err.message}`, true);
  }
}

export async function deleteCurrentWorkspaceCase() {
  if (!state.currentCaseId) return;
  const cid = state.currentCaseId;
  try {
    const res = await deleteWorkspaceCase(cid);
    if (!res.ok) throw new Error(await extractErrorText(res));
    state.currentCaseId = null;
    $("btn-delete-ws-case")?.classList.add("hidden");
    await loadWorkspaceCases();
    if (state.corrScope === "live") switchCorrelationScope("live");
    toast("Deleted workspace case");
    if (state.catalog[0]) actions.runSavedAnalysis?.(state.catalog[0].doc_id, true);
  } catch (err) {
    toast(`Delete failed: ${err.message}`, true);
  }
}

export async function refreshAfterMutation() {
  if (state.currentCaseId) {
    await loadWorkspaceCase(state.currentCaseId);
  } else if (state.inputMode === "paste") {
    await actions.runPasteAnalysis?.();
  } else if (state.inputMode === "upload" && state.uploadedFile) {
    await actions.runUploadAnalysis?.();
  } else {
    await actions.runSavedAnalysis?.(state.currentDocId, false);
  }
}

export async function submitTriage(entityType, entityKey, status, note = "") {
  if (!state.analysis) return;
  try {
    const res = await postTriageOverride({
      doc_id: state.analysis.doc_id,
      entity_type: entityType,
      entity_key: entityKey,
      status,
      note,
    });
    if (!res.ok) throw new Error(await extractErrorText(res));
    toast(`Saved override: ${entityKey} → ${status}`);
    await refreshAfterMutation();
  } catch (err) {
    toast(`Triage save failed: ${err.message}`, true);
  }
}

export async function addAllowlistFromIoC(value, iocType) {
  const kind =
    iocType === "ipv4" || iocType === "ipv6"
      ? "ip"
      : iocType === "md5" || iocType === "sha1" || iocType === "sha256"
      ? "hash"
      : iocType === "url"
      ? "url"
      : "domain";
  try {
    const res = await postAllowlistEntry({
      value,
      kind,
      reason: `Added from ${state.analysis?.doc_id || "advisory"} triage`,
    });
    if (!res.ok) throw new Error(await extractErrorText(res));
    toast(`Added ${value} to Org Allowlist`);
    await refreshAfterMutation();
  } catch (err) {
    toast(`Allowlist failed: ${err.message}`, true);
  }
}

export async function switchModalTab(tab) {
  state.activeModalTab = tab;
  document.querySelectorAll("[data-mtab]").forEach((b) => b.classList.toggle("active", b.dataset.mtab === tab));
  document.querySelectorAll(".modal-pane").forEach((p) => p.classList.toggle("active", p.id === `mpane-${tab}`));
  if (tab === "plugins") await loadPluginsTab();
  if (tab === "allowlist") await loadAllowlistTab();
  if (tab === "kb") await loadKbTab();
}

export async function detectLocalLlms() {
  const list = $("local-models-list");
  list.innerHTML = '<span class="meta-hint">Probing 127.0.0.1:11434 &amp; :1234…</span>';
  try {
    const res = await fetchLocalModels();
    const data = await res.json();
    const chips = [];
    for (const prov of [data.ollama, data.lmstudio]) {
      if (!prov || !prov.available) continue;
      (prov.models || []).forEach((m) => {
        chips.push(`<button type="button" class="model-chip" data-prov-url="${esc(prov.base_url)}" data-prov-model="${esc(m)}">${esc(prov.label)}: ${esc(m)}</button>`);
      });
    }
    if (!chips.length) {
      list.innerHTML = '<span class="meta-hint">No local Ollama/LM Studio server detected on localhost — enter a custom OpenAI-compatible URL below.</span>';
      return;
    }
    list.innerHTML = chips.join("");
    list.querySelectorAll("[data-prov-model]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("custom-base-url").value = btn.getAttribute("data-prov-url");
        $("custom-model-name").value = btn.getAttribute("data-prov-model");
      });
    });
  } catch {
    list.innerHTML = '<span class="meta-hint">Local probe unavailable.</span>';
  }
}

export async function loadPluginsTab() {
  try {
    const res = await fetchPlugins();
    const data = await res.json();
    state.plugins = data.plugins || [];
    $("plugins-list").innerHTML = state.plugins
      .map(
        (p) => `<div class="plugin-card">
          <div class="plugin-card-main">
            <div class="plugin-card-title">
              <span>${esc(p.name)}</span>
              <span class="badge sky">${esc(p.kind)}</span>
              <span class="badge emerald">v${esc(p.version)}</span>
            </div>
            <div class="plugin-card-desc">${esc(p.description)}</div>
            ${p.error ? `<div class="plugin-err">Error: ${esc(p.error)}</div>` : ""}
          </div>
          ${p.error ? '<span class="badge rose">Failed</span>' : `<input type="checkbox" class="toggle-cb" data-plugin-toggle="${esc(p.plugin_id)}" ${p.enabled ? "checked" : ""} />`}
        </div>`
      )
      .join("");
    $("plugins-list").querySelectorAll("[data-plugin-toggle]").forEach((cb) => {
      cb.addEventListener("change", async () => {
        const pid = cb.getAttribute("data-plugin-toggle");
        const r = await postPluginToggle(pid, cb.checked);
        if (r.ok) {
          toast(`Plugin ${pid} ${cb.checked ? "enabled" : "disabled"}`);
          await refreshAfterMutation();
        }
      });
    });
  } catch (err) {
    $("plugins-list").innerHTML = `<div class="empty-state">Failed to load plugins: ${esc(err.message)}</div>`;
  }
}

export async function loadAllowlistTab() {
  try {
    const res = await fetchAllowlist();
    const data = await res.json();
    state.allowlistEntries = data.entries || [];
    $("allowlist-count").textContent = `${state.allowlistEntries.length} entries`;
    if (!state.allowlistEntries.length) {
      $("allowlist-table").innerHTML = '<div class="empty-state">No organization allowlist entries configured.</div>';
      return;
    }
    $("allowlist-table").innerHTML = `<table class="data-table"><thead><tr><th>Kind</th><th>Value</th><th>Reason</th><th></th></tr></thead><tbody>${state.allowlistEntries
      .map(
        (e) => `<tr>
          <td><span class="badge sky">${esc(e.kind)}</span></td>
          <td class="val-mono">${esc(e.value)}</td>
          <td class="reason-text">${esc(e.reason || "")}</td>
          <td class="nowrap"><button type="button" class="tri-btn sup" data-del-allow="${e.id}">Delete</button></td>
        </tr>`
      )
      .join("")}</tbody></table>`;
    $("allowlist-table").querySelectorAll("[data-del-allow]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-del-allow");
        await deleteAllowlistEntry(id);
        await loadAllowlistTab();
        await refreshAfterMutation();
        toast("Removed allowlist entry");
      });
    });
  } catch (err) {
    $("allowlist-table").innerHTML = `<div class="empty-state">Failed to load allowlist: ${esc(err.message)}</div>`;
  }
}

export async function loadKbTab() {
  try {
    const res = await fetchKbStatus();
    const data = await res.json();
    $("kb-status-grid").innerHTML = (data.items || [])
      .map(
        (it) => `<div class="kb-card">
          <div class="kb-card-head">
            <span>${esc(it.name)}</span>
            <span class="badge ${it.exists ? "emerald" : "amber"}">${it.exists ? "Ready" : "Missing"}</span>
          </div>
          <div class="kb-card-meta">${esc(it.count_label)}</div>
          <div class="kb-card-meta">${it.size_bytes ? `${(it.size_bytes / 1024 / 1024).toFixed(2)} MB` : "Package-managed"}${it.last_modified ? ` · Updated ${esc(it.last_modified)}` : ""}</div>
          <div class="kb-card-path">${esc(it.path)}</div>
        </div>`
      )
      .join("");
  } catch (err) {
    $("kb-status-grid").innerHTML = `<div class="empty-state">Failed to load KB status: ${esc(err.message)}</div>`;
  }
}

export function openModal(id) {
  hidePopoverTip();
  if (id === "settings-modal") {
    const v = getSelectedVerifier();
    syncPolicyCards(v === "hybrid_llm" ? "external" : v === "custom_llm" ? "custom" : state.policyMode);
    switchModalTab(state.activeModalTab || "exec");
  }
  $(id).classList.remove("hidden");
}

export function closeTopModal() {
  if (!$("settings-modal").classList.contains("hidden")) {
    $("settings-modal").classList.add("hidden");
    return true;
  }
  if (!$("engine-modal").classList.contains("hidden")) {
    $("engine-modal").classList.add("hidden");
    return true;
  }
  return false;
}

export function bindPlatformModalEvents() {
  $("btn-open-settings").addEventListener("click", () => openModal("settings-modal"));
  $("btn-configure-key-inline").addEventListener("click", () => {
    syncPolicyCards("external");
    openModal("settings-modal");
  });
  $("btn-close-settings").addEventListener("click", () => $("settings-modal").classList.add("hidden"));
  $("btn-engine-info").addEventListener("click", () => openModal("engine-modal"));
  $("btn-close-engine").addEventListener("click", () => $("engine-modal").classList.add("hidden"));
  [$("settings-modal"), $("engine-modal")].forEach((m) =>
    m.addEventListener("click", (e) => {
      if (e.target === m) m.classList.add("hidden");
    })
  );
  $("policy-card-local").addEventListener("click", () => syncPolicyCards("local"));
  $("policy-card-custom")?.addEventListener("click", () => syncPolicyCards("custom"));
  $("policy-card-external").addEventListener("click", () => syncPolicyCards("external"));
  document.querySelectorAll("[data-mtab]").forEach((b) => {
    b.addEventListener("click", () => switchModalTab(b.dataset.mtab));
  });
  $("btn-detect-local-llms")?.addEventListener("click", detectLocalLlms);
  $("btn-apply-custom-provider")?.addEventListener("click", () => {
    const baseUrl = ($("custom-base-url")?.value || "").trim();
    const model = ($("custom-model-name")?.value || "").trim();
    const apiKey = ($("custom-api-key")?.value || "").trim();
    if (!baseUrl || !model) {
      toast("Enter Base URL and Model Name.", true);
      return;
    }
    state.customProvider = { base_url: baseUrl, model, api_key: apiKey };
    $("verifier-select").value = "custom_llm";
    $("custom-provider-status").textContent = `Active: ${model}`;
    updatePrivacyUI();
    markDirty(true);
    toast(`Configured custom provider: ${model}`);
  });
  $("allowlist-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const value = $("allowlist-value").value.trim();
    const kind = $("allowlist-kind").value;
    const reason = $("allowlist-reason").value.trim();
    try {
      const res = await postAllowlistEntry({ value, kind, reason });
      if (!res.ok) throw new Error(await extractErrorText(res));
      $("allowlist-value").value = "";
      $("allowlist-reason").value = "";
      await loadAllowlistTab();
      await refreshAfterMutation();
      toast(`Added ${value} to Org Allowlist`);
    } catch (err) {
      toast(err.message, true);
    }
  });
  $("btn-export-allowlist")?.addEventListener("click", () => {
    triggerBlobDownload(
      new Blob([JSON.stringify(state.allowlistEntries || [], null, 2)], { type: "application/json" }),
      "cti_verify_org_allowlist.json"
    );
  });
  $("allowlist-import-file")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const entries = JSON.parse(await file.text());
      const res = await postAllowlistImport(Array.isArray(entries) ? entries : []);
      if (!res.ok) throw new Error(await extractErrorText(res));
      const info = await res.json();
      await loadAllowlistTab();
      await refreshAfterMutation();
      toast(`Imported ${info.imported} allowlist entries`);
    } catch (err) {
      toast(`Import failed: ${err.message}`, true);
    } finally {
      e.target.value = "";
    }
  });
  $("btn-toggle-pw").addEventListener("click", () => {
    const inp = $("vault-key-input");
    inp.type = inp.type === "password" ? "text" : "password";
  });
  $("btn-apply-session-key").addEventListener("click", () => {
    const val = $("vault-key-input").value.trim();
    state.sessionApiKey = val;
    updatePrivacyUI();
    toast(val ? "Session credential applied (memory only)" : "Cleared session credential");
  });
  $("btn-clear-session-key").addEventListener("click", () => {
    state.sessionApiKey = "";
    $("vault-key-input").value = "";
    updatePrivacyUI();
    toast("Session credential cleared");
  });
}
