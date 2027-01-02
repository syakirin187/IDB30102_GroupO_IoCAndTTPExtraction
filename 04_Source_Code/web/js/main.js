// Top-level bootstrap, hash routing, A <-> B navigation, rail/shortcut wiring & analysis orchestration.

import {
  fetchAdvisoryAnalysis,
  fetchAdvisoryCasePack,
  fetchBenchmarks,
  fetchCatalog,
  fetchHealth,
  postAnalyze,
  postAnalyzeCasePack,
  postAnalyzeFile,
  postSoarPush,
} from "./api.js";
import {
  initCorrelationGraph,
  initGraphs,
  scheduleGraphRedraw,
  switchCorrelationScope,
  syncCorrelationToActiveDoc,
} from "./graph.js";
import {
  addAllowlistFromIoC,
  bindPlatformModalEvents,
  closeTopModal,
  deleteCurrentWorkspaceCase,
  loadWorkspaceCase,
  loadWorkspaceCases,
  openModal,
  populateVaultAllowlist,
  rebuildAdvisorySelects,
  saveCurrentToWorkspace,
  submitTriage,
  syncPolicyCards,
  updateAdvisoryMetaHint,
  updatePrivacyUI,
} from "./platform_modal.js";
import {
  $,
  ALLOWED_UPLOAD_EXTS,
  TIPS,
  VALID_VIEWS,
  actions,
  beginFetchSignal,
  copyText,
  esc,
  extractErrorText,
  getControls,
  getSelectedVerifier,
  hidePopoverTip,
  markDirty,
  setDisconnectBanner,
  setInlineError,
  setLoading,
  state,
  toast,
  triggerBlobDownload,
  updateTopCollapsedPill,
} from "./state.js";
import { bindThemeSwitcher } from "./themes.js";
import {
  bindStressDelegation,
  getActiveCodePayload,
  pivotProseMarkToRow,
  renderAuditTable,
  renderBenchmarksView,
  renderCodeViewer,
  renderEngineModalTable,
  renderEvidenceView,
  renderOverrideBanners,
  renderRulesView,
  renderStressView,
} from "./views.js";

function parseHash() {
  const h = (location.hash || "").replace(/^#/, "");
  const params = new URLSearchParams(h);
  const view = params.get("view");
  const doc = params.get("doc");
  return {
    view: view && VALID_VIEWS.has(view) ? view : "evidence",
    doc: doc || null,
  };
}

function pushHash(view, docId, replace = false) {
  const next = `#view=${encodeURIComponent(view)}&doc=${encodeURIComponent(docId || state.currentDocId)}`;
  if (location.hash === next) return;
  if (replace) history.replaceState({ view, doc: docId || state.currentDocId }, "", next);
  else history.pushState({ view, doc: docId || state.currentDocId }, "", next);
}

function pushReturnOrigin(label) {
  state.returnOrigin = {
    view: state.activeView,
    label,
    rightTab: state.activeRightTab,
    filterQuery: $("audit-search")?.value || "",
    proseScroll: $("prose-container")?.scrollTop || 0,
    tableScroll: $("audit-table-body")?.scrollTop || 0,
  };
  renderReturnPills();
}

function renderReturnPills() {
  const o = state.returnOrigin;
  const evBtn = $("back-origin-evidence");
  const grBtn = $("back-origin-graph");
  evBtn.classList.add("hidden");
  grBtn.classList.add("hidden");
  if (!o) return;
  if (state.activeView === "evidence" && o.view !== "evidence") {
    evBtn.textContent = `← Back to ${o.label}`;
    evBtn.classList.remove("hidden");
  } else if (state.activeView === "graph" && o.view !== "graph") {
    grBtn.textContent = `← Back to ${o.label}`;
    grBtn.classList.remove("hidden");
  }
}

function restoreReturnOrigin() {
  const o = state.returnOrigin;
  if (!o) return;
  state.returnOrigin = null;
  renderReturnPills();
  state.activeRightTab = o.rightTab || state.activeRightTab;
  document.querySelectorAll("[data-rtab]").forEach((x) => x.classList.toggle("active", x.dataset.rtab === state.activeRightTab));
  $("audit-search").value = o.filterQuery || "";
  switchView(o.view, false);
  if (o.view === "evidence") {
    renderAuditTable();
    clearTimeout(state.scrollRestoreTimer);
    state.scrollRestoreTimer = setTimeout(() => {
      $("prose-container").scrollTop = o.proseScroll || 0;
      $("audit-table-body").scrollTop = o.tableScroll || 0;
    }, 30);
  }
}

function initTooltips() {
  const pop = $("popover-tip");
  let pinnedBtn = null;

  function showTip(btn) {
    const info = TIPS[btn.dataset.tipKey];
    if (!info) return;
    pop.innerHTML = `<strong>${esc(info.title)}</strong>${esc(info.body)}`;
    pop.classList.remove("hidden");
    const r = btn.getBoundingClientRect();
    const pw = pop.offsetWidth;
    const ph = pop.offsetHeight;
    let left = r.left + r.width / 2 - pw / 2;
    let top = r.bottom + 8;
    if (left < 10) left = 10;
    if (left + pw > window.innerWidth - 10) left = window.innerWidth - pw - 10;
    if (top + ph > window.innerHeight - 10) top = r.top - ph - 8;
    if (top < 10) top = 10;
    pop.style.left = `${left}px`;
    pop.style.top = `${top}px`;
  }

  function hideTip() {
    pop.classList.add("hidden");
    pinnedBtn = null;
  }

  document.addEventListener("mouseover", (e) => {
    const btn = e.target.closest?.(".tip-trigger");
    if (btn && !pinnedBtn) showTip(btn);
  });
  document.addEventListener("mouseout", (e) => {
    const btn = e.target.closest?.(".tip-trigger");
    if (btn && !pinnedBtn) hideTip();
  });
  document.addEventListener("click", (e) => {
    const btn = e.target.closest?.(".tip-trigger");
    if (btn) {
      e.preventDefault();
      e.stopPropagation();
      if (pinnedBtn === btn) hideTip();
      else {
        pinnedBtn = btn;
        showTip(btn);
      }
    } else if (pinnedBtn) {
      hideTip();
    }
  });
  window.addEventListener("scroll", hideTip, true);
}

function switchView(view, recordHistory = true) {
  if (!VALID_VIEWS.has(view)) view = "evidence";
  if (state.activeView === "evidence") {
    state.evidenceScroll = {
      prose: $("prose-container")?.scrollTop || 0,
      table: $("audit-table-body")?.scrollTop || 0,
    };
  }
  hidePopoverTip();
  state.activeView = view;
  document.querySelectorAll(".view-tab").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  document.querySelectorAll(".view").forEach((v) => {
    const isAct = v.id === `view-${view}`;
    v.classList.toggle("active", isAct);
    if (isAct && (view === "graph" || view === "correlation")) {
      v.scrollLeft = 0;
      v.scrollTop = 0;
    }
  });
  const stageEl = document.querySelector(".stage");
  if (stageEl) stageEl.scrollLeft = 0;

  renderReturnPills();
  if (recordHistory) pushHash(view, state.currentDocId);

  if (view === "evidence") {
    clearTimeout(state.scrollRestoreTimer);
    state.scrollRestoreTimer = setTimeout(() => {
      if ($("prose-container")) $("prose-container").scrollTop = state.evidenceScroll.prose;
      if ($("audit-table-body")) $("audit-table-body").scrollTop = state.evidenceScroll.table;
    }, 20);
  } else if (view === "graph" && state.analysis?.graph_data) {
    if (!state.threatGraph.hasData()) state.threatGraph.render(state.analysis.graph_data);
    state.threatGraph.ensureVisibleAndCenter();
  } else if (view === "correlation") {
    initCorrelationGraph();
  } else if (view === "benchmarks" || view === "stress") {
    ensureBenchmarks();
  }
  if (view !== "correlation" && state.corrGraph) state.corrGraph.pauseOverlay();
  else if (view === "correlation" && state.corrGraph) state.corrGraph.resumeOverlay();
  if (view !== "graph" && state.threatGraph) state.threatGraph.pauseOverlay();
  else if (view === "graph" && state.threatGraph) state.threatGraph.resumeOverlay();
}

async function loadHealth() {
  try {
    const res = await fetchHealth();
    if (res.ok) {
      state.health = await res.json();
      setDisconnectBanner(false);
      populateVaultAllowlist();
      updatePrivacyUI();
    }
  } catch {
    setDisconnectBanner(true);
  }
}

async function loadCatalog() {
  const res = await fetchCatalog();
  if (!res.ok) throw new Error(`Catalog load failed (${res.status})`);
  const data = await res.json();
  setDisconnectBanner(false);
  state.catalog = data.advisories || [];
  rebuildAdvisorySelects();

  const hashDoc = parseHash().doc;
  const preferred =
    (hashDoc && state.catalog.find((a) => a.doc_id === hashDoc)) ||
    state.catalog.find((a) => a.doc_id === "AA24-109A_akira") ||
    state.catalog[0];
  if (preferred) {
    state.currentDocId = preferred.doc_id;
    $("top-advisory-select").value = preferred.doc_id;
    $("rail-advisory-select").value = preferred.doc_id;
    updateAdvisoryMetaHint(preferred.doc_id);
  }
}

function applyAnalysisPayload(data) {
  setDisconnectBanner(false);
  setInlineError("paste-error", "");
  setInlineError("upload-error", "");
  state.analysis = data;
  markDirty(false);
  $("tg-title").textContent = `${data.doc_id} — Threat Graph`;
  renderOverrideBanners(data);
  renderEvidenceView(data);
  renderRulesView(data);
  state.threatGraph.render(data.graph_data);
  if (state.activeView === "correlation" && state.corrInitialized) {
    syncCorrelationToActiveDoc();
  }
}

async function runSavedAnalysis(docId = state.currentDocId, pushHistory = true) {
  const ctrl = getControls();
  const qs = new URLSearchParams({
    verifier: ctrl.verifier,
    blind_mode: String(ctrl.blind_mode),
    soft_flag_shared_infra: String(ctrl.soft_flag_shared_infra),
    enable_lolrmm: String(ctrl.enable_lolrmm),
  });
  const signal = beginFetchSignal();
  setLoading(true);
  try {
    const res = await fetchAdvisoryAnalysis(docId, qs.toString(), signal);
    if (!res.ok) throw new Error(await extractErrorText(res));
    const data = await res.json();
    state.currentDocId = docId;
    $("top-advisory-select").value = docId;
    $("rail-advisory-select").value = docId;
    updateAdvisoryMetaHint(docId);
    applyAnalysisPayload(data);
    if (pushHistory) pushHash(state.activeView, docId);
  } catch (err) {
    if (err.name === "AbortError") return;
    if (err instanceof TypeError) setDisconnectBanner(true);
    toast(`Analysis error: ${err.message}`, true);
  } finally {
    if (state.activeAbort?.signal === signal) setLoading(false);
  }
}

async function runPasteAnalysis() {
  const text = $("paste-text").value.trim();
  if (!text) {
    setInlineError("paste-error", "Paste threat intelligence prose before running analysis.");
    return;
  }
  setInlineError("paste-error", "");
  const ctrl = getControls();
  const signal = beginFetchSignal();
  setLoading(true);
  try {
    const res = await postAnalyze(
      {
        doc_id: $("paste-doc-id").value.trim() || "custom_threat_note",
        text,
        verifier: ctrl.verifier,
        blind_mode: ctrl.blind_mode,
        soft_flag_shared_infra: ctrl.soft_flag_shared_infra,
        enable_lolrmm: ctrl.enable_lolrmm,
        openrouter_api_key: ctrl.openrouter_api_key,
        custom_provider: ctrl.custom_provider,
      },
      signal
    );
    if (!res.ok) {
      const msg = await extractErrorText(res);
      setInlineError("paste-error", msg);
      toast(msg, true);
      return;
    }
    applyAnalysisPayload(await res.json());
    toast("Custom threat prose analyzed.");
  } catch (err) {
    if (err.name === "AbortError") return;
    if (err instanceof TypeError) setDisconnectBanner(true);
    setInlineError("paste-error", err.message);
    toast(`Paste analysis failed: ${err.message}`, true);
  } finally {
    if (state.activeAbort?.signal === signal) setLoading(false);
  }
}

function handleSelectedUploadFile(file) {
  setInlineError("upload-error", "");
  if (!file) {
    state.uploadedFile = null;
    $("upload-file-pill").classList.add("hidden");
    $("upload-label").textContent = "Drop PDF, HTML, MD, or TXT";
    updateTopCollapsedPill();
    return;
  }
  const dotIdx = file.name.lastIndexOf(".");
  const ext = dotIdx >= 0 ? file.name.slice(dotIdx).toLowerCase() : "";
  if (!ALLOWED_UPLOAD_EXTS.includes(ext)) {
    state.uploadedFile = null;
    $("upload-file").value = "";
    $("upload-file-pill").classList.add("hidden");
    $("upload-label").textContent = "Drop PDF, HTML, MD, or TXT";
    const msg = `Unsupported file format '${ext || "unknown"}'. Upload a .pdf, .txt, .md, or .html threat report.`;
    setInlineError("upload-error", msg);
    toast(msg, true);
    updateTopCollapsedPill();
    return;
  }
  state.uploadedFile = file;
  $("upload-file-name").textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
  $("upload-file-pill").classList.remove("hidden");
  $("upload-label").textContent = "Replace uploaded file";
  updateTopCollapsedPill();
}

async function runUploadAnalysis() {
  if (!state.uploadedFile) {
    setInlineError("upload-error", "Select a .pdf, .txt, .md, or .html file to analyze.");
    return;
  }
  setInlineError("upload-error", "");
  const ctrl = getControls();
  const fd = new FormData();
  fd.append("file", state.uploadedFile);
  fd.append("verifier", ctrl.verifier);
  fd.append("blind_mode", String(ctrl.blind_mode));
  fd.append("soft_flag_shared_infra", String(ctrl.soft_flag_shared_infra));
  fd.append("enable_lolrmm", String(ctrl.enable_lolrmm));
  if (ctrl.openrouter_api_key) fd.append("openrouter_api_key", ctrl.openrouter_api_key);
  const signal = beginFetchSignal();
  setLoading(true);
  try {
    const res = await postAnalyzeFile(fd, signal);
    if (!res.ok) {
      const msg = await extractErrorText(res);
      setInlineError("upload-error", msg);
      toast(msg, true);
      return;
    }
    applyAnalysisPayload(await res.json());
    toast(`Analyzed ${state.uploadedFile.name}`);
  } catch (err) {
    if (err.name === "AbortError") return;
    if (err instanceof TypeError) setDisconnectBanner(true);
    setInlineError("upload-error", err.message);
    toast(`Upload failed: ${err.message}`, true);
  } finally {
    if (state.activeAbort?.signal === signal) setLoading(false);
  }
}

async function ensureBenchmarks() {
  if (state.benchmarks) {
    if (!state.benchmarksRendered) renderBenchmarksView(state.benchmarks);
    if (!state.stressRendered) renderStressView(state.benchmarks);
    return state.benchmarks;
  }
  if (state.benchmarksPromise) return state.benchmarksPromise;
  state.benchmarksPromise = (async () => {
    try {
      const res = await fetchBenchmarks();
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.benchmarks = await res.json();
      setDisconnectBanner(false);
      renderBenchmarksView(state.benchmarks);
      renderStressView(state.benchmarks);
      return state.benchmarks;
    } catch (err) {
      if (err instanceof TypeError) setDisconnectBanner(true);
      toast(`Failed to load benchmarks: ${err.message}`, true);
      return null;
    } finally {
      state.benchmarksPromise = null;
    }
  })();
  return state.benchmarksPromise;
}

async function downloadCasePack() {
  const ctrl = getControls();
  setLoading(true);
  try {
    if (state.inputMode === "saved") {
      const qs = new URLSearchParams({ verifier: ctrl.verifier, blind_mode: String(ctrl.blind_mode) });
      const res = await fetchAdvisoryCasePack(state.currentDocId, qs.toString());
      if (!res.ok) throw new Error(await extractErrorText(res));
      triggerBlobDownload(await res.blob(), `${state.currentDocId}_case_pack.zip`);
      toast(`Downloaded ${state.currentDocId}_case_pack.zip`);
      return;
    }
    if (state.inputMode === "paste") {
      const text = $("paste-text").value.trim();
      if (!text) {
        setInlineError("paste-error", "Paste threat intelligence prose before exporting.");
        return;
      }
      const docId = $("paste-doc-id").value.trim() || "custom_threat_note";
      const res = await postAnalyzeCasePack({
        doc_id: docId,
        text,
        verifier: ctrl.verifier,
        blind_mode: ctrl.blind_mode,
        soft_flag_shared_infra: ctrl.soft_flag_shared_infra,
        enable_lolrmm: ctrl.enable_lolrmm,
        openrouter_api_key: ctrl.openrouter_api_key,
      });
      if (!res.ok) throw new Error(await extractErrorText(res));
      triggerBlobDownload(await res.blob(), `${docId}_case_pack.zip`);
      toast(`Downloaded ${docId}_case_pack.zip`);
      return;
    }
    if (state.inputMode === "upload" && state.uploadedFile) {
      const fd = new FormData();
      fd.append("file", state.uploadedFile);
      fd.append("verifier", ctrl.verifier);
      fd.append("blind_mode", String(ctrl.blind_mode));
      fd.append("soft_flag_shared_infra", String(ctrl.soft_flag_shared_infra));
      fd.append("enable_lolrmm", String(ctrl.enable_lolrmm));
      if (ctrl.openrouter_api_key) fd.append("openrouter_api_key", ctrl.openrouter_api_key);
      fd.append("return_case_pack", "true");
      const res = await postAnalyzeFile(fd);
      if (!res.ok) throw new Error(await extractErrorText(res));
      const stem = state.uploadedFile.name.replace(/\.[^.]+$/, "");
      triggerBlobDownload(await res.blob(), `${stem}_case_pack.zip`);
      toast(`Downloaded ${stem}_case_pack.zip`);
      return;
    }
    setInlineError("upload-error", "Select a file to upload before exporting.");
  } catch (err) {
    if (err instanceof TypeError) setDisconnectBanner(true);
    toast(`Case pack export failed: ${err.message}`, true);
  } finally {
    setLoading(false);
  }
}

function toggleRail() {
  const collapsed = $("shell").classList.toggle("rail-collapsed");
  document.body.classList.toggle("rail-is-collapsed", collapsed);
  $("top-collapsed-controls").setAttribute("aria-hidden", collapsed ? "false" : "true");
  updateTopCollapsedPill();
  scheduleGraphRedraw();
}

function init() {
  // Wire cross-module callback registry before initializing controllers.
  Object.assign(actions, {
    switchView,
    pushReturnOrigin,
    runSavedAnalysis,
    runPasteAnalysis,
    runUploadAnalysis,
    applyAnalysisPayload,
    ensureBenchmarks,
    updatePrivacyUI,
    submitTriage,
    addAllowlistFromIoC,
  });

  initTooltips();
  renderEngineModalTable();
  populateVaultAllowlist();
  syncPolicyCards("local");
  updatePrivacyUI();
  initGraphs();
  bindThemeSwitcher();
  bindStressDelegation();
  bindPlatformModalEvents();

  $("rail").addEventListener("transitionend", (e) => {
    if (e.propertyName === "width") scheduleGraphRedraw();
  });
  window.addEventListener("resize", scheduleGraphRedraw);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      state.threatGraph.pauseOverlay();
      state.corrGraph.pauseOverlay();
    } else {
      if (state.activeView === "graph") state.threatGraph.resumeOverlay();
      if (state.activeView === "correlation") state.corrGraph.resumeOverlay();
    }
  });

  $("btn-toggle-rail").addEventListener("click", toggleRail);
  $("btn-retry-connection").addEventListener("click", () => {
    loadHealth().then(() => runSavedAnalysis(state.currentDocId, false));
  });
  $("back-origin-evidence").addEventListener("click", restoreReturnOrigin);
  $("back-origin-graph").addEventListener("click", restoreReturnOrigin);

  document.querySelectorAll(".view-tab").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view, true)));

  document.querySelectorAll(".seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.inputMode = b.dataset.input;
      setInlineError("paste-error", "");
      setInlineError("upload-error", "");
      document.querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x === b));
      document.querySelectorAll(".input-pane").forEach((p) => p.classList.toggle("active", p.id === `input-${state.inputMode}`));
      updateTopCollapsedPill();
    });
  });

  $("paste-doc-id").addEventListener("input", updateTopCollapsedPill);
  $("paste-text").addEventListener("input", () => setInlineError("paste-error", ""));

  $("verifier-select").addEventListener("change", () => {
    const v = getSelectedVerifier();
    syncPolicyCards(v === "hybrid_llm" ? "external" : v === "custom_llm" ? "custom" : "local");
    updatePrivacyUI();
    markDirty(true);
  });
  $("shared-infra-toggle").addEventListener("change", () => markDirty(true));
  $("lolrmm-toggle").addEventListener("change", () => markDirty(true));

  const handleSelectAdvisory = (val) => {
    $("top-advisory-select").value = val;
    $("rail-advisory-select").value = val;
    if (String(val).startsWith("ws::")) {
      loadWorkspaceCase(String(val).slice(4));
    } else {
      state.currentCaseId = null;
      $("btn-delete-ws-case")?.classList.add("hidden");
      state.currentDocId = val;
      updateAdvisoryMetaHint(val);
      runSavedAnalysis(val, true);
    }
  };
  $("top-advisory-select").addEventListener("change", (e) => handleSelectAdvisory(e.target.value));
  $("rail-advisory-select").addEventListener("change", (e) => handleSelectAdvisory(e.target.value));
  $("btn-save-workspace")?.addEventListener("click", saveCurrentToWorkspace);
  $("btn-delete-ws-case")?.addEventListener("click", deleteCurrentWorkspaceCase);
  document.querySelectorAll("[data-corr-scope]").forEach((b) => {
    b.addEventListener("click", () => switchCorrelationScope(b.dataset.corrScope));
  });
  $("btn-save-triage-note")?.addEventListener("click", async () => {
    const t = state.pendingNoteTarget;
    if (!t) return;
    $("triage-note-bar").classList.add("hidden");
    await submitTriage(t.entityType, t.entityKey, t.status, $("triage-note-input").value);
    state.pendingNoteTarget = null;
  });
  $("btn-cancel-triage-note")?.addEventListener("click", () => {
    $("triage-note-bar").classList.add("hidden");
    state.pendingNoteTarget = null;
  });
  $("btn-soar-send")?.addEventListener("click", async () => {
    const url = ($("soar-webhook-url")?.value || "").trim();
    if (!url) {
      toast("Enter a webhook URL first.", true);
      return;
    }
    const p = getActiveCodePayload();
    let parsed = {};
    try {
      parsed = JSON.parse(p.text || "{}");
    } catch {
      parsed = { raw: p.text };
    }
    try {
      const res = await postSoarPush(url, parsed);
      if (!res.ok) throw new Error(await extractErrorText(res));
      toast("SOAR webhook delivered.");
    } catch (err) {
      toast(err.message, true);
    }
  });

  const dz = $("dropzone");
  ["dragenter", "dragover"].forEach((ev) =>
    dz.addEventListener(ev, (e) => {
      e.preventDefault();
      dz.classList.add("drag-over");
    })
  );
  ["dragleave", "drop"].forEach((ev) =>
    dz.addEventListener(ev, (e) => {
      e.preventDefault();
      dz.classList.remove("drag-over");
    })
  );
  dz.addEventListener("drop", (e) => {
    const f = e.dataTransfer?.files?.[0];
    if (f) handleSelectedUploadFile(f);
  });
  $("upload-file").addEventListener("change", (e) => handleSelectedUploadFile(e.target.files?.[0] || null));
  $("btn-clear-upload").addEventListener("click", () => {
    $("upload-file").value = "";
    handleSelectedUploadFile(null);
  });

  const triggerRun = () => {
    if (state.inputMode === "paste") runPasteAnalysis();
    else if (state.inputMode === "upload") runUploadAnalysis();
    else {
      const selVal = $("rail-advisory-select").value || state.currentDocId;
      if (String(selVal).startsWith("ws::")) loadWorkspaceCase(String(selVal).slice(4));
      else runSavedAnalysis(selVal, true);
    }
  };
  $("btn-top-analyze").addEventListener("click", triggerRun);
  $("btn-run-analysis").addEventListener("click", triggerRun);
  $("btn-download-pack").addEventListener("click", downloadCasePack);
  $("blind-toggle").addEventListener("change", () => {
    if (state.inputMode === "saved") runSavedAnalysis(state.currentDocId, false);
    else markDirty(true);
  });

  $("prose-container").addEventListener("click", (e) => {
    const targetEl = e.target?.nodeType === 1 ? e.target : e.target?.parentElement;
    const mark = targetEl?.closest?.("mark");
    if (!mark) return;
    if (
      (mark.classList.contains("hl-ioc") && $("prose-container").classList.contains("hide-ioc")) ||
      (mark.classList.contains("hl-ttp") && $("prose-container").classList.contains("hide-ttp")) ||
      (mark.classList.contains("hl-benign") && $("prose-container").classList.contains("hide-benign"))
    ) {
      return;
    }
    pivotProseMarkToRow(mark);
  });

  document.querySelectorAll(".layer-pill").forEach((b) => {
    b.addEventListener("click", () => {
      b.classList.toggle("active");
      $("prose-container").classList.toggle(`hide-${b.dataset.layer}`, !b.classList.contains("active"));
    });
  });

  document.querySelectorAll("[data-rtab]").forEach((b) => {
    b.addEventListener("click", () => {
      state.activeRightTab = b.dataset.rtab;
      document.querySelectorAll("[data-rtab]").forEach((x) => x.classList.toggle("active", x === b));
      renderAuditTable();
    });
  });
  $("audit-search").addEventListener("input", renderAuditTable);

  document.querySelectorAll("[data-ctab]").forEach((b) => {
    b.addEventListener("click", () => {
      state.activeCodeTab = b.dataset.ctab;
      document.querySelectorAll("[data-ctab]").forEach((x) => x.classList.toggle("active", x === b));
      renderCodeViewer();
    });
  });

  $("btn-copy-code").addEventListener("click", async () => {
    const p = getActiveCodePayload();
    const ok = await copyText(p.text);
    const btn = $("btn-copy-code");
    if (ok) {
      btn.textContent = "Copied ✓";
      btn.classList.add("copied");
      toast(`Copied ${p.label} to clipboard`);
      clearTimeout(btn._t);
      btn._t = setTimeout(() => {
        btn.textContent = "Copy";
        btn.classList.remove("copied");
      }, 2800);
    } else {
      toast("Clipboard unavailable in this context.", true);
    }
  });
  $("btn-dl-code").addEventListener("click", () => {
    const p = getActiveCodePayload();
    triggerBlobDownload(new Blob([p.text], { type: "text/plain;charset=utf-8" }), p.filename);
    toast(`Downloaded ${p.filename}`);
  });

  window.addEventListener("popstate", () => {
    const { view, doc } = parseHash();
    switchView(view, false);
    if (doc && doc !== state.currentDocId) runSavedAnalysis(doc, false);
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!$("popover-tip").classList.contains("hidden")) {
        hidePopoverTip();
        return;
      }
      if (closeTopModal()) return;
      if (state.threatGraph.isDrawerOpen()) {
        state.threatGraph.closeInspector();
        return;
      }
      if (state.corrGraph.isDrawerOpen()) {
        state.corrGraph.closeInspector();
        return;
      }
      return;
    }
    const el = document.activeElement;
    const tag = el?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el?.isContentEditable) return;
    const viewMap = { 1: "evidence", 2: "graph", 3: "rules", 4: "benchmarks", 5: "correlation", 6: "stress" };
    if (viewMap[e.key]) switchView(viewMap[e.key], true);
    else if (e.key === "[") toggleRail();
    else if (e.key === "/") {
      e.preventDefault();
      if (state.activeView === "evidence") $("audit-search").focus();
      else if (state.activeView === "graph") state.threatGraph.focusSearch();
      else if (state.activeView === "correlation") state.corrGraph.focusSearch();
    }
  });

  window.__ctiVerify = {
    switchView: (v) => switchView(v, true),
    openSettings: () => openModal("settings-modal"),
    getGraphState: (which = "graph") => (which === "correlation" ? state.corrGraph.getState() : state.threatGraph.getState()),
    getDocId: () => state.analysis?.doc_id || null,
    inspectFirstNode: (kind = "ttp") => {
      if (state.activeView === "graph") state.threatGraph.openFirstMatching((n) => n.node_type === kind);
      if (state.activeView === "correlation") state.corrGraph.openFirstMatching((n) => n.node_type === kind);
    },
  };

  const initial = parseHash();
  Promise.all([loadHealth(), loadCatalog(), loadWorkspaceCases()])
    .then(() => {
      if (initial.view && initial.view !== "evidence") switchView(initial.view, false);
      pushHash(state.activeView, state.currentDocId, true);
      return runSavedAnalysis(state.currentDocId, false);
    })
    .then(() => ensureBenchmarks())
    .catch((err) => {
      if (err instanceof TypeError) setDisconnectBanner(true);
      toast(`Initialization error: ${err.message}`, true);
    });
}

document.addEventListener("DOMContentLoaded", init);
