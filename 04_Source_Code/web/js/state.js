// Shared state, constants, formatting, DOM helpers & cross-module action registry (zero build step).

export const ALLOWED_UPLOAD_EXTS = [".pdf", ".txt", ".md", ".html", ".htm"];
export const VALID_VIEWS = new Set(["evidence", "graph", "rules", "benchmarks", "correlation", "stress"]);
export const VALID_THEMES = new Set(["obsidian", "paper", "noir"]);

export const ADV_SHORT_NAMES = {
  "AA23-284A_avoslocker_ransomware": "AvosLocker",
  "AA23-325A_lockbit_3": "LockBit 3.0",
  "AA23-335A_irgc_affiliated": "IRGC Cyber",
  "AA23-353A_alphv_blackcat": "ALPHV / BlackCat",
  "AA24-060A_phobos_ransomware": "Phobos",
  "AA24-109A_akira": "Akira",
  "AA24-131A_blackbasta": "Black Basta",
  "AA24-207A_north_korea": "DPRK Cyber",
  "AA24-241A_iran_based": "Iran Cyber",
  "AA24-249A_russian_military": "Russian Mil",
  "AA25-071A_medusa": "Medusa",
  "AA25-203A_interlock": "Interlock",
  "AA26-097A_plc": "PLC ICS",
  "AA26-204A_russian_state": "Russian State",
  "AA26-222A_gunra_ransomware": "Gunra",
  "AA26-281A_chinese_government": "Chinese Gov",
  "AA26-293A_safepay": "SafePay",
};

export const ENGINE_META = {
  tfidf: {
    label: "TF-IDF (Fast)",
    caption: "Lexical BM25 + TF-IDF cosine over 706 ATT&CK techniques. 100% offline CPU (<1s).",
    mode: "Offline CPU",
    latency: "~0.4–1.0s",
    bestFor: "Instant triage & citation-assisted advisories.",
  },
  minilm: {
    label: "MiniLM",
    caption: "BM25 + all-MiniLM-L6-v2 dense bi-encoder retrieval. 100% offline CPU.",
    mode: "Offline CPU",
    latency: "~1.2–2.5s",
    bestFor: "Strong all-around precision on standard & unlabelled prose.",
  },
  attack_bert: {
    label: "ATTACK-BERT",
    caption: "Cyber domain bi-encoder over 706 techniques + 4,090 STIX procedures & tool priors. Offline CPU.",
    mode: "Offline CPU",
    latency: "~2.0–10s",
    bestFor: "Pure threat prose lacking explicit [Txxxx] IDs.",
  },
  rerank: {
    label: "SecureBERT 2.0",
    caption: "Two-stage ATTACK-BERT shortlist + Cisco AI SecureBERT 2.0 cross-encoder reranker. Offline CPU.",
    mode: "Offline CPU",
    latency: "~4–15s",
    bestFor: "High-precision parent-TTP verification on ambiguous prose.",
  },
  hybrid_llm: {
    label: "Mode D Hybrid",
    caption: "ATTACK-BERT shortlist verified by approved external zero-cost LLM with strict anti-hallucination guard.",
    mode: "Opt-In Hybrid",
    latency: "~3–8s",
    bestFor: "Constrained LLM double-check with 0 hallucinations & 100% span grounding.",
  },
  custom_llm: {
    label: "Custom / Local LLM",
    caption: "Ollama, LM Studio, or any OpenAI-compatible endpoint with strict 0-hallucination grounding.",
    mode: "Configurable",
    latency: "~2–12s",
    bestFor: "Air-gapped local LLMs or enterprise self-hosted endpoints.",
  },
};

export const TIPS = {
  regime: {
    title: "Automatic Regime Selection (Zero Peeking)",
    body: "Citation-Assisted (anchor_complement): input already cites MITRE ATT&CK IDs, so semantic scoring fills gaps conservatively. Pure Prose (prose_inference): zero IDs detected, so the engine infers TTPs strictly from narrative behavior.",
  },
  shared_infra: {
    title: "Soft-Flag Shared Infrastructure",
    body: "Annotates shared cloud/VPN/CDN IPs (matched by MISP CIDR Warninglists) as flagged indicators instead of silently dropping them, preserving visibility while preventing blind blocking.",
  },
  lolrmm: {
    title: "LOLRMM Dual-Use Recovery",
    body: "Before dropping a Top-1M domain as benign, checks the magicsword-io/LOLRMM catalog. If the sentence contains attack/payload context (e.g., level.io abused for ransomware), it retains it as Dual-Use LOLRMM.",
  },
  noise_eff_p: {
    title: "Noise-Only Effective Precision",
    body: "IoC precision excluding valid grounded CVEs and file hashes that CISA mentioned in narrative text but omitted from its official STIX JSON ground-truth file.",
  },
  parent_f1: {
    title: "Hierarchical Parent-TTP Macro-F1",
    body: "Collapses sub-techniques (e.g. T1059.001 PowerShell → T1059 Command & Scripting Interpreter) to credit near-miss hierarchical matches alongside strict sub-technique F1.",
  },
};

export const state = {
  catalog: [],
  workspaceCases: [],
  currentCaseId: null,
  corrScope: "corpus",
  corrDataLive: null,
  customProvider: { base_url: "", model: "", api_key: "" },
  activeModalTab: "exec",
  pendingNoteTarget: null,
  allowlistEntries: [],
  plugins: [],
  currentDocId: "AA24-109A_akira",
  inputMode: "saved",
  activeView: "evidence",
  activeRightTab: "iocs",
  activeCodeTab: "splunk",
  analysis: null,
  benchmarks: null,
  benchmarksPromise: null,
  benchmarksRendered: false,
  stressRendered: false,
  uploadedFile: null,
  threatGraph: null,
  corrGraph: null,
  corrInitialized: false,
  sessionApiKey: "",
  policyMode: "local",
  returnOrigin: null,
  evidenceScroll: { prose: 0, table: 0 },
  activeAbort: null,
  resizeTimer: null,
  scrollRestoreTimer: null,
  pivotTimer: null,
  corrRedrawTimer: null,
  animFrames: new WeakMap(),
  health: {
    openrouter_key_configured: false,
    allowed_free_models: [
      "nvidia/nemotron-3.5-lightning:free",
      "nvidia/nemotron-3.5-super-vl:free",
      "nvidia/nemotron-3-ultra-550b-a55b:free",
    ],
  },
  dirty: false,
};

// Cross-module callback registry to keep ES module imports strictly acyclic.
export const actions = {};

export const $ = (id) => document.getElementById(id);

export const esc = (v) =>
  String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");

export function formatCorrelationLabel(docId) {
  const raw = String(docId || "").trim();
  if (!raw) return raw;
  const m = raw.match(/^(AA\d{2}-\d{3}[A-Z]?)_(.+)$/);
  if (!m) return raw;
  const code = m[1];
  if (ADV_SHORT_NAMES[raw]) return `${code}\n${ADV_SHORT_NAMES[raw]}`;
  const pretty = m[2]
    .replace(/_ransomware$/i, "")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
  return `${code}\n${pretty.slice(0, 18)}`;
}

export function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.toggle("err", isErr);
  el.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add("hidden"), 2900);
}

export function setLoading(on) {
  $("top-progress-bar").classList.toggle("hidden", !on);
}

export function setDisconnectBanner(show, msg = "") {
  const el = $("disconnect-banner");
  el.classList.toggle("hidden", !show);
  if (msg) $("disconnect-text").textContent = msg;
}

export function hidePopoverTip() {
  const pop = $("popover-tip");
  if (pop) pop.classList.add("hidden");
}

export function setInlineError(id, msg) {
  const el = $(id);
  if (!el) return;
  if (!msg) {
    el.textContent = "";
    el.classList.add("hidden");
  } else {
    el.textContent = msg;
    el.classList.remove("hidden");
  }
}

export function animateNumber(el, target, suffix = "", decimals = 0) {
  if (!el) return;
  const prev = state.animFrames.get(el);
  if (prev) cancelAnimationFrame(prev);
  const num = Number(target);
  if (!Number.isFinite(num)) {
    el.textContent = `0${suffix}`;
    return;
  }
  const t0 = performance.now();
  const dur = 240;
  const step = (now) => {
    const p = Math.min(1, (now - t0) / dur);
    const eased = 1 - Math.pow(1 - p, 3);
    const cur = num * eased;
    el.textContent = `${decimals > 0 ? cur.toFixed(decimals) : Math.round(cur)}${suffix}`;
    if (p < 1) {
      state.animFrames.set(el, requestAnimationFrame(step));
    } else {
      state.animFrames.delete(el);
    }
  };
  state.animFrames.set(el, requestAnimationFrame(step));
}

export function getSelectedVerifier() {
  return $("verifier-select").value || "tfidf";
}

export function getControls() {
  const customCfg =
    getSelectedVerifier() === "custom_llm" && state.customProvider.base_url && state.customProvider.model
      ? {
          base_url: state.customProvider.base_url,
          model: state.customProvider.model,
          api_key: state.customProvider.api_key || null,
        }
      : null;
  return {
    verifier: getSelectedVerifier(),
    blind_mode: $("blind-toggle").checked,
    soft_flag_shared_infra: $("shared-infra-toggle").checked,
    enable_lolrmm: $("lolrmm-toggle").checked,
    openrouter_api_key: state.sessionApiKey || null,
    custom_provider: customCfg,
  };
}

export function formatVerdict(v) {
  const raw = String(v || "").replace(/_/g, " ").trim();
  if (!raw) return "Verified";
  return raw.replace(/\b\w/g, (c) => c.toUpperCase());
}

export function updateTopCollapsedPill() {
  const isSaved = state.inputMode === "saved";
  $("top-advisory-select").classList.toggle("hidden", !isSaved);
  $("active-doc-pill").classList.toggle("hidden", isSaved);
  if (!isSaved) {
    const label =
      state.inputMode === "paste"
        ? `Paste · ${$("paste-doc-id").value.trim() || "custom_threat_note"}`
        : `Upload · ${state.uploadedFile?.name || "No file"}`;
    $("active-doc-pill").textContent = label;
  }
}

export function markDirty(isDirty) {
  state.dirty = isDirty;
  $("btn-run-analysis").classList.toggle("dirty", isDirty);
  $("btn-run-analysis").textContent = isDirty ? "Settings changed — Run Analysis" : "Run Analysis";
  $("dirty-hint").classList.toggle("hidden", !isDirty);
  updateTopCollapsedPill();
}

export function beginFetchSignal() {
  if (state.activeAbort) state.activeAbort.abort();
  state.activeAbort = new AbortController();
  return state.activeAbort.signal;
}

export async function extractErrorText(res) {
  const raw = await res.text();
  try {
    const j = JSON.parse(raw);
    return j.detail || raw || `HTTP ${res.status}`;
  } catch {
    return raw || `HTTP ${res.status}`;
  }
}

export function triggerBlobDownload(blob, filename) {
  const a = document.createElement("a");
  const u = URL.createObjectURL(blob);
  a.href = u;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(u), 1500);
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}
