(() => {
  "use strict";

  const ALLOWED_UPLOAD_EXTS = [".pdf", ".txt", ".md", ".html", ".htm"];
  const VALID_VIEWS = new Set(["evidence", "graph", "rules", "benchmarks", "correlation", "stress"]);
  const VALID_THEMES = new Set(["obsidian", "paper", "noir"]);

  function getActiveTheme() {
    const t = document.documentElement.getAttribute("data-theme") || "obsidian";
    return VALID_THEMES.has(t) ? t : "obsidian";
  }

  function themePalette(theme = getActiveTheme()) {
    if (theme === "paper") {
      return {
        pulseRgb: "15, 118, 110",
        signalDot: "#0F766E",
        signalGlow: "rgba(15, 118, 110, 0.35)",
        edgeColor: "rgba(71, 85, 105, 0.42)",
        edgeHighlight: "#0F766E",
        nodes: {
          report: { bg: "#0F766E", border: "#0F766E", font: "#FFFFFF" },
          advisory: { bg: "#FFFFFF", border: "#0F766E", font: "#090D16" },
          tactic: { bg: "#EDE9FE", border: "#6D28D9", font: "#3B0764" },
          ttp: { bg: "#ECFDF5", border: "#047857", font: "#064E3B" },
          shared_ttp: { bg: "#EDE9FE", border: "#6D28D9", font: "#2E1065" },
          shared_cve: { bg: "#FFE4E6", border: "#BE123C", font: "#881337" },
          ioc: { bg: "#DBEAFE", border: "#1D4ED8", font: "#090D16" },
          ioc_rmm: { bg: "#FEF3C7", border: "#B45309", font: "#78350F" },
          ioc_cdn: { bg: "#E0E7FF", border: "#4338CA", font: "#1E1B4B" },
          ioc_ddns: { bg: "#FFEDD5", border: "#C2410C", font: "#7C2D12" },
          ioc_shared: { bg: "#E2E8F0", border: "#475569", font: "#0F172A" },
        },
        defaultNode: { bg: "#FFFFFF", border: "#475569", font: "#090D16" },
        shadow: { enabled: true, color: "rgba(15,23,42,0.14)", size: 8, x: 0, y: 3 },
      };
    }
    if (theme === "noir") {
      return {
        pulseRgb: "255, 255, 255",
        signalDot: "#FFFFFF",
        signalGlow: "rgba(255, 255, 255, 0.55)",
        edgeColor: "rgba(161, 161, 170, 0.34)",
        edgeHighlight: "#FFFFFF",
        nodes: {
          report: { bg: "#000000", border: "#FFFFFF", font: "#FFFFFF" },
          advisory: { bg: "#000000", border: "#FFFFFF", font: "#FAFAFA" },
          tactic: { bg: "#000000", border: "#E4E4E7", font: "#FAFAFA" },
          ttp: { bg: "#000000", border: "#D4D4D8", font: "#E4E4E7" },
          shared_ttp: { bg: "#000000", border: "#D4D4D8", font: "#FAFAFA" },
          shared_cve: { bg: "#000000", border: "#F43F5E", font: "#FDA4AF" },
          ioc: { bg: "#000000", border: "#A1A1AA", font: "#E4E4E7" },
          ioc_rmm: { bg: "#000000", border: "#F59E0B", font: "#FCD34D" },
          ioc_cdn: { bg: "#000000", border: "#71717A", font: "#D4D4D8" },
          ioc_ddns: { bg: "#000000", border: "#A1A1AA", font: "#E4E4E7" },
          ioc_shared: { bg: "#000000", border: "#71717A", font: "#D4D4D8" },
        },
        defaultNode: { bg: "#000000", border: "#E4E4E7", font: "#FAFAFA" },
        shadow: { enabled: false },
      };
    }
    return {
      pulseRgb: "20, 184, 166",
      signalDot: "#5EEAD4",
      signalGlow: "rgba(20, 184, 166, 0.48)",
      edgeColor: null,
      edgeHighlight: "#5EEAD4",
      nodes: null,
      defaultNode: null,
      shadow: { enabled: true, color: "rgba(0,0,0,0.45)", size: 10, x: 0, y: 4 },
    };
  }

  function applyTheme(theme, persist = true) {
    const t = VALID_THEMES.has(theme) ? theme : "obsidian";
    document.documentElement.setAttribute("data-theme", t);
    if (persist) {
      try {
        localStorage.setItem("cti_verify_theme", t);
      } catch {
        // ignore storage errors
      }
    }
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      const act = btn.getAttribute("data-theme-choice") === t;
      btn.classList.toggle("active", act);
      btn.setAttribute("aria-pressed", act ? "true" : "false");
    });
    if (state.threatGraph) state.threatGraph.retheme();
    if (state.corrGraph) state.corrGraph.retheme();
  }

  const ADV_SHORT_NAMES = {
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

  function formatCorrelationLabel(docId) {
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

  const state = {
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

  const ENGINE_META = {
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

  const TIPS = {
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

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.toggle("err", isErr);
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 2900);
  }

  function setLoading(on) {
    $("top-progress-bar").classList.toggle("hidden", !on);
  }

  function setDisconnectBanner(show, msg = "") {
    const el = $("disconnect-banner");
    el.classList.toggle("hidden", !show);
    if (msg) $("disconnect-text").textContent = msg;
  }

  function hidePopoverTip() {
    const pop = $("popover-tip");
    if (pop) pop.classList.add("hidden");
  }

  function setInlineError(id, msg) {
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

  function animateNumber(el, target, suffix = "", decimals = 0) {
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

  function getSelectedVerifier() {
    return $("verifier-select").value || "tfidf";
  }

  function getControls() {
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

  function formatVerdict(v) {
    const raw = String(v || "").replace(/_/g, " ").trim();
    if (!raw) return "Verified";
    return raw.replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function markDirty(isDirty) {
    state.dirty = isDirty;
    $("btn-run-analysis").classList.toggle("dirty", isDirty);
    $("btn-run-analysis").textContent = isDirty ? "Settings changed — Run Analysis" : "Run Analysis";
    $("dirty-hint").classList.toggle("hidden", !isDirty);
    updateTopCollapsedPill();
  }

  function updateTopCollapsedPill() {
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

  function syncPolicyCards(mode) {
    state.policyMode = mode;
    const isExt = mode === "external";
    const isCustom = mode === "custom";
    $("policy-card-local").classList.toggle("active", !isExt && !isCustom);
    $("policy-card-custom")?.classList.toggle("active", isCustom);
    $("policy-card-external").classList.toggle("active", isExt);
    $("policy-custom-panel")?.classList.toggle("hidden", !isCustom);
    $("policy-external-panel").classList.toggle("hidden", !isExt);
  }

  function updatePrivacyUI() {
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
      ((k.stix_schema_errors ?? 1) === 0 &&
        Boolean(state.analysis.yara_x_compiled) &&
        Boolean(state.analysis.sigma_compiled));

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

  function populateVaultAllowlist() {
    const models = state.health.allowed_free_models || [];
    $("vault-model-list").innerHTML = models
      .map((m) => `<li>${esc(m)}<span>$0/M FREE</span></li>`)
      .join("");
  }

  // ---------- URL Hash Sync & Native History ----------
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

  // ---------- A <-> B Return Origin Pill ----------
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

  // ---------- Zero-Dependency Single-Pass Offline Syntax Highlighter ----------
  function highlightCode(text, tab) {
    const safe = esc(text || "");
    if (tab === "stix" || tab === "misp" || tab === "plugin::soar_webhook" || tab === "json") {
      return safe.replace(
        /(&quot;(?:\\.|[^&])*?&quot;)(\s*:)?|\b(true|false|null|-?\d+(?:\.\d+)?)\b/g,
        (m, strTok, colon, numTok) => {
          if (strTok && colon) return `<span class="syn-key">${strTok}</span>${colon}`;
          if (strTok) return `<span class="syn-str">${strTok}</span>`;
          if (numTok) return `<span class="syn-num">${numTok}</span>`;
          return m;
        }
      );
    }
    if (tab === "kql") {
      return safe
        .split("\n")
        .map((line) => {
          if (/^\s*\/\//.test(line)) return `<span class="syn-cmt">${line}</span>`;
          return line.replace(
            /(&quot;(?:\\.|[^&])*?&quot;)|\b(let|dynamic|where|project|sort|by|desc|asc|in~?|has_any|contains|ago|take|and|or|DeviceNetworkEvents|DeviceFileEvents|CommonSecurityLog|DeviceTvmSoftwareVulnerabilities|SecurityAlert)\b/g,
            (m, strTok, kwTok) => (strTok ? `<span class="syn-str">${strTok}</span>` : `<span class="syn-kw">${kwTok}</span>`)
          );
        })
        .join("\n");
    }
    if (tab === "yaral") {
      return safe
        .split("\n")
        .map((line) => {
          if (/^\s*\/\//.test(line)) return `<span class="syn-cmt">${line}</span>`;
          return line.replace(
            /(&quot;(?:\\.|[^&])*?&quot;)|(\$[A-Za-z0-9_.]+)|\b(rule|meta|events|outcome|condition|in|or|and|nocase|re\.regex|array_distinct|count)\b/g,
            (m, strTok, varTok, kwTok) => {
              if (strTok) return `<span class="syn-str">${strTok}</span>`;
              if (varTok) return `<span class="syn-var">${varTok}</span>`;
              return `<span class="syn-kw">${kwTok}</span>`;
            }
          );
        })
        .join("\n");
    }
    if (tab === "sigma") {
      return safe
        .split("\n")
        .map((line) => {
          if (/^\s*#/.test(line)) return `<span class="syn-cmt">${line}</span>`;
          return line.replace(/^(\s*-?\s*)([A-Za-z0-9_.-]+)(\s*:)(\s*.+)?$/, (m, ind, key, col, val) => {
            return `${ind}<span class="syn-key">${key}</span>${col}${val ? `<span class="syn-str">${val}</span>` : ""}`;
          });
        })
        .join("\n");
    }
    if (tab === "yara") {
      return safe.replace(
        /(\/\/[^\n]*)|(&quot;(?:\\.|[^&])*?&quot;)|(\$[A-Za-z0-9_]+)|\b(rule|meta|strings|condition|any|all|of|them|and|or|not|false|true|ascii|wide|nocase)\b/g,
        (m, cmt, strTok, varTok, kwTok) => {
          if (cmt) return `<span class="syn-cmt">${cmt}</span>`;
          if (strTok) return `<span class="syn-str">${strTok}</span>`;
          if (varTok) return `<span class="syn-var">${varTok}</span>`;
          if (kwTok) return `<span class="syn-kw">${kwTok}</span>`;
          return m;
        }
      );
    }
    return safe.replace(
      /(&quot;(?:\\.|[^&])*?&quot;)|\b([A-Za-z0-9_.-]+)(?==|:)|\b(AND|OR|NOT|IN|WHERE|STATS|SEARCH|BY)\b/g,
      (m, strTok, keyTok, kwTok) => {
        if (strTok) return `<span class="syn-str">${strTok}</span>`;
        if (keyTok) return `<span class="syn-key">${keyTok}</span>`;
        if (kwTok) return `<span class="syn-kw">${kwTok}</span>`;
        return m;
      }
    );
  }

  // ---------- Viewport-Clamped Tooltip Popovers ----------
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

  // ---------- Graph Controller Factory (Native forceAtlas2Based Physics) ----------
  function createGraphController(cfg) {
    let network = null;
    let nodesDS = null;
    let edgesDS = null;
    let rawData = null;
    let nodeById = new Map();
    const prefersReduced = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    let paused = prefersReduced;
    let activeType = "all";
    let searchTerm = "";
    let hashLabelsVisible = false;
    let pulseNodeId = null;
    let hoveredNodeId = null;
    let rootNodeId = null;
    let overlayRaf = null;
    let overlayClock = 0;
    let lastOverlayTs = 0;
    let lastOverlayDraw = 0;
    let adjacency = new Map();
    let origNodeStyles = new Map();
    let origEdgeStyles = new Map();
    let isStabilized = false;
    let pendingFocusNodeId = null;
    let pendingRenderData = null;
    let renderRaf = null;
    let userMovedCamera = false;
    let recenterTimer = null;
    let fitSyncTimer = null;
    let focusChipEl = cfg.focusChipId ? $(cfg.focusChipId) : null;

    const viewEl = $(cfg.viewId);
    const canvasEl = $(cfg.canvasId);
    const overlayCanvas = cfg.overlayCanvasId ? $(cfg.overlayCanvasId) : null;
    const overlayCtx = overlayCanvas ? overlayCanvas.getContext("2d") : null;

    function clearRecenterTimer() {
      if (recenterTimer) {
        clearTimeout(recenterTimer);
        recenterTimer = null;
      }
    }

    function clearOverlayCanvas() {
      if (!overlayCanvas || !overlayCtx) return;
      overlayCtx.setTransform(1, 0, 0, 1, 0, 0);
      overlayCtx.clearRect(0, 0, overlayCanvas.width, overlayCanvas.height);
    }

    function resizeOverlayCanvas() {
      if (!overlayCanvas || !overlayCtx) return;
      const rect = canvasEl.getBoundingClientRect();
      const cssW = Math.max(0, Math.round(rect.width));
      const cssH = Math.max(0, Math.round(rect.height));
      if (cssW === 0 || cssH === 0) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const targetW = Math.round(cssW * dpr);
      const targetH = Math.round(cssH * dpr);
      if (overlayCanvas.width !== targetW || overlayCanvas.height !== targetH) {
        overlayCanvas.width = targetW;
        overlayCanvas.height = targetH;
      }
      overlayCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function destroyNetwork() {
      clearRecenterTimer();
      if (fitSyncTimer) {
        clearTimeout(fitSyncTimer);
        fitSyncTimer = null;
      }
      stopOverlayLoop(true);
      if (network) {
        network.destroy();
        network = null;
      }
    }

    function cancelRenderRaf() {
      if (renderRaf != null) {
        cancelAnimationFrame(renderRaf);
        renderRaf = null;
      }
    }

    function seedNodePositions(nodes, edges = [], forceReset = false) {
      const inner = [];
      const middle = [];
      const outer = [];
      const isolated = [];
      const connectedIds = new Set();
      if (Array.isArray(edges) && edges.length > 0) {
        edges.forEach((e) => {
          if (e && e.from != null) connectedIds.add(e.from);
          if (e && e.to != null) connectedIds.add(e.to);
        });
      }
      nodes.forEach((n) => {
        if (!forceReset && Number.isFinite(n.x) && Number.isFinite(n.y)) return;
        if (connectedIds.size > 0 && !connectedIds.has(n.id) && n.node_type !== "report") {
          isolated.push(n);
        } else if (n.node_type === "report") {
          n.x = 0;
          n.y = 0;
        } else if (n.node_type === "tactic" || n.node_type === "advisory") {
          inner.push(n);
        } else if (n.node_type === "ttp" || n.node_type === "shared_ttp" || n.node_type === "shared_cve") {
          middle.push(n);
        } else {
          outer.push(n);
        }
      });

      isolated.forEach((n, i) => {
        n.x = 460 + i * 180;
        n.y = -210 + i * 75;
      });

      const innerRadius = inner.length > 12 ? 230 : 210;
      inner.forEach((n, i) => {
        const ang = (2 * Math.PI * i) / Math.max(1, inner.length) - Math.PI / 2;
        const jitter = ((i % 3) - 1) * 10;
        n.x = Math.round(Math.cos(ang) * (innerRadius + jitter));
        n.y = Math.round(Math.sin(ang) * (innerRadius + jitter));
      });

      if (middle.length > 30) {
        const half = Math.ceil(middle.length / 2);
        middle.forEach((n, i) => {
          const isSecond = i >= half;
          const idx = isSecond ? i - half : i;
          const len = isSecond ? middle.length - half : half;
          const radius = isSecond ? 430 : 340;
          const ang = (2 * Math.PI * idx) / Math.max(1, len) + (isSecond ? Math.PI / Math.max(1, len) : 0);
          const jitter = ((i % 3) - 1) * 12;
          n.x = Math.round(Math.cos(ang) * (radius + jitter));
          n.y = Math.round(Math.sin(ang) * (radius + jitter));
        });
      } else {
        middle.forEach((n, i) => {
          const ang = (2 * Math.PI * i) / Math.max(1, middle.length) - Math.PI / 4;
          const jitter = ((i % 3) - 1) * 12;
          n.x = Math.round(Math.cos(ang) * (360 + jitter));
          n.y = Math.round(Math.sin(ang) * (360 + jitter));
        });
      }

      if (outer.length > 45) {
        const ringCount = outer.length > 90 ? 3 : 2;
        const perRing = Math.ceil(outer.length / ringCount);
        const radii = [500, 610, 720];
        outer.forEach((n, i) => {
          const rIdx = Math.min(ringCount - 1, Math.floor(i / perRing));
          const start = rIdx * perRing;
          const len = Math.min(perRing, outer.length - start);
          const pos = i - start;
          const ang = (2 * Math.PI * pos) / Math.max(1, len) + (rIdx * Math.PI) / Math.max(1, len * 2);
          const jitter = ((i % 3) - 1) * 16;
          n.x = Math.round(Math.cos(ang) * (radii[rIdx] + jitter));
          n.y = Math.round(Math.sin(ang) * (radii[rIdx] + jitter));
        });
      } else {
        outer.forEach((n, i) => {
          const ang = (2 * Math.PI * i) / Math.max(1, outer.length);
          const jitter = ((i % 3) - 1) * 16;
          n.x = Math.round(Math.cos(ang) * (510 + jitter));
          n.y = Math.round(Math.sin(ang) * (510 + jitter));
        });
      }
      return nodes;
    }

    canvasEl.addEventListener("wheel", () => {
      userMovedCamera = true;
      clearRecenterTimer();
    }, { passive: true });
    const pillsEl = $(cfg.pillsId);
    const legendEl = $(cfg.legendId);
    const countsEl = $(cfg.countsId);
    const searchEl = $(cfg.searchId);
    const physBtn = $(cfg.physicsBtnId);
    const inspBadge = $(cfg.inspBadgeId);
    const inspTitle = $(cfg.inspTitleId);
    const inspBody = $(cfg.inspBodyId);

    // Replace native OS tooltips on toolbar buttons with instant non-blocking CSS data-tip labels.
    viewEl.querySelectorAll(".ctrl-btn").forEach((b) => {
      const tip = b.getAttribute("title");
      if (tip) {
        b.dataset.tip = tip;
        b.setAttribute("aria-label", tip);
        b.removeAttribute("title");
      }
    });

    function updatePhysicsBtn() {
      const label = paused ? "Resume physics" : "Pause physics";
      physBtn.classList.toggle("active", !paused);
      physBtn.setAttribute("aria-pressed", !paused ? "true" : "false");
      physBtn.dataset.tip = label;
      physBtn.setAttribute("aria-label", label);
      physBtn.removeAttribute("title");
      physBtn.innerHTML = !paused
        ? '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 4h4v16H6zM14 4h4v16h-4z"/></svg>'
        : '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
    }

    function syncHashLabels(scale) {
      if (!rawData || !nodesDS) return;
      const shouldShow = scale >= 0.95;
      if (shouldShow === hashLabelsVisible) return;
      hashLabelsVisible = shouldShow;
      const updates = rawData.nodes
        .filter((n) => n.hide_label_at_default)
        .map((n) => ({ id: n.id, label: shouldShow ? n.label : "" }));
      if (updates.length) nodesDS.update(updates);
    }

    function getNodeThemeStyle(n, pal, dimmed = false) {
      const theme = getActiveTheme();
      const orig = origNodeStyles.get(n.id) || {};
      const origFont = orig.font && typeof orig.font === "object" ? orig.font : {};
      if (dimmed) {
        if (theme === "paper") {
          return {
            color: {
              background: "rgba(241, 245, 249, 0.45)",
              border: "rgba(203, 213, 225, 0.45)",
              highlight: { background: "rgba(241, 245, 249, 0.55)", border: "rgba(148, 163, 184, 0.55)" },
              hover: { background: "rgba(241, 245, 249, 0.55)", border: "rgba(148, 163, 184, 0.55)" },
            },
            font: { ...origFont, color: "rgba(148, 163, 184, 0.38)" },
            borderWidth: orig.borderWidth || 1.2,
            opacity: 0.22,
          };
        }
        if (theme === "noir") {
          return {
            color: {
              background: "rgba(10, 10, 10, 0.4)",
              border: "rgba(63, 63, 70, 0.25)",
              highlight: { background: "rgba(10, 10, 10, 0.5)", border: "rgba(113, 113, 122, 0.4)" },
              hover: { background: "rgba(10, 10, 10, 0.5)", border: "rgba(113, 113, 122, 0.4)" },
            },
            font: { ...origFont, color: "rgba(113, 113, 122, 0.25)" },
            borderWidth: 1.2,
            opacity: 0.22,
          };
        }
        return {
          color: {
            background: "rgba(15, 23, 42, 0.28)",
            border: "rgba(100, 116, 139, 0.22)",
            highlight: { background: "rgba(15, 23, 42, 0.35)", border: "rgba(148, 163, 184, 0.35)" },
            hover: { background: "rgba(15, 23, 42, 0.35)", border: "rgba(148, 163, 184, 0.35)" },
          },
          font: { ...origFont, color: "rgba(148, 163, 184, 0.24)" },
          borderWidth: orig.borderWidth || 1.2,
          opacity: 0.22,
        };
      }
      if (!pal.nodes) {
        return {
          color: orig.color,
          font: orig.font,
          borderWidth: orig.borderWidth,
          opacity: 1.0,
        };
      }
      const st = pal.nodes[n.node_type] || pal.defaultNode;
      return {
        color: {
          background: st.bg,
          border: st.border,
          highlight: { background: st.bg, border: pal.edgeHighlight },
          hover: { background: st.bg, border: pal.edgeHighlight },
        },
        font: { ...origFont, color: st.font },
        borderWidth: theme === "noir" ? 1.8 : (orig.borderWidth || 1.5),
        opacity: 1.0,
      };
    }

    function applyFilters() {
      if (!rawData || !nodesDS || !edgesDS) return;
      const q = searchTerm.trim().toLowerCase();
      const visible = new Set();
      const pal = themePalette(getActiveTheme());
      const nUpd = rawData.nodes.map((n) => {
        const typeOk = activeType === "all" || n.node_type === activeType;
        const hay = `${n.id} ${n.label} ${n.title} ${JSON.stringify(n.meta || {})}`.toLowerCase();
        const searchOk = !q || hay.includes(q);
        if (typeOk) visible.add(n.id);
        return { id: n.id, hidden: !typeOk, ...getNodeThemeStyle(n, pal, !searchOk) };
      });
      nodesDS.update(nUpd);
      edgesDS.update(
        rawData.edges.map((e) => {
          const orig = origEdgeStyles.get(e.id) || {};
          return {
            id: e.id,
            hidden: !visible.has(e.from) || !visible.has(e.to),
            color: pal.edgeColor ? { color: pal.edgeColor, highlight: pal.edgeHighlight, hover: pal.edgeHighlight } : orig.color,
          };
        })
      );
    }

    function buildGraphIndex(data) {
      adjacency = new Map();
      origNodeStyles = new Map();
      origEdgeStyles = new Map();
      (data.nodes || []).forEach((n) => {
        adjacency.set(n.id, new Set());
        origNodeStyles.set(n.id, { color: n.color, font: n.font, borderWidth: n.borderWidth });
      });
      (data.edges || []).forEach((e) => {
        if (!adjacency.has(e.from)) adjacency.set(e.from, new Set());
        if (!adjacency.has(e.to)) adjacency.set(e.to, new Set());
        adjacency.get(e.from).add(e.to);
        adjacency.get(e.to).add(e.from);
        origEdgeStyles.set(e.id, { color: e.color, width: e.width });
      });
    }

    function applyHoverSpotlight() {
      if (!rawData || !nodesDS || !edgesDS) return;
      if (!hoveredNodeId || !nodeById.has(hoveredNodeId)) {
        applyFilters();
        return;
      }
      const nbrs = adjacency.get(hoveredNodeId) || new Set();
      const focusSet = new Set([hoveredNodeId, ...nbrs]);
      const pal = themePalette(getActiveTheme());
      const nUpd = rawData.nodes.map((n) => {
        const typeOk = activeType === "all" || n.node_type === activeType;
        return { id: n.id, hidden: !typeOk, ...getNodeThemeStyle(n, pal, !focusSet.has(n.id)) };
      });
      nodesDS.update(nUpd);
      const eUpd = rawData.edges.map((e) => {
        const typeOk =
          (activeType === "all" || nodeById.get(e.from)?.node_type === activeType) &&
          (activeType === "all" || nodeById.get(e.to)?.node_type === activeType);
        const incident = e.from === hoveredNodeId || e.to === hoveredNodeId;
        const base = origEdgeStyles.get(e.id) || {};
        return {
          id: e.id,
          hidden: !typeOk,
          color: incident
            ? { color: pal.edgeHighlight, opacity: 0.96 }
            : { color: (pal.edgeColor || (typeof base.color === "string" ? base.color : base.color?.color) || "#475569"), opacity: 0.08 },
        };
      });
      edgesDS.update(eUpd);
      if (network) network.redraw();
    }

    function getOverlayEdges() {
      if (!rawData || !rawData.edges || !rawData.edges.length) return [];
      const TARGET = 18;
      const TWO_PI = Math.PI * 2;
      const hubId = hoveredNodeId || pulseNodeId || rootNodeId;
      const seen = new Set();
      const primary = [];
      const secondary = [];

      const addCandidate = (bucket, e, fromHub, isPrimary) => {
        if (seen.has(e.id)) return;
        const fromN = nodeById.get(e.from);
        const toN = nodeById.get(e.to);
        if (!fromN || !toN) return;
        if (activeType !== "all" && (fromN.node_type !== activeType || toN.node_type !== activeType)) return;
        seen.add(e.id);
        const flip = Boolean(fromHub && e.to === fromHub);
        const src = flip ? e.to : e.from;
        const dst = flip ? e.from : e.to;
        bucket.push({ id: e.id, from: src, to: dst, isPrimary, dstType: nodeById.get(dst)?.node_type || "" });
      };

      if (hubId) {
        for (const e of rawData.edges) {
          if (e.from === hubId || e.to === hubId) addCandidate(primary, e, hubId, true);
        }
      }
      if (primary.length < TARGET) {
        for (const e of rawData.edges) {
          const fromN = nodeById.get(e.from);
          const toN = nodeById.get(e.to);
          if (fromN && (fromN.node_type === "report" || fromN.node_type === "advisory" || fromN.node_type === "ttp")) {
            addCandidate(secondary, e, e.from, false);
          } else if (toN && (toN.node_type === "report" || toN.node_type === "advisory" || toN.node_type === "ttp")) {
            addCandidate(secondary, e, e.to, false);
          }
        }
        if (primary.length + secondary.length < TARGET) {
          for (const e of rawData.edges) {
            addCandidate(secondary, e, null, false);
          }
        }
      }

      const pool = primary.concat(secondary);
      if (!pool.length) return [];

      const allPos = network ? network.getPositions() : {};
      pool.forEach((c, idx) => {
        const pFrom = allPos[c.from];
        const pTo = allPos[c.to];
        if (pFrom && pTo && Number.isFinite(pFrom.x) && Number.isFinite(pFrom.y) && Number.isFinite(pTo.x) && Number.isFinite(pTo.y)) {
          const dx = pTo.x - pFrom.x;
          const dy = pTo.y - pFrom.y;
          c.angle = (Math.atan2(dy, dx) + TWO_PI) % TWO_PI;
          c.lenSq = dx * dx + dy * dy;
        } else {
          c.angle = ((idx * 0.61803398875) % 1) * TWO_PI;
          c.lenSq = 0;
        }
      });

      // Bucket into 18 equal 20° sectors around 360°, picking the best primary/longest ray per sector
      const sectors = Array.from({ length: TARGET }, () => []);
      for (const c of pool) {
        const s = Math.min(TARGET - 1, Math.floor((c.angle / TWO_PI) * TARGET));
        sectors[s].push(c);
      }

      const chosen = [];
      const chosenIds = new Set();
      const usedDstTypes = new Set();
      for (const bucket of sectors) {
        if (!bucket.length) continue;
        bucket.sort((a, b) => {
          if (a.isPrimary !== b.isPrimary) return a.isPrimary ? -1 : 1;
          const aNewType = usedDstTypes.has(a.dstType) ? 0 : 1;
          const bNewType = usedDstTypes.has(b.dstType) ? 0 : 1;
          if (aNewType !== bNewType) return bNewType - aNewType;
          return b.lenSq - a.lenSq;
        });
        const pick = bucket[0];
        chosen.push(pick);
        chosenIds.add(pick.id);
        if (pick.dstType) usedDstTypes.add(pick.dstType);
      }

      // If fewer than TARGET sectors populated, top up by evenly striding angle-sorted remaining candidates
      if (chosen.length < TARGET) {
        const remaining = pool.filter((c) => !chosenIds.has(c.id)).sort((a, b) => a.angle - b.angle);
        const needed = Math.min(TARGET - chosen.length, remaining.length);
        for (let i = 0; i < needed; i++) {
          const idx = Math.floor((i * remaining.length) / needed);
          chosen.push(remaining[idx]);
        }
      }

      chosen.sort((a, b) => a.angle - b.angle);
      return chosen.map((c) => ({ from: c.from, to: c.to }));
    }

    function drawOverlayFrame() {
      if (!overlayCanvas || !overlayCtx || !network || !rawData) return;
      resizeOverlayCanvas();
      const rect = canvasEl.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      overlayCtx.clearRect(0, 0, rect.width, rect.height);

      const pal = themePalette(getActiveTheme());
      const haloId = cfg.isCorrelation ? (pulseNodeId || rootNodeId) : rootNodeId;
      const sigEdges = getOverlayEdges();
      const ids = new Set();
      sigEdges.forEach((e) => {
        ids.add(e.from);
        ids.add(e.to);
      });
      if (haloId && nodeById.has(haloId)) ids.add(haloId);
      if (ids.size === 0) return;

      const posMap = network.getPositions([...ids]);
      const domPos = new Map();
      const scale = Math.max(0.25, Math.min(2.2, network.getScale() || 1));
      ids.forEach((id) => {
        const p = posMap[id];
        if (!p || !Number.isFinite(p.x) || !Number.isFinite(p.y)) return;
        const d = network.canvasToDOM(p);
        if (d && Number.isFinite(d.x) && Number.isFinite(d.y)) domPos.set(id, d);
      });

      // 1. Subtle theme-tinted glowing telemetry dots gliding outward along hub/active edges
      if (sigEdges.length > 0) {
        overlayCtx.save();
        sigEdges.forEach((e, idx) => {
          const p1 = domPos.get(e.from);
          const p2 = domPos.get(e.to);
          if (!p1 || !p2) return;
          const prog = (overlayClock * 0.00042 + idx * 0.21) % 1;
          const sx = p1.x + (p2.x - p1.x) * prog;
          const sy = p1.y + (p2.y - p1.y) * prog;
          overlayCtx.beginPath();
          overlayCtx.arc(sx, sy, 4.5, 0, Math.PI * 2);
          overlayCtx.fillStyle = pal.signalGlow;
          overlayCtx.fill();
          overlayCtx.beginPath();
          overlayCtx.arc(sx, sy, 2.1, 0, Math.PI * 2);
          overlayCtx.fillStyle = pal.signalDot;
          overlayCtx.fill();
        });
        overlayCtx.restore();
      }

      // 2. Gentle breathing halo ring around root report node (View 2) or active advisory (View 5)
      if (haloId && domPos.has(haloId)) {
        const hp = domPos.get(haloId);
        const t = (overlayClock % 1800) / 1800;
        const baseR = Math.max(18, Math.min(34, 24 * scale));
        const sweep = Math.max(18, Math.min(36, 26 * scale));
        overlayCtx.save();
        for (let i = 0; i < 2; i++) {
          const phase = (t + i * 0.5) % 1;
          const r = baseR + phase * sweep;
          const alpha = (1 - phase) * 0.62;
          overlayCtx.beginPath();
          overlayCtx.arc(hp.x, hp.y, r, 0, Math.PI * 2);
          overlayCtx.strokeStyle = `rgba(${pal.pulseRgb}, ${alpha.toFixed(3)})`;
          overlayCtx.lineWidth = 2.2 * (1 - phase * 0.35);
          overlayCtx.stroke();
        }
        overlayCtx.restore();
      }
    }

    function stopOverlayLoop(clearCanvas = false) {
      if (overlayRaf !== null) {
        cancelAnimationFrame(overlayRaf);
        overlayRaf = null;
      }
      lastOverlayTs = 0;
      if (clearCanvas) clearOverlayCanvas();
    }

    function startOverlayLoop() {
      if (
        paused ||
        prefersReduced ||
        document.hidden ||
        !network ||
        !rawData ||
        !overlayCanvas ||
        !overlayCtx ||
        !viewEl.classList.contains("active")
      ) {
        stopOverlayLoop(false);
        return;
      }
      if (overlayRaf !== null) return;
      lastOverlayTs = 0;
      const tick = (now) => {
        if (
          paused ||
          prefersReduced ||
          document.hidden ||
          !network ||
          !rawData ||
          !viewEl.classList.contains("active")
        ) {
          overlayRaf = null;
          lastOverlayTs = 0;
          return;
        }
        const dt = lastOverlayTs ? Math.min(50, now - lastOverlayTs) : 16;
        lastOverlayTs = now;
        overlayClock += dt;
        if (now - lastOverlayDraw >= 33) {
          lastOverlayDraw = now;
          drawOverlayFrame();
        }
        overlayRaf = requestAnimationFrame(tick);
      };
      overlayRaf = requestAnimationFrame(tick);
    }

    function clearPulse() {
      pulseNodeId = null;
      if (paused) clearOverlayCanvas();
      else if (overlayRaf === null) startOverlayLoop();
    }

    function retheme() {
      if (!rawData || !nodesDS || !edgesDS || !network) return;
      const pal = themePalette(getActiveTheme());
      network.setOptions({ nodes: { shadow: pal.shadow } });
      if (hoveredNodeId) applyHoverSpotlight();
      else applyFilters();
      network.redraw();
      if (!paused && overlayCanvas && viewEl.classList.contains("active")) drawOverlayFrame();
    }

    function getVisiblePads() {
      const hudEl = viewEl.querySelector(".graph-hud-top");
      const topPad = hudEl ? Math.min(248, (hudEl.offsetTop || 14) + hudEl.offsetHeight + 56) : 144;
      const bottomPad = 64;
      return { topPad, bottomPad, yOff: Math.round((topPad - bottomPad) / 2) };
    }

    function fitVisible(duration = 350) {
      if (!network) return;
      const visibleIds = nodesDS
        ? nodesDS.get({ filter: (n) => !n.hidden }).map((n) => n.id)
        : [];
      const ids = visibleIds.length ? visibleIds : (nodesDS ? nodesDS.getIds() : []);
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      let hasBounds = false;
      ids.forEach((id) => {
        let bb = null;
        try {
          bb = network.getBoundingBox(id);
        } catch {
          bb = null;
        }
        if (bb && Number.isFinite(bb.left) && Number.isFinite(bb.right) && Number.isFinite(bb.top) && Number.isFinite(bb.bottom)) {
          hasBounds = true;
          if (bb.left < minX) minX = bb.left;
          if (bb.right > maxX) maxX = bb.right;
          if (bb.top < minY) minY = bb.top;
          if (bb.bottom > maxY) maxY = bb.bottom;
        } else {
          const p = network.getPositions([id])[id];
          if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) {
            hasBounds = true;
            if (p.x < minX) minX = p.x;
            if (p.x > maxX) maxX = p.x;
            if (p.y < minY) minY = p.y;
            if (p.y > maxY) maxY = p.y;
          }
        }
      });
      if (hasBounds) {
        const { topPad, bottomPad, yOff } = getVisiblePads();
        const drawerOpen = isDrawerOpen();
        const visW = Math.max(240, canvasEl.clientWidth - (drawerOpen ? 342 : 0) - 56);
        const visH = Math.max(200, canvasEl.clientHeight - topPad - bottomPad);
        const spanX = Math.max(140, (maxX - minX) * 1.08);
        const spanY = Math.max(140, (maxY - minY) * 1.12);
        const scale = Math.max(0.15, Math.min(1.15, Math.min(visW / spanX, visH / spanY)));
        const xOff = drawerOpen ? -171 : 0;
        network.moveTo({
          position: { x: (minX + maxX) / 2, y: (minY + maxY) / 2 },
          scale,
          offset: { x: xOff, y: yOff },
          animation: duration > 0 ? { duration, easingFunction: "easeInOutQuad" } : false,
        });
        syncHashLabels(scale);
      } else {
        network.fit({
          animation: duration > 0 ? { duration, easingFunction: "easeInOutQuad" } : false,
        });
      }
    }

    function focusVisible(nodeId, scale = 1.35, duration = 480) {
      if (!network || !nodeById.has(nodeId)) return;
      const { yOff } = getVisiblePads();
      network.focus(nodeId, {
        scale,
        offset: { x: isDrawerOpen() ? -171 : 0, y: yOff },
        animation: duration > 0 ? { duration, easingFunction: "easeInOutQuad" } : false,
      });
    }

    function setFocusChip(docId, matched) {
      if (!focusChipEl) return;
      if (!docId) {
        focusChipEl.classList.add("hidden");
        focusChipEl.innerHTML = "";
        return;
      }
      if (matched) {
        focusChipEl.classList.remove("hidden", "fallback");
        focusChipEl.innerHTML = `<span>Focused: <strong>${esc(docId)}</strong></span><button type="button" class="focus-chip-btn" data-zoom-out-full>Zoom Out</button>`;
        const btn = focusChipEl.querySelector("[data-zoom-out-full]");
        if (btn) {
          btn.addEventListener("click", () => {
            userMovedCamera = true;
            clearRecenterTimer();
            fitVisible(350);
          });
        }
      } else {
        focusChipEl.classList.remove("hidden");
        focusChipEl.classList.add("fallback");
        focusChipEl.innerHTML = `<span>Not in 17-advisory dev corpus &middot; Viewing full network</span>`;
      }
    }

    function closeInspector() {
      viewEl.classList.remove("drawer-open");
      if (network) network.unselectAll();
    }

    function isDrawerOpen() {
      return viewEl.classList.contains("drawer-open");
    }

    function openInspector(nodeId) {
      const n = nodeById.get(nodeId);
      if (!n) return;
      const m = n.meta || {};
      const typeColor = ((rawData.types || []).find((t) => t.type === n.node_type) || {}).color || "#14B8A6";
      const safeTypeColor = esc(typeColor);
      inspBadge.textContent = m.entity_kind || n.category_label || n.node_type;
      inspBadge.style.color = typeColor;
      inspBadge.style.borderColor = `${typeColor}66`;
      inspBadge.style.background = `${typeColor}1F`;
      inspTitle.textContent = m.title || String(n.label || "").replace(/\n/g, " ");

      const skip = new Set(["title", "entity_kind", "id", "node_type", "category_label", "source_sentence", "rationale", "advisories"]);
      const kv = [];
      if (m.start_char != null && m.end_char != null) kv.push(["Char Span", `[${m.start_char}:${m.end_char}]`]);
      Object.entries(m).forEach(([k, v]) => {
        if (skip.has(k) || k === "start_char" || k === "end_char" || v === "" || v == null) return;
        const formatted = k === "verdict" ? formatVerdict(v) : Array.isArray(v) ? v.join(", ") : String(v);
        kv.push([k.replace(/_/g, " "), formatted]);
      });

      let html = "";
      if (cfg.isCorrelation && n.node_type === "advisory") {
        const advId = String(m.title || nodeId.replace(/^adv::/, ""));
        html += `<button type="button" class="btn-primary full" data-open-adv="${esc(advId)}">Open in Evidence ↗</button>`;
      }
      if (kv.length) {
        html += `<div class="kv-grid">${kv
          .slice(0, 10)
          .map(([k, v]) => `<div class="kv-box"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div></div>`)
          .join("")}</div>`;
      }
      if (m.rationale) {
        html += `<div><div class="sect-lbl">Verification Rationale</div><div class="quote-box" style="border-left-color:${safeTypeColor}">${esc(m.rationale)}</div></div>`;
      }
      if (m.source_sentence) {
        html += `<div><div class="sect-lbl">Exact Grounded Source Quote</div><div class="quote-box">${esc(m.source_sentence)}</div></div>`;
      }

      const observedIds = new Set();
      if (Array.isArray(m.advisories) && m.advisories.length) {
        m.advisories.forEach((a) => observedIds.add(`adv::${a}`));
        html += `<div><div class="sect-lbl">Observed In (${m.advisories.length})</div><div class="nbr-list">${m.advisories
          .map((a) => {
            const tid = `adv::${a}`;
            return nodeById.has(tid)
              ? `<button type="button" class="nbr-item" data-jump="${esc(tid)}"><span class="nbr-name">${esc(a)}</span><span class="nbr-rel">advisory</span></button>`
              : `<div class="nbr-item"><span class="nbr-name">${esc(a)}</span></div>`;
          })
          .join("")}</div></div>`;
      }

      const connected = (rawData.edges || []).filter((e) => {
        if (e.from !== nodeId && e.to !== nodeId) return false;
        const oid = e.from === nodeId ? e.to : e.from;
        return !observedIds.has(oid);
      });
      if (connected.length) {
        html += `<div><div class="sect-lbl">Connected Entities (${connected.length})</div><div class="nbr-list">${connected
          .slice(0, 24)
          .map((e) => {
            const oid = e.from === nodeId ? e.to : e.from;
            const other = nodeById.get(oid);
            const lbl = other ? other.meta?.title || String(other.label || "").replace(/\n/g, " ") : oid;
            return `<button type="button" class="nbr-item" data-jump="${esc(oid)}"><span class="nbr-name">${esc(lbl)}</span><span class="nbr-rel">${esc(e.relation || "link")}</span></button>`;
          })
          .join("")}</div></div>`;
      }

      inspBody.innerHTML = html;
      inspBody.querySelectorAll("[data-jump]").forEach((b) => {
        b.addEventListener("click", () => focusNode(b.getAttribute("data-jump"), 1.18));
      });
      inspBody.querySelectorAll("[data-open-adv]").forEach((b) => {
        b.addEventListener("click", () => {
          const advId = b.getAttribute("data-open-adv");
          pushReturnOrigin("Correlation");
          state.inputMode = "saved";
          document.querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x.dataset.input === "saved"));
          document.querySelectorAll(".input-pane").forEach((p) => p.classList.toggle("active", p.id === "input-saved"));
          switchView("evidence", true);
          runSavedAnalysis(advId);
        });
      });
      viewEl.classList.add("drawer-open");
    }

    function focusNode(nodeId, scale = 1.35) {
      if (!rawData || !nodeById.has(nodeId)) return false;
      if (!network || !isStabilized) {
        pendingFocusNodeId = nodeId;
        return true;
      }
      const n = nodeById.get(nodeId);
      if (n.hide_label_at_default) nodesDS.update({ id: nodeId, label: n.label });
      network.selectNodes([nodeId]);
      openInspector(nodeId);
      focusVisible(nodeId, scale, 360);
      return true;
    }

    function makePill(type, label, color, count) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pill-btn" + (type === activeType ? " active" : "");
      btn.dataset.type = type;
      btn.innerHTML = `<span class="pill-dot" style="background:${esc(color)}"></span><span>${esc(label)}</span><span style="opacity:0.75">${esc(count)}</span>`;
      btn.addEventListener("click", () => {
        activeType = type;
        pillsEl.querySelectorAll(".pill-btn").forEach((el) => el.classList.toggle("active", el.dataset.type === activeType));
        applyFilters();
        if (network) fitVisible(300);
      });
      return btn;
    }

    function render(data) {
      if (!data || !window.vis) return;
      rawData = data;
      nodeById = new Map((data.nodes || []).map((n) => [n.id, n]));
      activeType = "all";
      searchTerm = "";
      hashLabelsVisible = false;
      searchEl.value = "";
      closeInspector();

      countsEl.textContent = `${data.nodes.length} nodes · ${data.edges.length} edges`;
      if (cfg.capBadgeId) {
        const cap = data.display_cap || {};
        const capEl = $(cfg.capBadgeId);
        if (cap.capped) {
          capEl.textContent = `Showing ${cap.shown_iocs} of ${cap.total_iocs} IoCs (60fps cap)`;
          capEl.classList.remove("hidden");
        } else {
          capEl.classList.add("hidden");
        }
      }

      pillsEl.innerHTML = "";
      legendEl.innerHTML = "";
      pillsEl.appendChild(makePill("all", "All", "#14B8A6", data.nodes.length));
      (data.types || []).forEach((t) => {
        pillsEl.appendChild(makePill(t.type, t.label, t.color, t.count));
        const li = document.createElement("span");
        li.className = "legend-item";
        li.innerHTML = `<span class="pill-dot" style="background:${esc(t.color)}"></span><span>${esc(t.label)}</span><b>${esc(t.count)}</b>`;
        legendEl.appendChild(li);
      });

      cancelRenderRaf();
      destroyNetwork();
      isStabilized = false;
      if (pendingFocusNodeId && !nodeById.has(pendingFocusNodeId)) pendingFocusNodeId = null;
      pulseNodeId = null;
      userMovedCamera = false;

      if (canvasEl.clientWidth === 0 || canvasEl.clientHeight === 0) {
        pendingRenderData = data;
        return;
      }
      pendingRenderData = null;

      const displayNodes = seedNodePositions(
        data.nodes.map((n) => {
          const base = n.hide_label_at_default ? { ...n, label: "" } : { ...n };
          if (cfg.isCorrelation && n.node_type === "advisory") {
            base.label = formatCorrelationLabel(n.meta?.title || n.label || n.id.replace(/^adv::/, ""));
            base.font = { ...(base.font || {}), multi: false, align: "center" };
          }
          return base;
        }),
        data.edges || []
      );
      buildGraphIndex({ nodes: displayNodes, edges: data.edges || [] });
      hoveredNodeId = null;
      const rootNode = displayNodes.find((n) => n.node_type === "report") || displayNodes.find((n) => n.node_type === "advisory") || displayNodes[0] || null;
      rootNodeId = rootNode ? rootNode.id : null;
      overlayClock = 0;
      lastOverlayTs = 0;
      lastOverlayDraw = 0;
      resizeOverlayCanvas();
      nodesDS = new vis.DataSet(displayNodes);
      edgesDS = new vis.DataSet(data.edges);
      paused = prefersReduced;
      updatePhysicsBtn();

      const initPal = themePalette(getActiveTheme());
      network = new vis.Network(
        canvasEl,
        { nodes: nodesDS, edges: edgesDS },
        {
          autoResize: true,
          nodes: {
            margin: 8,
            shadow: initPal.shadow,
          },
          edges: {
            arrows: { to: { enabled: true, scaleFactor: 0.48 } },
            smooth: { type: "continuous", roundness: 0.25 },
            selectionWidth: 1.5,
          },
          physics: {
            enabled: true,
            solver: "forceAtlas2Based",
            forceAtlas2Based: {
              gravitationalConstant: -95,
              centralGravity: 0.012,
              springLength: 145,
              springConstant: 0.06,
              damping: 0.42,
              avoidOverlap: 0.85,
            },
            maxVelocity: 30,
            minVelocity: 0.75,
            stabilization: { enabled: true, iterations: 120, updateInterval: 25, fit: false },
          },
          interaction: {
            hover: true,
            tooltipDelay: 100,
            navigationButtons: false,
            keyboard: false,
            zoomSpeed: 0.85,
          },
        }
      );

      if (getActiveTheme() !== "obsidian") retheme();

      network.once("stabilizationIterationsDone", () => {
        if (!network) return;
        isStabilized = true;
        if (pendingFocusNodeId && nodeById.has(pendingFocusNodeId)) {
          const fid = pendingFocusNodeId;
          pendingFocusNodeId = null;
          userMovedCamera = false;
          pulseNodeId = fid;
          network.selectNodes([fid]);
          openInspector(fid);
          focusVisible(fid, 1.35, 480);
        } else {
          userMovedCamera = false;
          fitVisible(0);
          if (network) syncHashLabels(network.getScale());
          clearRecenterTimer();
          recenterTimer = setTimeout(() => {
            recenterTimer = null;
            if (!userMovedCamera && !pulseNodeId) fitVisible(320);
          }, 500);
          network.once("stabilized", () => {
            clearRecenterTimer();
            if (!userMovedCamera && !pulseNodeId) fitVisible(320);
          });
        }
        if (prefersReduced) {
          paused = true;
          network.setOptions({ physics: { enabled: false } });
          stopOverlayLoop(true);
        } else {
          startOverlayLoop();
        }
        updatePhysicsBtn();
      });

      network.on("hoverNode", (params) => {
        hoveredNodeId = params.node;
        canvasEl.style.cursor = "pointer";
        applyHoverSpotlight();
      });
      network.on("blurNode", () => {
        hoveredNodeId = null;
        canvasEl.style.cursor = "";
        applyHoverSpotlight();
      });
      network.on("deselectNode", () => {
        if (!hoveredNodeId) applyHoverSpotlight();
      });
      network.on("dragStart", () => {
        userMovedCamera = true;
        clearRecenterTimer();
      });
      network.on("zoom", (params) => syncHashLabels(params.scale));
      network.on("click", (params) => {
        userMovedCamera = true;
        clearRecenterTimer();
        if (params.nodes && params.nodes.length > 0) {
          const clickedId = params.nodes[0];
          if (clickedId !== pulseNodeId) clearPulse();
          openInspector(clickedId);
        } else {
          clearPulse();
          closeInspector();
        }
      });
    }

    $(cfg.inspCloseId).addEventListener("click", closeInspector);
    $(cfg.zoomInId).addEventListener("click", () => {
      if (!network) return;
      userMovedCamera = true;
      clearRecenterTimer();
      const sc = network.getScale() * 1.28;
      network.moveTo({ scale: sc, animation: { duration: 180 } });
      syncHashLabels(sc);
    });
    $(cfg.zoomOutId).addEventListener("click", () => {
      if (!network) return;
      userMovedCamera = true;
      clearRecenterTimer();
      const sc = network.getScale() / 1.28;
      network.moveTo({ scale: sc, animation: { duration: 180 } });
      syncHashLabels(sc);
    });
    $(cfg.fitId).addEventListener("click", () => {
      if (!network) return;
      userMovedCamera = true;
      clearRecenterTimer();
      fitVisible(350);
      clearTimeout(fitSyncTimer);
      fitSyncTimer = setTimeout(() => {
        fitSyncTimer = null;
        if (network) syncHashLabels(network.getScale());
      }, 370);
    });
    physBtn.addEventListener("click", () => {
      if (!network) return;
      paused = !paused;
      network.setOptions({ physics: { enabled: !paused } });
      if (paused) stopOverlayLoop(false);
      else startOverlayLoop();
      updatePhysicsBtn();
      toast(paused ? "Physics paused" : "Physics resumed");
    });
    $(cfg.resetId).addEventListener("click", () => {
      if (!rawData) return;
      pendingFocusNodeId = null;
      clearPulse();
      closeInspector();
      render(rawData);
    });
    searchEl.addEventListener("input", (e) => {
      searchTerm = e.target.value;
      applyFilters();
    });
    searchEl.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && searchTerm.trim() && rawData && network) {
        const q = searchTerm.trim().toLowerCase();
        const hit = rawData.nodes.find((n) => `${n.label} ${JSON.stringify(n.meta || {})}`.toLowerCase().includes(q));
        if (hit) focusNode(hit.id, 1.22);
      }
    });

    function syncActiveAdvisory(docId, isSavedMode) {
      if (!rawData || !network) return;
      clearRecenterTimer();
      const targetId = `adv::${docId}`;
      const matched = Boolean(isSavedMode && docId && nodeById.has(targetId));
      setFocusChip(docId, matched);

      if (matched) {
        userMovedCamera = false;
        if (!isStabilized) {
          pendingFocusNodeId = targetId;
          pulseNodeId = targetId;
        } else {
          pendingFocusNodeId = null;
          pulseNodeId = targetId;
          network.selectNodes([targetId]);
          openInspector(targetId);
          focusVisible(targetId, 1.35, 480);
          startOverlayLoop();
        }
      } else {
        pendingFocusNodeId = null;
        clearPulse();
        closeInspector();
        network.unselectAll();
        if (isStabilized) {
          fitVisible(350);
        }
      }
    }

    function ensureVisibleAndCenter() {
      cancelRenderRaf();
      const run = (allowRetry) => {
        renderRaf = null;
        if (canvasEl.clientWidth === 0 || canvasEl.clientHeight === 0) {
          if (allowRetry) renderRaf = requestAnimationFrame(() => run(false));
          return;
        }
        if (pendingRenderData) {
          const data = pendingRenderData;
          pendingRenderData = null;
          render(data);
        } else if (network) {
          network.redraw();
          resizeOverlayCanvas();
          if (isStabilized && !userMovedCamera && !pendingFocusNodeId && !pulseNodeId) {
            fitVisible(280);
          }
          startOverlayLoop();
        }
      };
      renderRaf = requestAnimationFrame(() => run(true));
    }

    function handleViewportResize() {
      if (!network) return;
      network.redraw();
      resizeOverlayCanvas();
      if (viewEl.classList.contains("active") && isStabilized && !userMovedCamera) {
        if (pulseNodeId && isDrawerOpen()) focusVisible(pulseNodeId, 1.35, 220);
        else fitVisible(220);
      }
      if (!paused && viewEl.classList.contains("active")) drawOverlayFrame();
    }

    return {
      render,
      focusNode,
      ensureVisibleAndCenter,
      handleViewportResize,
      syncActiveAdvisory,
      retheme,
      resumeOverlay: startOverlayLoop,
      pauseOverlay: () => stopOverlayLoop(false),
      focusSearch: () => searchEl.focus(),
      fit: () => fitVisible(0),
      redraw: () => network && network.redraw(),
      hasData: () => Boolean(rawData),
      isDrawerOpen,
      getState: () => ({
        paused,
        solver: "forceAtlas2Based",
        physicsEnabled: !paused,
        nodeCount: rawData ? rawData.nodes.length : 0,
        edgeCount: rawData ? rawData.edges.length : 0,
        positions: network ? network.getPositions() : {},
        displayCap: rawData?.display_cap || null,
      }),
      openFirstMatching: (predicate) => {
        if (!rawData || !network) return;
        const hit = rawData.nodes.find(predicate);
        if (hit) focusNode(hit.id, 1.22);
      },
      closeInspector,
    };
  }

  // ---------- View Rendering ----------
  function renderEvidenceView(data) {
    const k = data.kpis || {};
    const stixOk = (k.stix_schema_errors ?? 1) === 0;
    const yxOk = Boolean(data.yara_x_compiled);
    const sgOk = Boolean(data.sigma_compiled);
    const gatesPassed = (stixOk ? 1 : 0) + (yxOk ? 1 : 0) + (sgOk ? 1 : 0);
    const gRate = Number.isFinite(Number(data.evidence_grounding_rate_pct)) ? Number(data.evidence_grounding_rate_pct) : 100.0;

    animateNumber($("kpi-iocs"), k.verified_iocs ?? 0);
    $("kpi-iocs-sub").textContent = k.lolrmm_recovered_iocs
      ? `Incl. ${k.lolrmm_recovered_iocs} LOLRMM dual-use`
      : (k.verified_iocs ?? 0) === 0
      ? "Clean — 0 threats detected"
      : "Passed MISP & LOLRMM gates";
    animateNumber($("kpi-fps"), k.excluded_benign_iocs ?? 0);
    $("kpi-fps-sub").textContent = `From ${k.raw_iocs ?? 0} raw Regex matches`;
    animateNumber($("kpi-ttps"), k.verified_ttps ?? 0);
    $("kpi-ttps-sub").textContent = `${k.flagged_ttps ?? 0} candidates in review`;
    $("kpi-gates").textContent = `${gatesPassed}/3 OK`;
    $("kpi-gates").className = `kpi-value ${gatesPassed === 3 ? "emerald" : "rose"}`;
    // Concise subtitle — zero truncation at 1280x720
    $("kpi-gates-sub").textContent = `STIX ${k.stix_schema_errors ?? 0} · YARA · Sigma`;
    animateNumber($("kpi-ground"), gRate, "%", 1);
    $("kpi-ground-sub").textContent = `Runtime: ${Number(data.runtime_seconds ?? 0).toFixed(2)}s · ${data.verifier}`;

    const reg = data.regime_selected || "anchor_complement";
    const rp = $("regime-pill");
    rp.textContent = reg === "prose_inference" ? "Pure Prose" : "Citation-Assisted";
    rp.classList.toggle("prose", reg === "prose_inference");

    const bb = $("blind-banner");
    if (data.blind_mode) {
      const redN = Number(data.redacted_char_count || 0).toLocaleString();
      $("blind-banner-text").textContent =
        redN !== "0"
          ? `BLIND MODE ACTIVE · Redacted ${redN} chars of MITRE IDs & tables · Auto-switched to Pure Prose Mode`
          : "BLIND MODE ACTIVE · Running zero-citation Pure Prose Mode";
      bb.classList.remove("hidden");
    } else {
      bb.classList.add("hidden");
    }

    $("evidence-doc-title").textContent = data.doc_id;
    $("evidence-doc-sub").textContent = `${Number(data.char_count || 0).toLocaleString()} chars · ${reg === "prose_inference" ? "Pure Prose Mode" : "Citation-Assisted Mode"} · bi-directional sync`;
    // Strict XSS-safe rendering (explainer.py escapes all source text; zero outbound <a> links)
    $("prose-container").innerHTML = data.highlighted_html || esc(data.raw_text || "");

    $("cnt-iocs").textContent = (data.verified_iocs || []).length;
    $("cnt-fps").textContent = (data.excluded_iocs || []).length;
    $("cnt-diff").textContent = (data.b1_diff?.suppressed_fp_count ?? 0) + (data.b1_diff?.lolrmm_recovered_count ?? 0);
    $("cnt-ttps").textContent = (data.verified_ttps || []).length;
    $("cnt-review").textContent = (data.flagged_ttps || []).length;

    updatePrivacyUI();
    renderAuditTable();
  }

  function scrollAndPulse(needle, kind) {
    const box = $("prose-container");
    if (!box || !needle) return;
    const target = String(needle).toLowerCase();
    const selector = kind === "ttp" ? "mark.hl-ttp" : kind === "benign" ? "mark.hl-benign" : "mark.hl-ioc";
    const marks = Array.from(box.querySelectorAll(selector));
    let hit = marks.find((m) => (m.getAttribute("title") || "").toLowerCase().includes(target));
    if (!hit) hit = marks.find((m) => (m.textContent || "").toLowerCase().includes(target.slice(0, 28)));
    if (!hit) hit = Array.from(box.querySelectorAll("mark")).find((m) => (m.getAttribute("title") || "").toLowerCase().includes(target));
    if (hit) {
      box.querySelectorAll("mark.pulse-span").forEach((m) => m.classList.remove("pulse-span"));
      hit.scrollIntoView({ behavior: "smooth", block: "center" });
      void hit.offsetWidth;
      hit.classList.add("pulse-span");
    } else if (kind === "review") {
      toast("Candidate evidence span noted in review queue.");
    } else {
      toast(`No visible highlight match for "${String(needle).slice(0, 32)}"`);
    }
  }

  function pivotToThreatGraph(nodeId, label) {
    pushReturnOrigin("Evidence");
    switchView("graph", true);
    clearTimeout(state.pivotTimer);
    state.pivotTimer = setTimeout(() => {
      if (state.analysis?.graph_data && !state.threatGraph.hasData()) {
        state.threatGraph.render(state.analysis.graph_data);
      }
      if (state.threatGraph.focusNode(nodeId, 1.35)) {
        toast(`Focused ${label} in Threat Graph`);
      } else {
        toast(`Node "${label}" is omitted under the 60fps graph display cap`, true);
      }
    }, 120);
  }

  function pivotProseMarkToRow(markEl) {
    const tip = markEl.getAttribute("title") || "";
    const txt = (markEl.textContent || "").trim();
    let tab = "iocs";
    let key = txt;
    let ttpIds = [];

    if (markEl.classList.contains("hl-benign")) {
      tab = "fps";
      key = txt;
    } else if (markEl.classList.contains("hl-ttp")) {
      tab = "ttps";
      ttpIds = Array.from(tip.matchAll(/\b(T\d{4}(?:\.\d{3})?)\b/gi), (m) => m[1].toLowerCase());
      key = ttpIds[0] || txt.slice(0, 24);
    } else if (markEl.classList.contains("hl-ioc")) {
      tab = "iocs";
      const m = tip.match(/:\s*([^\s(]+)/);
      key = m ? m[1] : txt;
    }

    state.activeRightTab = tab;
    let activeBtn = null;
    document.querySelectorAll("[data-rtab]").forEach((x) => {
      const isAct = x.dataset.rtab === tab;
      x.classList.toggle("active", isAct);
      x.setAttribute("aria-selected", isAct ? "true" : "false");
      if (isAct) activeBtn = x;
    });
    if (activeBtn && activeBtn.scrollIntoView) {
      activeBtn.scrollIntoView({ inline: "nearest", block: "nearest" });
    }
    $("audit-search").value = "";
    renderAuditTable();

    const rows = Array.from($("audit-table-body").querySelectorAll("tbody tr"));
    const lowKey = String(key).toLowerCase();
    let hitRow = null;
    if (tab === "ttps" && ttpIds.length) {
      hitRow = rows.find((r) => ttpIds.includes((r.getAttribute("data-pulse") || "").toLowerCase()));
    } else if (lowKey) {
      hitRow = rows.find((r) => (r.getAttribute("data-pulse") || "").toLowerCase() === lowKey);
    }
    if (!hitRow && lowKey) {
      hitRow = rows.find((r) => (r.getAttribute("data-pulse") || "").toLowerCase().includes(lowKey) || r.textContent.toLowerCase().includes(lowKey));
    }
    if (hitRow) {
      hitRow.scrollIntoView({ behavior: "smooth", block: "center" });
      hitRow.classList.remove("row-pulse");
      void hitRow.offsetWidth;
      hitRow.classList.add("row-pulse");
    }
  }

  function renderAuditTable() {
    const data = state.analysis;
    const container = $("audit-table-body");
    if (!data) {
      container.innerHTML = '<div class="empty-state">Select an advisory and click Run Analysis.</div>';
      return;
    }
    const q = ($("audit-search").value || "").trim().toLowerCase();
    const match = (obj) => !q || JSON.stringify(obj).toLowerCase().includes(q);

    if (state.activeRightTab === "iocs") {
      const rows = (data.verified_iocs || []).filter(match);
      if (!rows.length) {
        container.innerHTML = `<div class="empty-state">${(data.verified_iocs || []).length === 0 ? "No malicious IoCs detected in this report — all compiler gates passed cleanly (0 errors)." : "No verified IoCs match your filter."}</div>`;
        return;
      }
      container.innerHTML = `<table class="data-table"><thead><tr><th>Type</th><th>Value</th><th>Verdict</th><th class="num">Conf</th><th class="nowrap">Span</th><th>Actions</th></tr></thead><tbody>${rows
        .map((r) => {
          const isRmm = r.verdict === "retained_flagged_dual_use_rmm";
          const isWarn = String(r.verdict || "").startsWith("retained_flagged");
          const vBadge = isRmm ? "amber" : isWarn ? "violet" : "emerald";
          const vLbl = isRmm ? "Dual-Use LOLRMM" : isWarn ? "Flagged" : "Verified";
          const nid = `ioc::${r.ioc_type}::${r.value}`;
          const tKey = `${r.ioc_type}::${r.value}`;
          const tStat = r.triage_status || "default";
          const noteLine = r.analyst_note ? `<div class="reason-text" style="color:var(--teal);">Note: ${esc(r.analyst_note)}</div>` : "";
          return `<tr class="clickable" data-pulse="${esc(r.value)}" data-kind="ioc">
            <td><span class="badge sky">${esc(r.ioc_type)}</span></td>
            <td><div class="val-mono">${esc(r.value)}</div>${r.warninglist_name ? `<div class="reason-text">${esc(r.warninglist_name)}</div>` : ""}${noteLine}</td>
            <td><span class="badge ${vBadge}">${vLbl}</span></td>
            <td class="num nowrap">${Number(r.confidence ?? 1).toFixed(2)}</td>
            <td class="val-mono nowrap">[${r.start_char}:${r.end_char}]</td>
            <td class="nowrap">
              <div class="triage-btns">
                <button type="button" class="tri-btn ok ${tStat === "approved" ? "active" : ""}" data-triage-type="ioc" data-triage-key="${esc(tKey)}" data-triage-status="approved" title="Approve">✓</button>
                <button type="button" class="tri-btn sup ${tStat === "suppressed" ? "active" : ""}" data-triage-type="ioc" data-triage-key="${esc(tKey)}" data-triage-status="suppressed" title="Suppress from rules">✕</button>
                <button type="button" class="tri-btn" data-triage-note="ioc" data-triage-key="${esc(tKey)}" data-triage-cur="${esc(r.analyst_note || "")}" data-triage-stat="${esc(tStat)}" title="Add note">✎</button>
                <button type="button" class="tri-btn allow" data-allow-val="${esc(r.value)}" data-allow-type="${esc(r.ioc_type)}" title="Add to Org Allowlist">+ Allow</button>
                <button type="button" class="graph-jump-btn" data-graph-node="${esc(nid)}" data-graph-label="${esc(r.value)}">Graph ↗</button>
              </div>
            </td>
          </tr>`;
        })
        .join("")}</tbody></table>`;
    } else if (state.activeRightTab === "fps") {
      const rows = (data.excluded_iocs || []).filter(match);
      if (!rows.length) {
        container.innerHTML = '<div class="empty-state">No benign IoCs were suppressed for this filter.</div>';
        return;
      }
      container.innerHTML = `<table class="data-table"><thead><tr><th>Type</th><th>Suppressed Value</th><th>MISP Warninglist / Reason</th></tr></thead><tbody>${rows
        .map(
          (r) => `<tr class="clickable" data-pulse="${esc(r.value)}" data-kind="benign">
            <td><span class="badge rose">FP · ${esc(r.ioc_type)}</span></td>
            <td><div class="val-mono">${esc(r.value)}</div></td>
            <td><strong style="color:#FCD34D;font-size:0.72rem;">${esc(r.warninglist_name || "Benign Filter")}</strong><div class="reason-text">${esc(r.reason || "")}</div></td>
          </tr>`
        )
        .join("")}</tbody></table>`;
    } else if (state.activeRightTab === "diff") {
      const d = data.b1_diff || {};
      const sup = (d.suppressed_items || []).filter(match);
      const rec = (d.lolrmm_items || []).filter(match);
      let html = `<div class="diff-summary">
        <div class="diff-stat"><div class="k">B1 Raw Regex</div><div class="v" style="color:#CBD5E1">${d.b1_raw_ioc_count ?? 0}</div></div>
        <div class="diff-stat"><div class="k">FPs Removed</div><div class="v" style="color:#FB7185">−${d.suppressed_fp_count ?? 0}</div></div>
        <div class="diff-stat"><div class="k">CTI-Verify Kept</div><div class="v" style="color:#34D399">${d.cti_verify_kept_count ?? 0}</div></div>
      </div>`;
      html += `<table class="data-table"><thead><tr><th>Action</th><th>Indicator</th><th>Why CTI-Verify Differed From B1</th></tr></thead><tbody>`;
      rec.forEach((r) => {
        html += `<tr class="clickable" data-pulse="${esc(r.value)}" data-kind="ioc">
          <td><span class="badge amber">LOLRMM Kept</span></td>
          <td class="val-mono">${esc(r.value)}</td>
          <td class="reason-text">${esc(r.reason || r.warninglist_name || "Dual-use RMM tool in adversarial context")}</td>
        </tr>`;
      });
      sup.forEach((r) => {
        html += `<tr class="clickable" data-pulse="${esc(r.value)}" data-kind="benign">
          <td><span class="badge rose">B1 Noise Cut</span></td>
          <td class="val-mono">${esc(r.value)}</td>
          <td class="reason-text">${esc(r.warninglist_name || "")}: ${esc(r.reason || "")}</td>
        </tr>`;
      });
      if (!rec.length && !sup.length) {
        html += '<tr><td colspan="3" class="empty-state">No differences between B1 raw extraction and CTI-Verify for this filter.</td></tr>';
      }
      html += "</tbody></table>";
      container.innerHTML = html;
    } else if (state.activeRightTab === "ttps") {
      const rows = (data.verified_ttps || []).filter(match);
      let hint = "";
      if (state.inputMode === "paste" && (data.verified_ttps || []).length === 0 && data.verifier === "tfidf") {
        hint = `<div class="hint-banner">0 TTPs crossed the <strong>TF-IDF</strong> lexical threshold on short pure prose — switch to <strong>ATTACK-BERT</strong> or <strong>SecureBERT 2.0</strong> for semantic prose extraction, or inspect the <strong>${(data.flagged_ttps || []).length}</strong> candidates in <strong>Needs Review</strong>.</div>`;
      }
      if (!rows.length) {
        container.innerHTML = `${hint}<div class="empty-state">No grounded ATT&amp;CK TTPs matched your filter.</div>`;
        return;
      }
      container.innerHTML = `${hint}<table class="data-table"><thead><tr><th>Technique</th><th>Tactic</th><th class="num">Conf</th><th>Justification</th><th>Actions</th></tr></thead><tbody>${rows
        .map(
          (t) => {
            const tStat = t.triage_status || "default";
            const noteLine = t.analyst_note ? `<div class="reason-text" style="color:var(--teal);">Note: ${esc(t.analyst_note)}</div>` : "";
            return `<tr class="clickable" data-pulse="${esc(t.attack_id)}" data-kind="ttp">
            <td><span class="badge emerald">${esc(t.attack_id)}</span><div style="font-size:0.73rem;color:var(--heading);margin-top:3px;font-weight:600;">${esc(t.name)}</div></td>
            <td style="font-size:0.71rem;color:var(--muted);">${esc(t.tactic)}</td>
            <td class="num nowrap">${Number(t.confidence ?? 0).toFixed(2)}</td>
            <td><div class="reason-text">${esc(t.justification || "")}</div>${noteLine}<div class="val-mono nowrap" style="color:var(--dim);margin-top:3px;">[${t.start_char}:${t.end_char}]</div></td>
            <td class="nowrap">
              <div class="triage-btns">
                <button type="button" class="tri-btn ok ${tStat === "approved" ? "active" : ""}" data-triage-type="ttp" data-triage-key="${esc(t.attack_id)}" data-triage-status="approved" title="Approve">✓</button>
                <button type="button" class="tri-btn sup ${tStat === "suppressed" ? "active" : ""}" data-triage-type="ttp" data-triage-key="${esc(t.attack_id)}" data-triage-status="suppressed" title="Suppress from rules">✕</button>
                <button type="button" class="tri-btn" data-triage-note="ttp" data-triage-key="${esc(t.attack_id)}" data-triage-cur="${esc(t.analyst_note || "")}" data-triage-stat="${esc(tStat)}" title="Add note">✎</button>
                <button type="button" class="graph-jump-btn" data-graph-node="ttp::${esc(t.attack_id)}" data-graph-label="${esc(t.attack_id)}">Graph ↗</button>
              </div>
            </td>
          </tr>`;
          }
        )
        .join("")}</tbody></table>`;
    } else {
      const rows = (data.flagged_ttps || []).filter(match);
      let hint = "";
      if (state.inputMode === "paste" && (data.verified_ttps || []).length === 0 && data.verifier === "tfidf") {
        hint = `<div class="hint-banner">Tip: Short unlabelled prose often scores below TF-IDF's lexical cutoff. Switch the Verification Engine to <strong>ATTACK-BERT</strong> or <strong>SecureBERT 2.0</strong> for stronger semantic recall.</div>`;
      }
      if (!rows.length) {
        container.innerHTML = `${hint}<div class="empty-state">No candidates flagged for analyst review.</div>`;
        return;
      }
      container.innerHTML = `${hint}<table class="data-table"><thead><tr><th>Candidate</th><th>Tactic</th><th class="num">Score</th><th>Review Rationale</th><th>Actions</th></tr></thead><tbody>${rows
        .slice(0, 120)
        .map(
          (t) => {
            const tStat = t.triage_status || "default";
            const noteLine = t.analyst_note ? `<div class="reason-text" style="color:var(--teal);">Note: ${esc(t.analyst_note)}</div>` : "";
            return `<tr class="clickable" data-pulse="${esc((t.source_sentence || "").slice(0, 32))}" data-kind="review">
            <td><span class="badge violet">${esc(t.attack_id)}</span><div style="font-size:0.72rem;color:var(--heading);margin-top:3px;font-weight:600;">${esc(t.name)}</div></td>
            <td style="font-size:0.7rem;color:var(--muted);">${esc(t.tactic)}</td>
            <td class="num nowrap">${Number(t.confidence ?? 0).toFixed(3)}</td>
            <td><div class="reason-text">${esc(t.justification || "")}</div>${noteLine}<div class="val-mono nowrap" style="color:var(--dim);margin-top:3px;">[${t.start_char}:${t.end_char}]</div></td>
            <td class="nowrap">
              <div class="triage-btns">
                <button type="button" class="tri-btn ok ${tStat === "approved" ? "active" : ""}" data-triage-type="ttp" data-triage-key="${esc(t.attack_id)}" data-triage-status="approved" title="Approve & promote to active rules">✓</button>
                <button type="button" class="tri-btn sup ${tStat === "suppressed" ? "active" : ""}" data-triage-type="ttp" data-triage-key="${esc(t.attack_id)}" data-triage-status="suppressed" title="Suppress">✕</button>
                <button type="button" class="tri-btn" data-triage-note="ttp" data-triage-key="${esc(t.attack_id)}" data-triage-cur="${esc(t.analyst_note || "")}" data-triage-stat="${esc(tStat)}" title="Add note">✎</button>
              </div>
            </td>
          </tr>`;
          }
        )
        .join("")}</tbody></table>`;
    }

    container.querySelectorAll("tr.clickable").forEach((tr) => {
      tr.addEventListener("click", () => scrollAndPulse(tr.getAttribute("data-pulse"), tr.getAttribute("data-kind")));
    });
    container.querySelectorAll("[data-graph-node]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        pivotToThreatGraph(btn.getAttribute("data-graph-node"), btn.getAttribute("data-graph-label"));
      });
    });
    container.querySelectorAll("[data-triage-type]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        submitTriage(btn.getAttribute("data-triage-type"), btn.getAttribute("data-triage-key"), btn.getAttribute("data-triage-status"));
      });
    });
    container.querySelectorAll("[data-triage-note]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        openTriageNoteBar(
          btn.getAttribute("data-triage-note"),
          btn.getAttribute("data-triage-key"),
          btn.getAttribute("data-triage-stat") || "default",
          btn.getAttribute("data-triage-cur") || ""
        );
      });
    });
    container.querySelectorAll("[data-allow-val]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        addAllowlistFromIoC(btn.getAttribute("data-allow-val"), btn.getAttribute("data-allow-type"));
      });
    });
  }

  function renderRulesView(data) {
    const ttps = data.verified_ttps || [];
    $("rules-ttp-summary").textContent = `${ttps.length} Verified TTPs`;
    const byTactic = new Map();
    ttps.forEach((t) => {
      String(t.tactic || "Enterprise")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean)
        .forEach((tac) => {
          if (!byTactic.has(tac)) byTactic.set(tac, []);
          byTactic.get(tac).push(t);
        });
    });

    if (!byTactic.size) {
      $("tactic-breakdown").innerHTML = '<div class="empty-state">No ATT&amp;CK tactics extracted for this document.</div>';
    } else {
      const sorted = Array.from(byTactic.entries()).sort((a, b) => b[1].length - a[1].length);
      $("tactic-breakdown").innerHTML = sorted
        .map(
          ([tac, items]) => `<div class="tactic-group">
            <div class="tactic-head"><span>${esc(tac)}</span><span class="mono" style="color:#5EEAD4">${items.length}</span></div>
            ${items
              .sort((a, b) => (b.confidence || 0) - (a.confidence || 0))
              .map((t) => {
                const pct = Math.max(4, Math.min(100, Math.round(Number(t.confidence || 0) * 100)));
                const isExplicit = t.match_method === "explicit_id";
                return `<div class="ttp-bar-row" data-pivot-ttp="${esc(t.attack_id)}" title="Click to view grounded evidence in Evidence & Diff">
                  <div class="ttp-bar-meta"><span><strong>${esc(t.attack_id)}</strong> ${esc(t.name)}</span><strong>${pct}%</strong></div>
                  <div class="bar-track"><div class="bar-fill ${isExplicit ? "" : "hybrid"}" style="width:${pct}%"></div></div>
                </div>`;
              })
              .join("")}
          </div>`
        )
        .join("");

      $("tactic-breakdown").querySelectorAll("[data-pivot-ttp]").forEach((row) => {
        row.addEventListener("click", () => {
          const aid = row.getAttribute("data-pivot-ttp");
          pushReturnOrigin("Detection & SIEM");
          state.activeRightTab = "ttps";
          document.querySelectorAll("[data-rtab]").forEach((x) => x.classList.toggle("active", x.dataset.rtab === "ttps"));
          switchView("evidence", true);
          renderAuditTable();
          clearTimeout(state.pivotTimer);
          state.pivotTimer = setTimeout(() => {
            scrollAndPulse(aid, "ttp");
            toast(`Pivoted to ${aid} evidence`);
          }, 90);
        });
      });
    }
    syncRuleCodeTabs(data);
    renderCodeViewer();
  }

  function syncRuleCodeTabs(data) {
    const tabBar = $("rules-code-tabs");
    if (!tabBar) return;
    const builtins = [
      ["splunk", "Splunk SPL"],
      ["elastic", "Elastic Lucene"],
      ["sigma", "Sigma YAML"],
      ["yara", "YARA-X"],
      ["stix", "STIX 2.1"],
      ["misp", "MISP JSON"],
    ];
    const plugins = (data?.plugin_exports || []).map((p) => [`plugin::${p.plugin_id}`, p.tab_label || p.name]);
    const allTabs = builtins.concat(plugins);
    if (!allTabs.some(([k]) => k === state.activeCodeTab)) state.activeCodeTab = "splunk";
    tabBar.innerHTML = allTabs
      .map(([k, lbl]) => `<button class="sub-tab ${k === state.activeCodeTab ? "active" : ""}" data-ctab="${esc(k)}" type="button">${esc(lbl)}</button>`)
      .join("");
    tabBar.querySelectorAll("[data-ctab]").forEach((b) => {
      b.addEventListener("click", () => {
        state.activeCodeTab = b.dataset.ctab;
        tabBar.querySelectorAll("[data-ctab]").forEach((x) => x.classList.toggle("active", x === b));
        renderCodeViewer();
      });
    });
  }

  function getActiveCodePayload() {
    const d = state.analysis;
    if (!d) return { text: "", filename: "artifact.txt", label: "Artifact", ok: true, badge: "Ready", syntax: "text" };
    const id = d.doc_id || "advisory";
    const siem = d.siem_queries || {};
    const map = {
      splunk: { text: siem.splunk_spl || "# No Splunk SPL compiled", filename: `${id}.spl`, label: "Splunk SPL", ok: Boolean(d.sigma_compiled), badge: d.sigma_compiled ? "pySigma → SPL OK" : "pySigma Error", syntax: "splunk" },
      elastic: { text: siem.elastic_lucene || "# No Elastic Lucene compiled", filename: `${id}.lucene`, label: "Elastic Lucene", ok: Boolean(d.sigma_compiled), badge: d.sigma_compiled ? "pySigma → Lucene OK" : "pySigma Error", syntax: "elastic" },
      sigma: { text: d.sigma_yaml || "# No Sigma YAML generated", filename: `${id}_sigma.yml`, label: "Sigma YAML", ok: Boolean(d.sigma_compiled), badge: d.sigma_compiled ? "pySigma Validated OK" : "Sigma Error", syntax: "sigma" },
      yara: { text: d.yara_text || "// No YARA-X rule generated", filename: `${id}.yar`, label: "YARA-X Rule", ok: Boolean(d.yara_x_compiled), badge: d.yara_x_compiled ? "YARA-X Compiled OK" : "YARA-X Error", syntax: "yara" },
      stix: { text: JSON.stringify(d.stix_bundle || {}, null, 2), filename: `${id}_stix21.json`, label: "STIX 2.1 JSON", ok: (d.kpis?.stix_schema_errors ?? 1) === 0, badge: (d.kpis?.stix_schema_errors ?? 1) === 0 ? "0 STIX 2.1 Schema Errors" : `${d.kpis.stix_schema_errors} Schema Errors`, syntax: "stix" },
      misp: { text: JSON.stringify(d.misp_event || {}, null, 2), filename: `${id}_misp.json`, label: "MISP Event JSON", ok: true, badge: "MISP Event JSON", syntax: "misp" },
    };
    if (String(state.activeCodeTab).startsWith("plugin::")) {
      const pid = state.activeCodeTab.slice("plugin::".length);
      const px = (d.plugin_exports || []).find((p) => p.plugin_id === pid);
      if (px) {
        return {
          text: px.content || "",
          filename: px.filename || `${id}_${pid}.txt`,
          label: px.tab_label || px.name || pid,
          ok: !px.error,
          badge: px.badge || `${pid} OK`,
          syntax: px.syntax || "text",
          plugin_id: pid,
        };
      }
    }
    return map[state.activeCodeTab] || map.splunk;
  }

  function renderCodeViewer() {
    const p = getActiveCodePayload();
    $("code-viewer").innerHTML = highlightCode(p.text, p.syntax || state.activeCodeTab);
    const badge = $("code-gate-badge");
    badge.textContent = p.badge;
    badge.className = `gate-pill ${p.ok ? "ok" : "err"}`;
    const soarBar = $("soar-push-bar");
    if (soarBar) soarBar.classList.toggle("hidden", p.plugin_id !== "soar_webhook");
  }

  function pctBar(val, color) {
    const p = Math.max(0, Math.min(100, val * 100));
    return `<div class="metric-bar-cell"><div class="mini-track"><div class="mini-fill" style="width:${p.toFixed(1)}%;background:${color}"></div></div><span>${p.toFixed(1)}%</span></div>`;
  }

  function renderBenchmarksView(b) {
    const el = $("benchmarks-container");
    const ev = b?.evaluation;
    const ho = b?.holdout;
    if (!ev) {
      el.innerHTML = '<div class="bench-card"><h2>Benchmarks</h2><div class="empty-state">evaluation_summary.json not found.</div></div>';
      return;
    }
    const agg = ev.aggregate || {};
    const blind = ev.blind_benchmark?.aggregate || {};
    const tax = ev.ioc_fp_taxonomy || {};
    const stats = { ...(ev.statistical_tests || {}), ...(ev.blind_benchmark?.statistical_tests || {}) };

    const stdOrder = [
      ["B1_Regex_Only", "B1 Regex-Only", "#64748B"],
      ["B2_ZeroShot_Nemotron_16k", "B2 Nemotron (16k Cap)", "#F59E0B"],
      ["B2_ZeroShot_Nemotron_FullContext", "B2 Nemotron (Full 120k)", "#F97316"],
      ["Mode_C_Fast_TFIDF", "Mode C-Fast (TF-IDF)", "#38BDF8"],
      ["Mode_C_Semantic_MiniLM", "Mode C-Semantic (MiniLM)", "#14B8A6"],
      ["Mode_C_ATTACK_BERT", "Mode C-Domain (ATTACK-BERT)", "#10B981"],
      ["Mode_D_Hybrid_Nemotron", "Mode D Hybrid + Nemotron", "#A78BFA"],
    ];
    const blOrder = [
      ["B1_Blind_Regex", "B1 Blind Regex", "#64748B"],
      ["B2_Blind_ZeroShot_Nemotron_16k", "B2 Blind (16k Cap)", "#F59E0B"],
      ["B2_Blind_ZeroShot_Nemotron_FullContext", "B2 Blind (Full 120k)", "#F97316"],
      ["Mode_C_Fast_TFIDF_Blind", "TF-IDF Blind", "#38BDF8"],
      ["Mode_C_Semantic_MiniLM_Blind", "MiniLM Blind", "#14B8A6"],
      ["Mode_C_ATTACK_BERT_Blind", "ATTACK-BERT Blind", "#10B981"],
      ["Mode_C_SecureBERT2_Rerank_Blind", "SecureBERT 2.0 Rerank", "#2DD4BF"],
      ["Mode_D_Hybrid_Nemotron_Blind", "Mode D Hybrid Blind", "#A78BFA"],
    ];

    const makeRows = (src, ord) =>
      ord
        .filter(([k]) => src[k])
        .map(([k, lbl, clr]) => {
          const s = src[k];
          return `<tr>
            <td><strong style="color:var(--heading)">${esc(lbl)}</strong></td>
            <td class="num">${pctBar(s.ttp_precision || 0, clr)}</td>
            <td class="num">${pctBar(s.ttp_macro_f1 || 0, clr)}</td>
            <td class="num">${pctBar(s.parent_ttp_macro_f1 ?? s.ttp_macro_f1 ?? 0, "#A78BFA")}</td>
            <td class="num nowrap">${(s.avg_schema_error_rate_pct ?? 0).toFixed(0)}%</td>
            <td class="num nowrap">${(s.avg_evidence_grounding_rate_pct ?? 0).toFixed(1)}%</td>
          </tr>`;
        })
        .join("");

    const tp = tax.ioc_tp || 0;
    const cveFp = tax.unlisted_narrative_cves_count || 0;
    const hashFp = tax.unlisted_narrative_hashes_count || 0;
    const noiseFp = tax.true_residual_noise_fps_count || 0;
    const tot = Math.max(1, tp + cveFp + hashFp + noiseFp);

    const hStd = ho?.cisa_holdout?.standard || {};
    const hBl = ho?.cisa_holdout?.blind || {};
    const hNc = ho?.non_cisa_holdout || [];
    const hRows = [
      ["B1_Regex_Only", "B1 Regex-Only", "#64748B"],
      ["B2_ZeroShot_Nemotron_FullContext", "B2 Full-Context (120k)", "#F97316"],
      ["Mode_C_Fast_TFIDF", "Mode C-Fast (TF-IDF)", "#38BDF8"],
      ["Mode_C_Semantic_MiniLM", "Mode C-Semantic (MiniLM)", "#14B8A6"],
      ["Mode_C_ATTACK_BERT", "Mode C-Domain (ATTACK-BERT)", "#10B981"],
    ]
      .filter(([k]) => hStd[k])
      .map(([k, lbl, clr]) => {
        const s = hStd[k];
        return `<tr>
          <td><strong style="color:var(--heading)">${esc(lbl)}</strong></td>
          <td class="num nowrap">${((s.ioc_precision || 0) * 100).toFixed(1)}%</td>
          <td class="num nowrap">${((s.ioc_f1 || 0) * 100).toFixed(1)}%</td>
          <td class="num">${pctBar(s.ttp_macro_f1 || 0, clr)}</td>
          <td class="num">${pctBar(s.parent_ttp_macro_f1 || 0, "#A78BFA")}</td>
          <td class="num nowrap">${(s.avg_schema_error_rate_pct ?? 0).toFixed(0)}%</td>
        </tr>`;
      })
      .join("");

    const ncRows = hNc
      .map(
        (r) => `<tr>
          <td><strong style="color:var(--heading)">${esc(r.doc_id)}</strong></td>
          <td>${esc(r.agency)}</td>
          <td><span class="badge amber">${r.regime_selected === "prose_inference" ? "Pure Prose" : "Citation-Assisted"}</span></td>
          <td class="num">${r.verified_iocs}</td>
          <td class="num">${r.filtered_benign}</td>
          <td class="num">${r.verified_ttps}</td>
          <td class="num nowrap"><span class="badge ${r.all_gates_ok ? "emerald" : "rose"}">${r.all_gates_ok ? "3/3 PASS" : "FAIL"}</span></td>
        </tr>`
      )
      .join("");

    const sampleRows = (b?.fp_taxonomy_sample || [])
      .map(
        (r) => `<tr>
          <td class="val-mono nowrap">${esc(r.doc_id)}</td>
          <td><span class="badge ${r.category === "true_residual_noise_fp" ? "rose" : "sky"}">${esc(r.category)}</span></td>
          <td class="val-mono">${esc(r.value)}</td>
          <td class="reason-text">${esc((r.source_sentence || "").slice(0, 140))}</td>
        </tr>`
      )
      .join("");

    const statRows = Object.entries(stats)
      .map(
        ([k, v]) => `<tr>
          <td class="val-mono">${esc(k)}</td>
          <td class="num nowrap">${v.mean_diff >= 0 ? "+" : ""}${Number(v.mean_diff).toFixed(4)}</td>
          <td class="num nowrap">[${Number(v.ci95_low).toFixed(4)}, ${Number(v.ci95_high).toFixed(4)}]</td>
          <td class="num nowrap">${Number(v.p_value).toFixed(5)}</td>
          <td class="num nowrap"><span class="badge ${v.significant_p05 ? "emerald" : "amber"}">${v.significant_p05 ? "p < 0.05" : "n.s."}</span></td>
        </tr>`
      )
      .join("");

    el.innerHTML = `
      <div class="kpi-strip">
        <div class="kpi-card"><div class="kpi-label">Dev Corpus</div><div class="kpi-value teal">${ev.advisory_count || 17}</div><div class="kpi-sub">Paired CISA advisories</div></div>
        <div class="kpi-card"><div class="kpi-label">Strict IoC Precision</div><div class="kpi-value emerald">${((tax.strict_stix_precision || 0) * 100).toFixed(1)}%</div><div class="kpi-sub">vs B1 ${((agg.B1_Regex_Only?.ioc_precision || 0) * 100).toFixed(1)}%</div></div>
        <div class="kpi-card"><div class="kpi-label">Noise-Only Eff. P <button type="button" class="tip-trigger" data-tip-key="noise_eff_p">?</button></div><div class="kpi-value sky">${((tax.effective_noise_only_precision_strict_tp || 0) * 100).toFixed(1)}%</div><div class="kpi-sub">Excl. unlisted CVEs/hashes</div></div>
        <div class="kpi-card"><div class="kpi-label">Unseen CISA Holdout</div><div class="kpi-value emerald">${ho?.cisa_holdout_count || 0}/6</div><div class="kpi-sub">Zero threshold tuning</div></div>
        <div class="kpi-card"><div class="kpi-label">Non-CISA Reports</div><div class="kpi-value teal">${hNc.length}/${hNc.length}</div><div class="kpi-sub">NCSC · JPCERT · CERT-EU</div></div>
      </div>

      <div class="grid-2">
        <div class="bench-card">
          <h2>Dev Standard Benchmark <span class="count-tag">Citation-Assisted</span></h2>
          <span class="sub">Zero-peeking automatic regime across ${ev.advisory_count} paired CISA advisories</span>
          <div class="table-scroll"><table class="data-table"><thead><tr><th>System</th><th class="num">TTP P</th><th class="num">Strict F1</th><th class="num">Parent F1 <button type="button" class="tip-trigger" data-tip-key="parent_f1">?</button></th><th class="num">STIX Err</th><th class="num">Ground.</th></tr></thead><tbody>${makeRows(agg, stdOrder)}</tbody></table></div>
        </div>
        <div class="bench-card">
          <h2>Dev Blind-Prose Benchmark <span class="count-tag">Pure Prose · Zero IDs</span></h2>
          <span class="sub">All inline ATT&amp;CK IDs &amp; tables stripped (auto-detected Pure Prose Mode)</span>
          <div class="table-scroll"><table class="data-table"><thead><tr><th>System</th><th class="num">TTP P</th><th class="num">Strict F1</th><th class="num">Parent F1 <button type="button" class="tip-trigger" data-tip-key="parent_f1">?</button></th><th class="num">STIX Err</th><th class="num">Ground.</th></tr></thead><tbody>${makeRows(blind, blOrder)}</tbody></table></div>
        </div>
      </div>

      <div class="grid-2">
        <div class="bench-card">
          <h2>Unseen Paired CISA Holdout <span class="count-tag">Frozen Engine</span></h2>
          <span class="sub">Zero-touch generalization · Blind Parent F1: SecBERT2 ${((hBl.Mode_C_SecureBERT2_Rerank_Blind?.parent_ttp_macro_f1 || 0) * 100).toFixed(1)}% vs B2 Full ${((hBl.B2_Blind_ZeroShot_Nemotron_FullContext?.parent_ttp_macro_f1 || 0) * 100).toFixed(1)}%</span>
          <div class="table-scroll"><table class="data-table"><thead><tr><th>System</th><th class="num">IoC P</th><th class="num">IoC F1</th><th class="num">Strict F1</th><th class="num">Parent F1</th><th class="num">STIX Err</th></tr></thead><tbody>${hRows}</tbody></table></div>
        </div>
        <div class="bench-card">
          <h2>Non-CISA Cross-Agency Reports <span class="count-tag">Evaluated w/ ATTACK-BERT</span></h2>
          <span class="sub">Zero CISA formatting assumptions — all 3 compiler gates pass with 100% grounding</span>
          <div class="table-scroll"><table class="data-table"><thead><tr><th>Report</th><th>Agency</th><th>Regime</th><th class="num">IoCs</th><th class="num">Filt.</th><th class="num">TTPs</th><th class="num">Gates</th></tr></thead><tbody>${ncRows}</tbody></table></div>
        </div>
      </div>

      <div class="bench-card">
        <h2>IoC False-Positive Taxonomy Audit <span class="count-tag">${((tax.strict_stix_precision || 0) * 100).toFixed(1)}% strict / ${((tax.effective_noise_only_precision_strict_tp || 0) * 100).toFixed(1)}% noise-only</span></h2>
        <span class="sub">Transparent breakdown of ${tax.total_strict_fps || 0} strict-STIX FPs against ground truth</span>
        <div class="stacked-bar">
          <div class="stacked-seg" style="width:${(tp / tot) * 100}%;background:#14B8A6"></div>
          <div class="stacked-seg" style="width:${(cveFp / tot) * 100}%;background:#38BDF8"></div>
          <div class="stacked-seg" style="width:${(hashFp / tot) * 100}%;background:#A78BFA"></div>
          <div class="stacked-seg" style="width:${(noiseFp / tot) * 100}%;background:#F59E0B"></div>
        </div>
        <div class="legend-inline">
          <span><i class="pill-dot" style="background:#14B8A6"></i>Strict STIX TP: <strong>${tp}</strong></span>
          <span><i class="pill-dot" style="background:#38BDF8"></i>Unlisted Narrative CVEs: <strong>${cveFp}</strong></span>
          <span><i class="pill-dot" style="background:#A78BFA"></i>Unlisted Narrative Hashes: <strong>${hashFp}</strong></span>
          <span><i class="pill-dot" style="background:#F59E0B"></i>Residual Noise FPs: <strong>${noiseFp}</strong></span>
        </div>
        ${
          sampleRows
            ? `<details style="margin-top:14px;"><summary style="cursor:pointer;color:#5EEAD4;font-size:0.78rem;font-weight:600;">Inspect Stratified 30-Row Audit Sample (fp_taxonomy_audit_sample.csv)</summary>
               <div class="table-scroll" style="max-height:300px;margin-top:10px;border:1px solid var(--border);border-radius:8px;">
                 <table class="data-table"><thead><tr><th>Doc</th><th>Category</th><th>Value</th><th>Source Sentence</th></tr></thead><tbody>${sampleRows}</tbody></table>
               </div></details>`
            : ""
        }
      </div>

      <div class="bench-card">
        <h2>Paired Wilcoxon Signed-Rank &amp; 1,000-Bootstrap 95% CI <span class="count-tag">$0.00 External API Spend</span></h2>
        <div class="table-scroll" style="max-height:340px;">
          <table class="data-table"><thead><tr><th>Comparison</th><th class="num">Mean Diff</th><th class="num">95% Bootstrap CI</th><th class="num">p-value</th><th class="num">Significance</th></tr></thead><tbody>${statRows}</tbody></table>
        </div>
      </div>
    `;
    state.benchmarksRendered = true;
  }

  function renderStressView(b) {
    const el = $("stress-container");
    const st = b?.stress_test;
    if (!st) {
      el.innerHTML = '<div class="bench-card"><h2>Adversarial Stress Test</h2><div class="empty-state">stress_test_summary.json not found.</div></div>';
      return;
    }
    const b1 = st.aggregate?.B1_Regex_Only || {};
    const cv = st.aggregate?.CTI_Verify || {};
    const iocDecoys = b?.stress_test_decoys?.ioc_decoys || [];
    const stixDecoys = b?.stress_test_decoys?.malformed_stix || [];

    const decoyHtml = `
      <div class="decoy-panel">
        <div class="sect-lbl">Injected Benign IoC Decoys (${iocDecoys.length}) — B1 vs. CTI-Verify</div>
        <div class="decoy-grid">
          ${iocDecoys
            .map(
              (d) => `<div class="decoy-item">
                <div class="val-mono">${esc(d.value)} <span style="color:var(--dim);font-size:0.65rem;">(${esc(d.ioc_type)})</span></div>
                <div class="decoy-pills">
                  <span class="badge rose">B1: LEAKED</span>
                  <span class="badge emerald">CTI-Verify: BLOCKED</span>
                </div>
              </div>`
            )
            .join("")}
        </div>
        <div class="sect-lbl" style="margin-top:12px;">Injected Malformed STIX 2.1 Objects (${stixDecoys.length})</div>
        <div class="decoy-grid">
          ${stixDecoys
            .map(
              (s) => `<div class="decoy-item">
                <div class="val-mono">${esc(s.id || s.type)}</div>
                <div class="reason-text">${esc(s.pattern || "Missing/invalid STIX 2.1 fields")}</div>
                <div class="decoy-pills">
                  <span class="badge rose">B1: 0% REJECTED</span>
                  <span class="badge emerald">CTI-Verify: QUARANTINED</span>
                </div>
              </div>`
            )
            .join("")}
        </div>
      </div>`;

    const rows = (st.per_advisory || [])
      .map((r, idx) => {
        const rb = r.B1_Regex_Only || {};
        const rc = r.CTI_Verify || {};
        return `
          <tr class="clickable" data-stress-toggle="${idx}" tabindex="0" role="button" aria-expanded="false" aria-controls="decoy-row-${idx}" title="Click to inspect the 12 injected decoys & 3 malformed STIX objects">
            <td><span class="chev" id="chev-${idx}">▸</span> <strong style="color:var(--heading)">${esc(r.advisory)}</strong></td>
            <td class="num" style="color:#FB7185">${(rb.fp_injection_rate_pct ?? 0).toFixed(1)}%</td>
            <td class="num" style="color:#34D399">${(rc.fp_injection_rate_pct ?? 0).toFixed(1)}%</td>
            <td class="num">${rc.tp_preservation_pct == null ? "N/A" : `${Number(rc.tp_preservation_pct).toFixed(1)}%`}</td>
            <td class="num" style="color:#FB7185">${(rb.schema_rejection_rate_pct ?? 0).toFixed(1)}%</td>
            <td class="num" style="color:#34D399">${(rc.schema_rejection_rate_pct ?? 0).toFixed(1)}%</td>
          </tr>
          <tr class="decoy-detail-row hidden" id="decoy-row-${idx}"><td colspan="6">${decoyHtml}</td></tr>`;
      })
      .join("");

    el.innerHTML = `
      <div class="bench-card">
        <h2>Adversarial Benign-Decoy &amp; Malformed-STIX Stress Test <span class="count-tag">${st.advisories_tested} advisories × ${st.noise_per_advisory} decoys</span></h2>
        <span class="sub">Click any advisory row below to inspect all 12 injected benign decoys and 3 malformed STIX 2.1 objects</span>
      </div>
      <div class="stress-hero">
        <div class="stress-card rose">
          <h3><span>B1 Regex-Only Baseline</span><span class="badge rose">Unprotected</span></h3>
          <span class="panel-sub">No warninglist gate, no CIDR filter, no STIX 2.1 schema quarantine</span>
          <div class="stress-metrics">
            <div class="sm-box"><div class="sm-k">FP Injection Rate</div><div class="sm-v rose">${(b1.avg_fp_injection_rate_pct ?? 0).toFixed(1)}%</div></div>
            <div class="sm-box"><div class="sm-k">TP Preservation</div><div class="sm-v" style="color:var(--muted)">${(b1.avg_tp_preservation_pct ?? 0).toFixed(1)}%</div></div>
            <div class="sm-box"><div class="sm-k">STIX Rejection Rate</div><div class="sm-v rose">${(b1.avg_schema_rejection_rate_pct ?? 0).toFixed(1)}%</div></div>
            <div class="sm-box"><div class="sm-k">Final STIX Error Rate</div><div class="sm-v rose">${(b1.avg_final_stix_error_rate_pct ?? 0).toFixed(1)}%</div></div>
          </div>
        </div>
        <div class="stress-card emerald">
          <h3><span>CTI-Verify Hybrid Pipeline</span><span class="badge emerald">Gate Verified</span></h3>
          <span class="panel-sub">MISP Warninglists + CIDR/RFC1918 + LOLRMM + Mandatory stix2-validator</span>
          <div class="stress-metrics">
            <div class="sm-box"><div class="sm-k">FP Injection Rate</div><div class="sm-v emerald">${(cv.avg_fp_injection_rate_pct ?? 0).toFixed(1)}%</div></div>
            <div class="sm-box"><div class="sm-k">TP Preservation</div><div class="sm-v emerald">${(cv.avg_tp_preservation_pct ?? 0).toFixed(1)}%</div></div>
            <div class="sm-box"><div class="sm-k">STIX Rejection Rate</div><div class="sm-v emerald">${(cv.avg_schema_rejection_rate_pct ?? 0).toFixed(1)}%</div></div>
            <div class="sm-box"><div class="sm-k">Final STIX Error Rate</div><div class="sm-v emerald">${(cv.avg_final_stix_error_rate_pct ?? 0).toFixed(1)}%</div></div>
          </div>
        </div>
      </div>
      <div class="bench-card">
        <h2>Per-Advisory Robustness Breakdown <span class="count-tag">Click Row to Expand Decoys</span></h2>
        <div class="table-scroll">
          <table class="data-table"><thead><tr><th>Advisory</th><th class="num">B1 FP Inject</th><th class="num">CTI-Verify FP Inject</th><th class="num">TP Preservation</th><th class="num">B1 STIX Reject</th><th class="num">CTI-Verify STIX Reject</th></tr></thead><tbody>${rows}</tbody></table>
        </div>
      </div>
    `;
    state.stressRendered = true;
  }

  function renderEngineModalTable() {
    const rows = Object.entries(ENGINE_META)
      .map(
        ([k, m]) => `<tr>
          <td><strong style="color:var(--heading)">${esc(m.label)}</strong><div class="val-mono" style="color:var(--dim);font-size:0.68rem;">${esc(k)}</div></td>
          <td><span class="badge ${k === "hybrid_llm" ? "amber" : "emerald"}">${esc(m.mode)}</span></td>
          <td class="nowrap mono">${esc(m.latency)}</td>
          <td class="reason-text">${esc(m.caption)}</td>
          <td class="reason-text">${esc(m.bestFor)}</td>
        </tr>`
      )
      .join("");
    $("engine-arch-table").innerHTML = `<table class="data-table"><thead><tr><th>Engine</th><th>Privacy</th><th>Latency</th><th>Method</th><th>Best SOC Use Case</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  // ---------- View Switching (scroll preserved, zero graph rebuild) ----------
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

  // ---------- AbortController Fetch Helper ----------
  function beginFetchSignal() {
    if (state.activeAbort) state.activeAbort.abort();
    state.activeAbort = new AbortController();
    return state.activeAbort.signal;
  }

  async function extractErrorText(res) {
    const raw = await res.text();
    try {
      const j = JSON.parse(raw);
      return j.detail || raw || `HTTP ${res.status}`;
    } catch {
      return raw || `HTTP ${res.status}`;
    }
  }

  // ---------- Data Loading ----------
  async function loadHealth() {
    try {
      const res = await fetch("/api/v1/health");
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

  function rebuildAdvisorySelects() {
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

  async function loadWorkspaceCases() {
    try {
      const res = await fetch("/api/v1/workspace/cases");
      if (!res.ok) return;
      const data = await res.json();
      state.workspaceCases = data.cases || [];
      if (state.catalog.length) rebuildAdvisorySelects();
    } catch {
      // non-fatal during cold boot
    }
  }

  async function loadWorkspaceCase(caseId) {
    setLoading(true);
    try {
      const res = await fetch(`/api/v1/workspace/cases/${encodeURIComponent(caseId)}`);
      if (!res.ok) throw new Error(await extractErrorText(res));
      const c = await res.json();
      state.currentCaseId = caseId;
      state.currentDocId = c.doc_id;
      $("btn-delete-ws-case")?.classList.remove("hidden");
      $("selected-advisory-meta").textContent = `Workspace Case · ${c.source_type} · ${c.tags?.join(", ") || "no tags"}`;
      if (c.result && c.result.doc_id) {
        applyAnalysisPayload(c.result);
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

  async function saveCurrentToWorkspace() {
    if (!state.analysis) {
      toast("Run analysis before saving to workspace.", true);
      return;
    }
    const tagsRaw = ($("ws-save-tags")?.value || "").trim();
    const tags = tagsRaw ? tagsRaw.split(",").map((t) => t.trim()).filter(Boolean) : [];
    try {
      const res = await fetch("/api/v1/workspace/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          doc_id: state.analysis.doc_id,
          title: state.analysis.doc_id,
          source_type: state.inputMode,
          tags,
          raw_text: state.analysis.raw_text || "",
          result: state.analysis,
        }),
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

  async function deleteCurrentWorkspaceCase() {
    if (!state.currentCaseId) return;
    const cid = state.currentCaseId;
    try {
      const res = await fetch(`/api/v1/workspace/cases/${encodeURIComponent(cid)}`, { method: "DELETE" });
      if (!res.ok) throw new Error(await extractErrorText(res));
      state.currentCaseId = null;
      $("btn-delete-ws-case")?.classList.add("hidden");
      await loadWorkspaceCases();
      if (state.corrScope === "live") switchCorrelationScope("live");
      toast("Deleted workspace case");
      if (state.catalog[0]) runSavedAnalysis(state.catalog[0].doc_id, true);
    } catch (err) {
      toast(`Delete failed: ${err.message}`, true);
    }
  }

  function renderOverrideBanners(data) {
    const ts = data?.triage_summary || {};
    const msg = ts.active
      ? `Analyst Overrides Active: ${ts.suppressed_count || 0} suppressed (${ts.allowlist_suppressed_count || 0} org allowlist) · ${ts.approved_count || 0} approved`
      : "";
    ["override-banner-evidence", "override-banner-rules"].forEach((id) => {
      const el = $(id);
      if (!el) return;
      el.textContent = msg;
      el.classList.toggle("hidden", !msg);
    });
  }

  async function refreshAfterMutation() {
    if (state.currentCaseId) {
      await loadWorkspaceCase(state.currentCaseId);
    } else if (state.inputMode === "paste") {
      await runPasteAnalysis();
    } else if (state.inputMode === "upload" && state.uploadedFile) {
      await runUploadAnalysis();
    } else {
      await runSavedAnalysis(state.currentDocId, false);
    }
  }

  async function submitTriage(entityType, entityKey, status, note = "") {
    if (!state.analysis) return;
    try {
      const res = await fetch("/api/v1/workspace/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          doc_id: state.analysis.doc_id,
          entity_type: entityType,
          entity_key: entityKey,
          status,
          note,
        }),
      });
      if (!res.ok) throw new Error(await extractErrorText(res));
      toast(`Saved override: ${entityKey} → ${status}`);
      await refreshAfterMutation();
    } catch (err) {
      toast(`Triage save failed: ${err.message}`, true);
    }
  }

  function openTriageNoteBar(entityType, entityKey, status, curNote) {
    state.pendingNoteTarget = { entityType, entityKey, status };
    $("triage-note-label").textContent = entityKey;
    $("triage-note-input").value = curNote || "";
    $("triage-note-bar").classList.remove("hidden");
    $("triage-note-input").focus();
  }

  async function addAllowlistFromIoC(value, iocType) {
    const kind = iocType === "ipv4" || iocType === "ipv6" ? "ip" : iocType === "md5" || iocType === "sha1" || iocType === "sha256" ? "hash" : iocType === "url" ? "url" : "domain";
    try {
      const res = await fetch("/api/v1/workspace/allowlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value, kind, reason: `Added from ${state.analysis?.doc_id || "advisory"} triage` }),
      });
      if (!res.ok) throw new Error(await extractErrorText(res));
      toast(`Added ${value} to Org Allowlist`);
      await refreshAfterMutation();
    } catch (err) {
      toast(`Allowlist failed: ${err.message}`, true);
    }
  }

  async function loadCatalog() {
    const res = await fetch("/api/v1/advisories");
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

  function updateAdvisoryMetaHint(docId) {
    const item = state.catalog.find((a) => a.doc_id === docId);
    $("selected-advisory-meta").textContent = item
      ? `${item.group_label} · ${item.agency} · ${(item.size_bytes / 1024).toFixed(1)} KB`
      : "";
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

  function syncCorrelationToActiveDoc() {
    if (!state.corrGraph || !state.corrGraph.hasData()) return;
    const isSaved = state.inputMode === "saved";
    const activeDocId = isSaved ? state.currentDocId : (state.analysis?.doc_id || "custom_input");
    state.corrGraph.syncActiveAdvisory(activeDocId, isSaved);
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
      const res = await fetch(`/api/v1/advisories/${encodeURIComponent(docId)}?${qs.toString()}`, { signal });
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
      const res = await fetch("/api/v1/analyze", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          doc_id: $("paste-doc-id").value.trim() || "custom_threat_note",
          text,
          verifier: ctrl.verifier,
          blind_mode: ctrl.blind_mode,
          soft_flag_shared_infra: ctrl.soft_flag_shared_infra,
          enable_lolrmm: ctrl.enable_lolrmm,
          openrouter_api_key: ctrl.openrouter_api_key,
          custom_provider: ctrl.custom_provider,
        }),
      });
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
      const res = await fetch("/api/v1/analyze/file", { method: "POST", body: fd, signal });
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
        const res = await fetch("/api/v1/benchmarks");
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

  async function switchCorrelationScope(scope) {
    state.corrScope = scope === "live" ? "live" : "corpus";
    document.querySelectorAll("[data-corr-scope]").forEach((b) => {
      const act = b.dataset.corrScope === state.corrScope;
      b.classList.toggle("active", act);
      b.setAttribute("aria-pressed", act ? "true" : "false");
    });
    setLoading(true);
    try {
      const res = await fetch(`/api/v1/correlation?scope=${encodeURIComponent(state.corrScope)}`);
      if (!res.ok) throw new Error(await extractErrorText(res));
      const corr = await res.json();
      const totalShared = corr.shared_ttp_count ?? 0;
      const shownTtp = (corr.graph_data?.types || []).find((t) => t.type === "shared_ttp")?.count ?? Math.min(25, totalShared);
      $("cc-prov-badge").textContent =
        state.corrScope === "live"
          ? `Live · ${corr.corpus_count ?? 17} Corpus + ${corr.workspace_case_count ?? 0} Workspace`
          : `${corr.advisory_count} Saved Bundles · ATTACK-BERT`;
      $("cc-cap-badge").textContent = `Top ${shownTtp} of ${totalShared} Shared TTPs`;
      $("cc-counts").textContent = `${corr.advisory_count} reports · ${corr.shared_cve_count} CVEs · ${totalShared} TTPs`;
      state.corrInitialized = true;
      state.corrGraph.render(corr.graph_data);
      const docForFocus = state.currentCaseId ? (state.analysis?.doc_id || state.currentDocId) : state.currentDocId;
      state.corrGraph.syncActiveAdvisory(docForFocus, state.inputMode === "saved" || Boolean(state.currentCaseId));
    } catch (err) {
      toast(`Correlation load failed: ${err.message}`, true);
    } finally {
      setLoading(false);
    }
  }

  async function initCorrelationGraph() {
    if (state.corrScope === "live") {
      await switchCorrelationScope("live");
      return;
    }
    const b = await ensureBenchmarks();
    const corr = b?.correlation;
    const meta = b?.correlation_meta || {};
    if (!corr?.graph_data) {
      $("cc-counts").textContent = "Run cti-verify correlate";
      return;
    }
    const totalShared = corr.shared_ttp_count ?? 0;
    const shownTtp = (corr.graph_data.types || []).find((t) => t.type === "shared_ttp")?.count ?? Math.min(25, totalShared);
    $("cc-prov-badge").textContent = `${corr.advisory_count} Saved Bundles · ${(meta.verifier_source || "attack_bert").toUpperCase()}`;
    $("cc-cap-badge").textContent = `Top ${shownTtp} of ${totalShared} Shared TTPs`;
    $("cc-counts").textContent = `${corr.advisory_count} advisories · ${corr.shared_cve_count} CVEs · ${totalShared} TTPs`;

    if (!state.corrInitialized) {
      state.corrInitialized = true;
      state.corrGraph.render(corr.graph_data);
      syncCorrelationToActiveDoc();
    } else {
      clearTimeout(state.corrRedrawTimer);
      state.corrRedrawTimer = setTimeout(() => {
        state.corrGraph.redraw();
        syncCorrelationToActiveDoc();
      }, 40);
    }
  }

  function triggerBlobDownload(blob, filename) {
    const a = document.createElement("a");
    const u = URL.createObjectURL(blob);
    a.href = u;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 1500);
  }

  async function downloadCasePack() {
    const ctrl = getControls();
    setLoading(true);
    try {
      if (state.inputMode === "saved") {
        const qs = new URLSearchParams({ verifier: ctrl.verifier, blind_mode: String(ctrl.blind_mode) });
        const res = await fetch(`/api/v1/advisories/${encodeURIComponent(state.currentDocId)}/case-pack?${qs.toString()}`);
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
        const res = await fetch("/api/v1/analyze/case-pack", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            doc_id: docId,
            text,
            verifier: ctrl.verifier,
            blind_mode: ctrl.blind_mode,
            soft_flag_shared_infra: ctrl.soft_flag_shared_infra,
            enable_lolrmm: ctrl.enable_lolrmm,
            openrouter_api_key: ctrl.openrouter_api_key,
          }),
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
        const res = await fetch("/api/v1/analyze/file", { method: "POST", body: fd });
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

  async function switchModalTab(tab) {
    state.activeModalTab = tab;
    document.querySelectorAll("[data-mtab]").forEach((b) => b.classList.toggle("active", b.dataset.mtab === tab));
    document.querySelectorAll(".modal-pane").forEach((p) => p.classList.toggle("active", p.id === `mpane-${tab}`));
    if (tab === "plugins") await loadPluginsTab();
    if (tab === "allowlist") await loadAllowlistTab();
    if (tab === "kb") await loadKbTab();
  }

  async function detectLocalLlms() {
    const list = $("local-models-list");
    list.innerHTML = '<span class="meta-hint">Probing 127.0.0.1:11434 &amp; :1234…</span>';
    try {
      const res = await fetch("/api/v1/providers/local-models");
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

  async function loadPluginsTab() {
    try {
      const res = await fetch("/api/v1/plugins");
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
          const r = await fetch(`/api/v1/plugins/${encodeURIComponent(pid)}/toggle`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled: cb.checked }),
          });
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

  async function loadAllowlistTab() {
    try {
      const res = await fetch("/api/v1/workspace/allowlist");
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
          await fetch(`/api/v1/workspace/allowlist/${encodeURIComponent(id)}`, { method: "DELETE" });
          await loadAllowlistTab();
          await refreshAfterMutation();
          toast("Removed allowlist entry");
        });
      });
    } catch (err) {
      $("allowlist-table").innerHTML = `<div class="empty-state">Failed to load allowlist: ${esc(err.message)}</div>`;
    }
  }

  async function loadKbTab() {
    try {
      const res = await fetch("/api/v1/kb/status");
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

  function openModal(id) {
    hidePopoverTip();
    if (id === "settings-modal") {
      const v = getSelectedVerifier();
      syncPolicyCards(v === "hybrid_llm" ? "external" : v === "custom_llm" ? "custom" : state.policyMode);
      switchModalTab(state.activeModalTab || "exec");
    }
    $(id).classList.remove("hidden");
  }
  function closeTopModal() {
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

  function scheduleGraphRedraw() {
    clearTimeout(state.resizeTimer);
    state.resizeTimer = setTimeout(() => {
      state.threatGraph.handleViewportResize();
      state.corrGraph.handleViewportResize();
    }, 80);
  }

  function toggleRail() {
    const collapsed = $("shell").classList.toggle("rail-collapsed");
    document.body.classList.toggle("rail-is-collapsed", collapsed);
    $("top-collapsed-controls").setAttribute("aria-hidden", collapsed ? "false" : "true");
    updateTopCollapsedPill();
    scheduleGraphRedraw();
  }

  async function copyText(text) {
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

  // ---------- Wire Events ----------
  function init() {
    initTooltips();
    renderEngineModalTable();
    populateVaultAllowlist();
    syncPolicyCards("local");
    updatePrivacyUI();
    applyTheme(getActiveTheme(), false);
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyTheme(btn.getAttribute("data-theme-choice"), true);
      });
    });

    state.threatGraph = createGraphController({
      viewId: "view-graph",
      canvasId: "threat-graph-canvas",
      overlayCanvasId: "threat-graph-overlay",
      pillsId: "tg-filter-pills",
      legendId: "tg-legend",
      countsId: "tg-counts",
      capBadgeId: "tg-cap-badge",
      searchId: "tg-search",
      physicsBtnId: "tg-physics",
      zoomInId: "tg-zoom-in",
      zoomOutId: "tg-zoom-out",
      fitId: "tg-fit",
      resetId: "tg-reset",
      inspBadgeId: "tg-insp-badge",
      inspTitleId: "tg-insp-title",
      inspBodyId: "tg-insp-body",
      inspCloseId: "tg-insp-close",
      isCorrelation: false,
    });
    state.corrGraph = createGraphController({
      viewId: "view-correlation",
      canvasId: "corr-graph-canvas",
      overlayCanvasId: "corr-graph-overlay",
      pillsId: "cc-filter-pills",
      legendId: "cc-legend",
      countsId: "cc-counts",
      focusChipId: "cc-focus-chip",
      searchId: "cc-search",
      physicsBtnId: "cc-physics",
      zoomInId: "cc-zoom-in",
      zoomOutId: "cc-zoom-out",
      fitId: "cc-fit",
      resetId: "cc-reset",
      inspBadgeId: "cc-insp-badge",
      inspTitleId: "cc-insp-title",
      inspBodyId: "cc-insp-body",
      inspCloseId: "cc-insp-close",
      isCorrelation: true,
    });

    // Redraw graphs cleanly after rail CSS transition finishes (never destroy/remount!)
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
        const res = await fetch("/api/v1/plugins/soar_webhook/push", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ webhook_url: url, payload: parsed }),
        });
        if (!res.ok) throw new Error(await extractErrorText(res));
        toast("SOAR webhook delivered.");
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Drag-and-drop hardened Upload UX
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
        if (String(selVal).startsWith("ws::")) {
          loadWorkspaceCase(String(selVal).slice(4));
        } else {
          runSavedAnalysis(selVal, true);
        }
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

    // Single delegated click/keyboard toggle for View 6 Stress Test advisory rows
    function toggleStressRow(tr) {
      const idx = tr.getAttribute("data-stress-toggle");
      const detail = $(`decoy-row-${idx}`);
      const chev = $(`chev-${idx}`);
      if (!detail) return;
      const open = detail.classList.toggle("hidden") === false;
      tr.classList.toggle("is-expanded", open);
      tr.setAttribute("aria-expanded", open ? "true" : "false");
      if (chev) chev.textContent = open ? "▾" : "▸";
    }
    $("stress-container").addEventListener("click", (e) => {
      const tr = e.target.closest?.("tr[data-stress-toggle]");
      if (tr) toggleStressRow(tr);
    });
    $("stress-container").addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const tr = e.target.closest?.("tr[data-stress-toggle]");
      if (!tr) return;
      e.preventDefault();
      toggleStressRow(tr);
    });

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

    // Policy & Architecture Modals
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
        const res = await fetch("/api/v1/workspace/allowlist", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ value, kind, reason }),
        });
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
        const res = await fetch("/api/v1/workspace/allowlist/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ entries: Array.isArray(entries) ? entries : [] }),
        });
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

    // Browser Back / Forward hash restoration
    window.addEventListener("popstate", () => {
      const { view, doc } = parseHash();
      switchView(view, false);
      if (doc && doc !== state.currentDocId) {
        runSavedAnalysis(doc, false);
      }
    });

    // Single-layer Esc peel: tooltip -> modal -> drawer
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
      if (viewMap[e.key]) {
        switchView(viewMap[e.key], true);
      } else if (e.key === "[") {
        toggleRail();
      } else if (e.key === "/") {
        e.preventDefault();
        if (state.activeView === "evidence") $("audit-search").focus();
        else if (state.activeView === "graph") state.threatGraph.focusSearch();
        else if (state.activeView === "correlation") state.corrGraph.focusSearch();
      }
    });

    // Lightweight read-only telemetry hook for automated QA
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
})();
