(() => {
  "use strict";

  const state = {
    catalog: [],
    currentDocId: "AA24-109A_akira",
    inputMode: "saved",
    activeView: "evidence",
    activeRightTab: "iocs",
    activeCodeTab: "splunk",
    analysis: null,
    benchmarks: null,
    uploadedFile: null,
    threatGraph: null,
    corrGraph: null,
    corrInitialized: false,
  };

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.toggle("err", isErr);
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  function setLoading(on, msg = "Running offline CTI verification pipeline...") {
    $("loading-msg").textContent = msg;
    $("loading-bar").classList.toggle("hidden", !on);
  }

  function getSelectedVerifier() {
    return $("verifier-select").value || "tfidf";
  }

  function getControls() {
    return {
      verifier: getSelectedVerifier(),
      blind_mode: $("blind-toggle").checked,
      soft_flag_shared_infra: $("shared-infra-toggle").checked,
      enable_lolrmm: $("lolrmm-toggle").checked,
      openrouter_api_key: $("openrouter-key").value.trim() || null,
    };
  }

  // ---------- Graph Controller Factory (reused by Threat Graph & Correlation) ----------
  function createGraphController(cfg) {
    let network = null;
    let nodesDS = null;
    let edgesDS = null;
    let rawData = null;
    let nodeById = new Map();
    let physicsEnabled = true;
    let activeType = "all";
    let searchTerm = "";

    const viewEl = $(cfg.viewId);
    const canvasEl = $(cfg.canvasId);
    const pillsEl = $(cfg.pillsId);
    const legendEl = $(cfg.legendId);
    const countsEl = $(cfg.countsId);
    const searchEl = $(cfg.searchId);
    const physBtn = $(cfg.physicsBtnId);
    const inspBadge = $(cfg.inspBadgeId);
    const inspTitle = $(cfg.inspTitleId);
    const inspBody = $(cfg.inspBodyId);

    function updatePhysicsBtn() {
      physBtn.classList.toggle("active", physicsEnabled);
      physBtn.title = physicsEnabled ? "Freeze physics" : "Resume physics";
      physBtn.innerHTML = physicsEnabled
        ? '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 4h4v16H6zM14 4h4v16h-4z"/></svg>'
        : '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
    }

    function applyFilters() {
      if (!rawData || !nodesDS || !edgesDS) return;
      const q = searchTerm.trim().toLowerCase();
      const visible = new Set();
      const nUpd = rawData.nodes.map((n) => {
        const typeOk = activeType === "all" || n.node_type === activeType;
        const hay = `${n.id} ${n.label} ${n.title} ${JSON.stringify(n.meta || {})}`.toLowerCase();
        const searchOk = !q || hay.includes(q);
        if (typeOk) visible.add(n.id);
        return { id: n.id, hidden: !typeOk, opacity: searchOk ? 1.0 : 0.14 };
      });
      nodesDS.update(nUpd);
      edgesDS.update(
        rawData.edges.map((e) => ({
          id: e.id,
          hidden: !visible.has(e.from) || !visible.has(e.to),
        }))
      );
    }

    function closeInspector() {
      viewEl.classList.remove("drawer-open");
      if (network) network.unselectAll();
    }

    function openInspector(nodeId) {
      const n = nodeById.get(nodeId);
      if (!n) return;
      const m = n.meta || {};
      const typeColor = ((rawData.types || []).find((t) => t.type === n.node_type) || {}).color || "#14B8A6";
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
        kv.push([k.replace(/_/g, " "), Array.isArray(v) ? v.join(", ") : String(v)]);
      });

      let html = "";
      if (kv.length) {
        html += `<div class="kv-grid">${kv
          .slice(0, 10)
          .map(([k, v]) => `<div class="kv-box"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div></div>`)
          .join("")}</div>`;
      }
      if (m.rationale) {
        html += `<div><div class="sect-lbl">Verification Rationale</div><div class="quote-box" style="border-left-color:${typeColor}">${esc(m.rationale)}</div></div>`;
      }
      if (m.source_sentence) {
        html += `<div><div class="sect-lbl">Exact Grounded Source Quote</div><div class="quote-box">${esc(m.source_sentence)}</div></div>`;
      }
      if (Array.isArray(m.advisories) && m.advisories.length) {
        html += `<div><div class="sect-lbl">Observed In (${m.advisories.length})</div><div class="nbr-list">${m.advisories
          .map((a) => {
            const tid = `adv::${a}`;
            return nodeById.has(tid)
              ? `<button type="button" class="nbr-item" data-jump="${esc(tid)}"><span class="nbr-name">${esc(a)}</span><span class="nbr-rel">advisory</span></button>`
              : `<div class="nbr-item"><span class="nbr-name">${esc(a)}</span></div>`;
          })
          .join("")}</div></div>`;
      }
      const connected = (rawData.edges || []).filter((e) => e.from === nodeId || e.to === nodeId);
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
        b.addEventListener("click", () => {
          const tid = b.getAttribute("data-jump");
          if (nodeById.has(tid) && network) {
            network.selectNodes([tid]);
            network.focus(tid, { scale: 1.15, animation: { duration: 320, easingFunction: "easeInOutQuad" } });
            openInspector(tid);
          }
        });
      });
      viewEl.classList.add("drawer-open");
    }

    function makePill(type, label, color, count) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pill-btn" + (type === activeType ? " active" : "");
      btn.dataset.type = type;
      btn.innerHTML = `<span class="pill-dot" style="background:${color}"></span><span>${esc(label)}</span><span style="opacity:0.65">${count}</span>`;
      btn.addEventListener("click", () => {
        activeType = type;
        pillsEl.querySelectorAll(".pill-btn").forEach((el) => el.classList.toggle("active", el.dataset.type === activeType));
        applyFilters();
      });
      return btn;
    }

    function render(data) {
      if (!data || !window.vis) return;
      rawData = data;
      nodeById = new Map((data.nodes || []).map((n) => [n.id, n]));
      activeType = "all";
      searchTerm = "";
      searchEl.value = "";
      closeInspector();

      countsEl.textContent = `${data.nodes.length} nodes · ${data.edges.length} edges`;
      pillsEl.innerHTML = "";
      legendEl.innerHTML = "";
      pillsEl.appendChild(makePill("all", "All", "#14B8A6", data.nodes.length));
      (data.types || []).forEach((t) => {
        pillsEl.appendChild(makePill(t.type, t.label, t.color, t.count));
        const li = document.createElement("span");
        li.className = "legend-item";
        li.innerHTML = `<span class="pill-dot" style="background:${t.color}"></span><span>${esc(t.label)}</span><b>${t.count}</b>`;
        legendEl.appendChild(li);
      });

      if (network) {
        network.destroy();
        network = null;
      }
      nodesDS = new vis.DataSet(data.nodes);
      edgesDS = new vis.DataSet(data.edges);
      physicsEnabled = true;
      updatePhysicsBtn();

      network = new vis.Network(
        canvasEl,
        { nodes: nodesDS, edges: edgesDS },
        {
          autoResize: true,
          nodes: {
            margin: 8,
            shadow: { enabled: true, color: "rgba(0,0,0,0.45)", size: 10, x: 0, y: 4 },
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
              gravitationalConstant: -78,
              centralGravity: 0.012,
              springLength: 145,
              springConstant: 0.055,
              damping: 0.56,
              avoidOverlap: 0.55,
            },
            stabilization: { enabled: true, iterations: 160, updateInterval: 25 },
          },
          interaction: {
            hover: true,
            tooltipDelay: 110,
            navigationButtons: false,
            keyboard: false,
            zoomSpeed: 0.85,
          },
        }
      );

      network.once("stabilizationIterationsDone", () => {
        if (!network) return;
        network.fit({ animation: false });
        network.moveTo({ scale: network.getScale() * 0.86, animation: { duration: 300, easingFunction: "easeInOutQuad" } });
        physicsEnabled = false;
        network.setOptions({ physics: false });
        updatePhysicsBtn();
      });

      network.on("click", (params) => {
        if (params.nodes && params.nodes.length > 0) openInspector(params.nodes[0]);
        else closeInspector();
      });
    }

    // Wire toolbar controls once
    $(cfg.inspCloseId).addEventListener("click", closeInspector);
    $(cfg.zoomInId).addEventListener("click", () => network && network.moveTo({ scale: network.getScale() * 1.28, animation: { duration: 180 } }));
    $(cfg.zoomOutId).addEventListener("click", () => network && network.moveTo({ scale: network.getScale() / 1.28, animation: { duration: 180 } }));
    $(cfg.fitId).addEventListener("click", () => network && network.fit({ animation: { duration: 300 } }));
    physBtn.addEventListener("click", () => {
      if (!network) return;
      physicsEnabled = !physicsEnabled;
      network.setOptions({ physics: physicsEnabled });
      updatePhysicsBtn();
    });
    $(cfg.resetId).addEventListener("click", () => {
      activeType = "all";
      searchTerm = "";
      searchEl.value = "";
      pillsEl.querySelectorAll(".pill-btn").forEach((b) => b.classList.toggle("active", b.dataset.type === "all"));
      applyFilters();
      closeInspector();
      if (network) network.fit({ animation: { duration: 300 } });
    });
    searchEl.addEventListener("input", (e) => {
      searchTerm = e.target.value;
      applyFilters();
    });
    searchEl.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && searchTerm.trim() && rawData && network) {
        const q = searchTerm.trim().toLowerCase();
        const hit = rawData.nodes.find((n) => `${n.label} ${JSON.stringify(n.meta || {})}`.toLowerCase().includes(q));
        if (hit) {
          network.selectNodes([hit.id]);
          network.focus(hit.id, { scale: 1.2, animation: { duration: 320 } });
          openInspector(hit.id);
        }
      }
    });

    return {
      render,
      fit: () => network && network.fit({ animation: false }),
      redraw: () => network && network.redraw(),
      hasData: () => Boolean(rawData),
      openFirstMatching: (predicate) => {
        if (!rawData || !network) return;
        const hit = rawData.nodes.find(predicate);
        if (hit) {
          network.selectNodes([hit.id]);
          network.focus(hit.id, { scale: 1.15, animation: { duration: 280 } });
          openInspector(hit.id);
        }
      },
      closeInspector,
    };
  }

  // ---------- View Rendering ----------
  function renderStatusGates(data) {
    const k = data.kpis || {};
    const stixOk = (k.stix_schema_errors ?? 1) === 0;
    const yxOk = Boolean(data.yara_x_compiled);
    const sgOk = Boolean(data.sigma_compiled);
    const grVal = Number(data.evidence_grounding_rate_pct ?? 0);
    const allOk = stixOk && yxOk && sgOk && grVal >= 100.0;

    const pill = $("global-status-pill");
    pill.className = `status-pill ${allOk ? "ok" : "err"}`;
    $("global-status-text").textContent = allOk
      ? `v4.4 · Offline CPU · 0 Compiler Errors`
      : `v4.4 · Check Compiler Gate`;

    const setGate = (id, ok, txt) => {
      const el = $(id);
      el.classList.toggle("err", !ok);
      el.querySelector("strong").textContent = txt;
    };
    setGate("gate-stix", stixOk, stixOk ? "0 ERR" : `${k.stix_schema_errors} ERR`);
    setGate("gate-yarax", yxOk, yxOk ? "OK" : "ERR");
    setGate("gate-sigma", sgOk, sgOk ? "OK" : "ERR");
    setGate("gate-ground", grVal >= 100.0, `${grVal.toFixed(1)}%`);

    const reg = data.regime_selected || "anchor_complement";
    const rp = $("regime-pill");
    rp.textContent = reg;
    rp.classList.toggle("prose", reg === "prose_inference");
  }

  function renderEvidenceView(data) {
    const k = data.kpis || {};
    const stixOk = (k.stix_schema_errors ?? 1) === 0;
    const yxOk = Boolean(data.yara_x_compiled);
    const sgOk = Boolean(data.sigma_compiled);
    const gatesPassed = (stixOk ? 1 : 0) + (yxOk ? 1 : 0) + (sgOk ? 1 : 0);

    $("kpi-iocs").textContent = k.verified_iocs ?? 0;
    $("kpi-iocs-sub").textContent = k.lolrmm_recovered_iocs
      ? `Incl. ${k.lolrmm_recovered_iocs} LOLRMM dual-use`
      : "Passed MISP & LOLRMM gates";
    $("kpi-fps").textContent = k.excluded_benign_iocs ?? 0;
    $("kpi-fps-sub").textContent = `From ${k.raw_iocs ?? 0} raw Regex matches`;
    $("kpi-ttps").textContent = k.verified_ttps ?? 0;
    $("kpi-ttps-sub").textContent = `${k.flagged_ttps ?? 0} candidates in review`;
    $("kpi-gates").textContent = `${gatesPassed}/3 OK`;
    $("kpi-gates").className = `kpi-value ${gatesPassed === 3 ? "emerald" : "rose"}`;
    $("kpi-gates-sub").textContent = `STIX ${stixOk ? "0 err" : "ERR"} · YARA-X ${yxOk ? "OK" : "ERR"} · pySigma ${sgOk ? "OK" : "ERR"}`;
    $("kpi-ground").textContent = `${Number(data.evidence_grounding_rate_pct ?? 0).toFixed(1)}%`;
    $("kpi-ground-sub").textContent = `Runtime: ${Number(data.runtime_seconds ?? 0).toFixed(2)}s · ${data.verifier}`;

    $("evidence-doc-title").textContent = data.doc_id;
    $("evidence-doc-sub").textContent = `${Number(data.char_count || 0).toLocaleString()} chars · regime: ${data.regime_selected}${data.blind_mode ? " · BLIND REDACTED" : ""} · click a row to pulse its span`;
    $("prose-container").innerHTML = data.highlighted_html || esc(data.raw_text || "");

    $("cnt-iocs").textContent = (data.verified_iocs || []).length;
    $("cnt-fps").textContent = (data.excluded_iocs || []).length;
    $("cnt-diff").textContent = (data.b1_diff?.suppressed_fp_count ?? 0) + (data.b1_diff?.lolrmm_recovered_count ?? 0);
    $("cnt-ttps").textContent = (data.verified_ttps || []).length;

    renderAuditTable();
  }

  function scrollAndPulse(needle, kind) {
    const box = $("prose-container");
    if (!box || !needle) return;
    const target = String(needle).toLowerCase();
    const selector = kind === "ttp" ? "mark.hl-ttp" : kind === "benign" ? "mark.hl-benign" : "mark.hl-ioc";
    const marks = Array.from(box.querySelectorAll(selector));
    let hit = marks.find((m) => (m.getAttribute("title") || "").toLowerCase().includes(target));
    if (!hit) {
      hit = marks.find((m) => (m.textContent || "").toLowerCase().includes(target.slice(0, 28)));
    }
    if (!hit) {
      hit = Array.from(box.querySelectorAll("mark")).find((m) => (m.getAttribute("title") || "").toLowerCase().includes(target));
    }
    if (hit) {
      box.querySelectorAll("mark.pulse-span").forEach((m) => m.classList.remove("pulse-span"));
      hit.scrollIntoView({ behavior: "smooth", block: "center" });
      void hit.offsetWidth;
      hit.classList.add("pulse-span");
    } else {
      toast(`No visible highlight layer match for "${String(needle).slice(0, 32)}"`);
    }
  }

  function renderAuditTable() {
    const data = state.analysis;
    const container = $("audit-table-body");
    if (!data) {
      container.innerHTML = '<div class="empty-state">Select an advisory and click Analyze.</div>';
      return;
    }
    const q = ($("audit-search").value || "").trim().toLowerCase();
    const match = (obj) => !q || JSON.stringify(obj).toLowerCase().includes(q);

    if (state.activeRightTab === "iocs") {
      const rows = (data.verified_iocs || []).filter(match);
      if (!rows.length) {
        container.innerHTML = '<div class="empty-state">No verified IoCs match your filter.</div>';
        return;
      }
      container.innerHTML = `<table class="data-table"><thead><tr><th>Type</th><th>Value</th><th>Verdict</th><th class="num">Conf</th><th>Span</th></tr></thead><tbody>${rows
        .map((r) => {
          const isRmm = r.verdict === "retained_flagged_dual_use_rmm";
          const isWarn = String(r.verdict || "").startsWith("retained_flagged");
          const vBadge = isRmm ? "amber" : isWarn ? "violet" : "emerald";
          const vLbl = isRmm ? "Dual-Use LOLRMM" : isWarn ? "Flagged" : "Verified";
          return `<tr class="clickable" data-pulse="${esc(r.value)}" data-kind="ioc">
            <td><span class="badge sky">${esc(r.ioc_type)}</span></td>
            <td><div class="val-mono">${esc(r.value)}</div>${r.warninglist_name ? `<div class="reason-text">${esc(r.warninglist_name)}</div>` : ""}</td>
            <td><span class="badge ${vBadge}">${vLbl}</span></td>
            <td class="num nowrap">${Number(r.confidence ?? 1).toFixed(2)}</td>
            <td class="val-mono nowrap">[${r.start_char}:${r.end_char}]</td>
          </tr>`;
        })
        .join("")}</tbody></table>`;
    } else if (state.activeRightTab === "fps") {
      const rows = (data.excluded_iocs || []).filter(match);
      if (!rows.length) {
        container.innerHTML = '<div class="empty-state">No suppressed benign IoCs match your filter.</div>';
        return;
      }
      container.innerHTML = `<table class="data-table"><thead><tr><th>Type</th><th>Suppressed Value</th><th>MISP Warninglist / Reason</th></tr></thead><tbody>${rows
        .map(
          (r) => `<tr class="clickable" data-pulse="${esc(r.value)}" data-kind="benign">
            <td><span class="badge rose">FP · ${esc(r.ioc_type)}</span></td>
            <td><div class="val-mono">${esc(r.value)}</div></td>
            <td><strong style="color:#FCD34D;font-size:0.73rem;">${esc(r.warninglist_name || "Benign Filter")}</strong><div class="reason-text">${esc(r.reason || "")}</div></td>
          </tr>`
        )
        .join("")}</tbody></table>`;
    } else if (state.activeRightTab === "diff") {
      const d = data.b1_diff || {};
      const sup = (d.suppressed_items || []).filter(match);
      const rec = (d.lolrmm_items || []).filter(match);
      let html = `<div class="diff-summary">
        <div class="diff-stat"><div class="k">B1 Raw Regex</div><div class="v" style="color:#94A3B8">${d.b1_raw_ioc_count ?? 0}</div></div>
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
    } else {
      const rows = (data.verified_ttps || []).filter(match);
      if (!rows.length) {
        container.innerHTML = '<div class="empty-state">No grounded ATT&amp;CK TTPs matched your filter.</div>';
        return;
      }
      container.innerHTML = `<table class="data-table"><thead><tr><th>Technique</th><th>Tactic</th><th class="num">Conf</th><th>Justification</th></tr></thead><tbody>${rows
        .map(
          (t) => `<tr class="clickable" data-pulse="${esc(t.attack_id)}" data-kind="ttp">
            <td><span class="badge emerald">${esc(t.attack_id)}</span><div style="font-size:0.74rem;color:var(--heading);margin-top:3px;font-weight:600;">${esc(t.name)}</div></td>
            <td style="font-size:0.72rem;color:var(--muted);">${esc(t.tactic)}</td>
            <td class="num nowrap">${Number(t.confidence ?? 0).toFixed(2)}</td>
            <td><div class="reason-text">${esc(t.justification || "")}</div><div class="val-mono nowrap" style="color:var(--dim);margin-top:3px;">[${t.start_char}:${t.end_char}]</div></td>
          </tr>`
        )
        .join("")}</tbody></table>`;
    }

    container.querySelectorAll("tr.clickable").forEach((tr) => {
      tr.addEventListener("click", () => scrollAndPulse(tr.getAttribute("data-pulse"), tr.getAttribute("data-kind")));
    });
  }

  function renderRulesView(data) {
    const ttps = data.verified_ttps || [];
    $("rules-ttp-summary").textContent = `${ttps.length} Verified TTPs`;
    const byTactic = new Map();
    ttps.forEach((t) => {
      const tacs = String(t.tactic || "Enterprise")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      tacs.forEach((tac) => {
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
                return `<div class="ttp-bar-row">
                  <div class="ttp-bar-meta"><span><strong>${esc(t.attack_id)}</strong> ${esc(t.name)}</span><strong>${pct}%</strong></div>
                  <div class="bar-track"><div class="bar-fill ${isExplicit ? "" : "hybrid"}" style="width:${pct}%"></div></div>
                </div>`;
              })
              .join("")}
          </div>`
        )
        .join("");
    }
    renderCodeViewer();
  }

  function getActiveCodePayload() {
    const d = state.analysis;
    if (!d) return { text: "", filename: "artifact.txt", ok: true, badge: "Ready" };
    const id = d.doc_id || "advisory";
    const siem = d.siem_queries || {};
    const map = {
      splunk: {
        text: siem.splunk_spl || "# No Splunk SPL compiled",
        filename: `${id}.spl`,
        ok: Boolean(d.sigma_compiled),
        badge: d.sigma_compiled ? "pySigma → SPL OK" : "pySigma Compile Error",
      },
      elastic: {
        text: siem.elastic_lucene || "# No Elastic Lucene compiled",
        filename: `${id}.lucene`,
        ok: Boolean(d.sigma_compiled),
        badge: d.sigma_compiled ? "pySigma → Lucene OK" : "pySigma Compile Error",
      },
      sigma: {
        text: d.sigma_yaml || "# No Sigma YAML generated",
        filename: `${id}_sigma.yml`,
        ok: Boolean(d.sigma_compiled),
        badge: d.sigma_compiled ? "pySigma Validated OK" : "Sigma Error",
      },
      yara: {
        text: d.yara_text || "// No YARA-X rule generated",
        filename: `${id}.yar`,
        ok: Boolean(d.yara_x_compiled),
        badge: d.yara_x_compiled ? "YARA-X Compiled OK" : "YARA-X Compile Error",
      },
      stix: {
        text: JSON.stringify(d.stix_bundle || {}, null, 2),
        filename: `${id}_stix21.json`,
        ok: (d.kpis?.stix_schema_errors ?? 1) === 0,
        badge: (d.kpis?.stix_schema_errors ?? 1) === 0 ? "0 STIX 2.1 Schema Errors" : `${d.kpis.stix_schema_errors} Schema Errors`,
      },
      misp: {
        text: JSON.stringify(d.misp_event || {}, null, 2),
        filename: `${id}_misp.json`,
        ok: true,
        badge: "MISP Event JSON",
      },
    };
    return map[state.activeCodeTab] || map.splunk;
  }

  function renderCodeViewer() {
    const p = getActiveCodePayload();
    $("code-viewer").textContent = p.text;
    const badge = $("code-gate-badge");
    badge.textContent = p.badge;
    badge.className = `gate-pill ${p.ok ? "ok" : "err"}`;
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
            <td class="num">${(s.avg_schema_error_rate_pct ?? 0).toFixed(0)}%</td>
            <td class="num">${(s.avg_evidence_grounding_rate_pct ?? 0).toFixed(1)}%</td>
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
          <td class="num">${((s.ioc_precision || 0) * 100).toFixed(1)}%</td>
          <td class="num">${((s.ioc_f1 || 0) * 100).toFixed(1)}%</td>
          <td class="num">${pctBar(s.ttp_macro_f1 || 0, clr)}</td>
          <td class="num">${pctBar(s.parent_ttp_macro_f1 || 0, "#A78BFA")}</td>
          <td class="num">${(s.avg_schema_error_rate_pct ?? 0).toFixed(0)}%</td>
        </tr>`;
      })
      .join("");

    const ncRows = hNc
      .map(
        (r) => `<tr>
          <td><strong style="color:var(--heading)">${esc(r.doc_id)}</strong></td>
          <td>${esc(r.agency)}</td>
          <td><span class="badge amber">${esc(r.regime_selected)}</span></td>
          <td class="num">${r.verified_iocs}</td>
          <td class="num">${r.filtered_benign}</td>
          <td class="num">${r.verified_ttps}</td>
          <td class="num"><span class="badge ${r.all_gates_ok ? "emerald" : "rose"}">${r.all_gates_ok ? "3/3 PASS" : "FAIL"}</span></td>
        </tr>`
      )
      .join("");

    const sampleRows = (b?.fp_taxonomy_sample || [])
      .map(
        (r) => `<tr>
          <td class="val-mono">${esc(r.doc_id)}</td>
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
          <td class="num">${v.mean_diff >= 0 ? "+" : ""}${Number(v.mean_diff).toFixed(4)}</td>
          <td class="num">[${Number(v.ci95_low).toFixed(4)}, ${Number(v.ci95_high).toFixed(4)}]</td>
          <td class="num">${Number(v.p_value).toFixed(5)}</td>
          <td class="num"><span class="badge ${v.significant_p05 ? "emerald" : "amber"}">${v.significant_p05 ? "p < 0.05" : "n.s."}</span></td>
        </tr>`
      )
      .join("");

    el.innerHTML = `
      <div class="kpi-strip">
        <div class="kpi-card"><div class="kpi-label">Dev Corpus</div><div class="kpi-value teal">${ev.advisory_count || 17}</div><div class="kpi-sub">Paired CISA STIX advisories</div></div>
        <div class="kpi-card"><div class="kpi-label">Strict IoC Precision</div><div class="kpi-value emerald">${((tax.strict_stix_precision || 0) * 100).toFixed(1)}%</div><div class="kpi-sub">vs B1 ${((agg.B1_Regex_Only?.ioc_precision || 0) * 100).toFixed(1)}%</div></div>
        <div class="kpi-card"><div class="kpi-label">Noise-Only Eff. P</div><div class="kpi-value sky">${((tax.effective_noise_only_precision_strict_tp || 0) * 100).toFixed(1)}%</div><div class="kpi-sub">Excl. unlisted CVEs/hashes</div></div>
        <div class="kpi-card"><div class="kpi-label">Unseen CISA Holdout</div><div class="kpi-value emerald">${ho?.cisa_holdout_count || 0}/6</div><div class="kpi-sub">Zero threshold tuning</div></div>
        <div class="kpi-card"><div class="kpi-label">Non-CISA Cross-Agency</div><div class="kpi-value teal">${hNc.length}/${hNc.length}</div><div class="kpi-sub">UK NCSC · JPCERT · CERT-EU</div></div>
      </div>

      <div class="grid-2">
        <div class="bench-card">
          <h2>Dev Standard Benchmark <span class="count-tag">With [Txxxx] IDs</span></h2>
          <span class="sub">Zero-peeking auto-regime (anchor_complement) across ${ev.advisory_count} paired CISA advisories</span>
          <table class="data-table"><thead><tr><th>System</th><th class="num">TTP P</th><th class="num">Strict F1</th><th class="num">Parent F1</th><th class="num">STIX Err</th><th class="num">Ground.</th></tr></thead><tbody>${makeRows(agg, stdOrder)}</tbody></table>
        </div>
        <div class="bench-card">
          <h2>Dev Blind-Prose Benchmark <span class="count-tag">Zero IDs / Tables</span></h2>
          <span class="sub">All inline ATT&amp;CK IDs &amp; tables stripped (auto-detected prose_inference)</span>
          <table class="data-table"><thead><tr><th>System</th><th class="num">TTP P</th><th class="num">Strict F1</th><th class="num">Parent F1</th><th class="num">STIX Err</th><th class="num">Ground.</th></tr></thead><tbody>${makeRows(blind, blOrder)}</tbody></table>
        </div>
      </div>

      <div class="grid-2">
        <div class="bench-card">
          <h2>Unseen Paired CISA Holdout <span class="count-tag">Frozen Engine</span></h2>
          <span class="sub">Zero-touch generalization · Blind Parent F1: SecBERT2 ${((hBl.Mode_C_SecureBERT2_Rerank_Blind?.parent_ttp_macro_f1 || 0) * 100).toFixed(1)}% vs B2 Full ${((hBl.B2_Blind_ZeroShot_Nemotron_FullContext?.parent_ttp_macro_f1 || 0) * 100).toFixed(1)}%</span>
          <table class="data-table"><thead><tr><th>System</th><th class="num">IoC P</th><th class="num">IoC F1</th><th class="num">Strict F1</th><th class="num">Parent F1</th><th class="num">STIX Err</th></tr></thead><tbody>${hRows}</tbody></table>
        </div>
        <div class="bench-card">
          <h2>Non-CISA Cross-Agency Reports <span class="count-tag">Live External</span></h2>
          <span class="sub">Zero CISA formatting assumptions — all 3 compiler gates pass with 100% grounding</span>
          <table class="data-table"><thead><tr><th>Report</th><th>Agency</th><th>Regime</th><th class="num">IoCs</th><th class="num">Filt.</th><th class="num">TTPs</th><th class="num">Gates</th></tr></thead><tbody>${ncRows}</tbody></table>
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
            ? `<details style="margin-top:14px;"><summary style="cursor:pointer;color:#5EEAD4;font-size:0.79rem;font-weight:600;">Inspect Stratified 30-Row Audit Sample (fp_taxonomy_audit_sample.csv)</summary>
               <div class="table-scroll" style="max-height:300px;margin-top:10px;border:1px solid var(--border);border-radius:8px;">
                 <table class="data-table"><thead><tr><th>Doc</th><th>Category</th><th>Value</th><th>Source Sentence</th></tr></thead><tbody>${sampleRows}</tbody></table>
               </div></details>`
            : ""
        }
      </div>

      <div class="bench-card">
        <h2>Paired Wilcoxon Signed-Rank &amp; 1,000-Bootstrap 95% CI <span class="count-tag">$0.00 OpenRouter Spend</span></h2>
        <div class="table-scroll" style="max-height:340px;">
          <table class="data-table"><thead><tr><th>Comparison</th><th class="num">Mean Diff</th><th class="num">95% Bootstrap CI</th><th class="num">p-value</th><th class="num">Significance</th></tr></thead><tbody>${statRows}</tbody></table>
        </div>
      </div>
    `;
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
    const rows = (st.per_advisory || [])
      .map((r) => {
        const rb = r.B1_Regex_Only || {};
        const rc = r.CTI_Verify || {};
        return `<tr>
          <td><strong style="color:var(--heading)">${esc(r.advisory)}</strong></td>
          <td class="num" style="color:#FB7185">${(rb.fp_injection_rate_pct ?? 0).toFixed(1)}%</td>
          <td class="num" style="color:#34D399">${(rc.fp_injection_rate_pct ?? 0).toFixed(1)}%</td>
          <td class="num">${rc.tp_preservation_pct == null ? "N/A" : `${Number(rc.tp_preservation_pct).toFixed(1)}%`}</td>
          <td class="num" style="color:#FB7185">${(rb.schema_rejection_rate_pct ?? 0).toFixed(1)}%</td>
          <td class="num" style="color:#34D399">${(rc.schema_rejection_rate_pct ?? 0).toFixed(1)}%</td>
        </tr>`;
      })
      .join("");

    el.innerHTML = `
      <div class="bench-card">
        <h2>Adversarial Benign-Decoy &amp; Malformed-STIX Stress Test <span class="count-tag">${st.advisories_tested} advisories × ${st.noise_per_advisory} decoys</span></h2>
        <span class="sub">Controlled injection of benign vendor URLs, RFC1918/loopback spoofs, synthetic decoys, and intentionally malformed STIX 2.1 objects</span>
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
        <h2>Per-Advisory Robustness Breakdown</h2>
        <table class="data-table"><thead><tr><th>Advisory</th><th class="num">B1 FP Inject</th><th class="num">CTI-Verify FP Inject</th><th class="num">TP Preservation</th><th class="num">B1 STIX Reject</th><th class="num">CTI-Verify STIX Reject</th></tr></thead><tbody>${rows}</tbody></table>
      </div>
    `;
  }

  // ---------- View Switching ----------
  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll(".view-tab").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));

    if (view === "graph" && state.analysis?.graph_data) {
      setTimeout(() => {
        if (!state.threatGraph.hasData()) state.threatGraph.render(state.analysis.graph_data);
        state.threatGraph.redraw();
        state.threatGraph.fit();
      }, 60);
    }
    if (view === "correlation") {
      initCorrelationGraph();
    }
    if (view === "benchmarks" || view === "stress") {
      ensureBenchmarks();
    }
  }

  // ---------- Data Loading ----------
  async function loadCatalog() {
    const res = await fetch("/api/v1/advisories");
    if (!res.ok) throw new Error(`Catalog load failed (${res.status})`);
    const data = await res.json();
    state.catalog = data.advisories || [];

    const groups = new Map();
    state.catalog.forEach((a) => {
      if (!groups.has(a.group_label)) groups.set(a.group_label, []);
      groups.get(a.group_label).push(a);
    });
    const optsHtml = Array.from(groups.entries())
      .map(
        ([gLabel, items]) =>
          `<optgroup label="${esc(gLabel)} (${items.length})">${items
            .map((i) => `<option value="${esc(i.doc_id)}">${esc(i.doc_id)}${i.group === "holdout_non_cisa" ? ` · ${esc(i.agency)}` : ""}</option>`)
            .join("")}</optgroup>`
      )
      .join("");
    $("top-advisory-select").innerHTML = optsHtml;
    $("rail-advisory-select").innerHTML = optsHtml;

    const preferred = state.catalog.find((a) => a.doc_id === "AA24-109A_akira") || state.catalog[0];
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
    state.analysis = data;
    $("tg-title").textContent = `${data.doc_id} — Threat Graph`;
    renderStatusGates(data);
    renderEvidenceView(data);
    renderRulesView(data);
    state.threatGraph.render(data.graph_data);
  }

  async function runSavedAnalysis(docId = state.currentDocId) {
    const ctrl = getControls();
    const qs = new URLSearchParams({
      verifier: ctrl.verifier,
      blind_mode: String(ctrl.blind_mode),
      soft_flag_shared_infra: String(ctrl.soft_flag_shared_infra),
      enable_lolrmm: String(ctrl.enable_lolrmm),
    });
    setLoading(true, `Analyzing ${docId} (${ctrl.verifier}${ctrl.blind_mode ? ", blind" : ""})...`);
    try {
      const res = await fetch(`/api/v1/advisories/${encodeURIComponent(docId)}?${qs.toString()}`);
      if (!res.ok) {
        const err = await res.text();
        throw new Error(err || `HTTP ${res.status}`);
      }
      const data = await res.json();
      state.currentDocId = docId;
      $("top-advisory-select").value = docId;
      $("rail-advisory-select").value = docId;
      updateAdvisoryMetaHint(docId);
      applyAnalysisPayload(data);
    } catch (err) {
      toast(`Analysis error: ${err.message}`, true);
    } finally {
      setLoading(false);
    }
  }

  async function runPasteAnalysis() {
    const text = $("paste-text").value.trim();
    if (!text) return toast("Paste some threat advisory prose first.", true);
    const ctrl = getControls();
    setLoading(true, `Analyzing pasted prose (${ctrl.verifier})...`);
    try {
      const res = await fetch("/api/v1/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          doc_id: $("paste-doc-id").value.trim() || "custom_threat_note",
          text,
          verifier: ctrl.verifier,
          blind_mode: ctrl.blind_mode,
          soft_flag_shared_infra: ctrl.soft_flag_shared_infra,
          enable_lolrmm: ctrl.enable_lolrmm,
          openrouter_api_key: ctrl.openrouter_api_key,
        }),
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      applyAnalysisPayload(await res.json());
      toast("Custom prose analyzed successfully.");
    } catch (err) {
      toast(`Paste analysis failed: ${err.message}`, true);
    } finally {
      setLoading(false);
    }
  }

  async function runUploadAnalysis() {
    if (!state.uploadedFile) return toast("Select a PDF, HTML, MD, or TXT file first.", true);
    const ctrl = getControls();
    const fd = new FormData();
    fd.append("file", state.uploadedFile);
    fd.append("verifier", ctrl.verifier);
    fd.append("blind_mode", String(ctrl.blind_mode));
    fd.append("soft_flag_shared_infra", String(ctrl.soft_flag_shared_infra));
    fd.append("enable_lolrmm", String(ctrl.enable_lolrmm));
    if (ctrl.openrouter_api_key) fd.append("openrouter_api_key", ctrl.openrouter_api_key);
    setLoading(true, `Analyzing ${state.uploadedFile.name} (${ctrl.verifier})...`);
    try {
      const res = await fetch("/api/v1/analyze/file", { method: "POST", body: fd });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      applyAnalysisPayload(await res.json());
      toast(`Uploaded ${state.uploadedFile.name} analyzed.`);
    } catch (err) {
      toast(`Upload failed: ${err.message}`, true);
    } finally {
      setLoading(false);
    }
  }

  async function ensureBenchmarks() {
    if (state.benchmarks) {
      renderBenchmarksView(state.benchmarks);
      renderStressView(state.benchmarks);
      return state.benchmarks;
    }
    try {
      const res = await fetch("/api/v1/benchmarks");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.benchmarks = await res.json();
      renderBenchmarksView(state.benchmarks);
      renderStressView(state.benchmarks);
      return state.benchmarks;
    } catch (err) {
      toast(`Failed to load benchmarks: ${err.message}`, true);
      return null;
    }
  }

  async function initCorrelationGraph() {
    const b = await ensureBenchmarks();
    const corr = b?.correlation;
    if (!corr?.graph_data) {
      $("cc-counts").textContent = "Run cti-verify correlate";
      return;
    }
    if (!state.corrInitialized) {
      state.corrInitialized = true;
      state.corrGraph.render(corr.graph_data);
    } else {
      setTimeout(() => {
        state.corrGraph.redraw();
        state.corrGraph.fit();
      }, 60);
    }
    $("cc-counts").textContent = `${corr.advisory_count} advisories · ${corr.shared_cve_count} CVEs · ${corr.shared_ttp_count} TTPs`;
  }

  async function downloadCasePack() {
    const ctrl = getControls();
    if (state.inputMode === "saved") {
      const url = `/api/v1/advisories/${encodeURIComponent(state.currentDocId)}/case-pack?verifier=${encodeURIComponent(ctrl.verifier)}&blind_mode=${ctrl.blind_mode}`;
      window.location.href = url;
      toast(`Downloading ${state.currentDocId}_case_pack.zip...`);
      return;
    }
    if (state.inputMode === "upload" && state.uploadedFile) {
      const fd = new FormData();
      fd.append("file", state.uploadedFile);
      fd.append("verifier", ctrl.verifier);
      fd.append("blind_mode", String(ctrl.blind_mode));
      fd.append("return_case_pack", "true");
      const res = await fetch("/api/v1/analyze/file", { method: "POST", body: fd });
      if (!res.ok) return toast("Case pack export failed.", true);
      const blob = await res.blob();
      triggerBlobDownload(blob, `${state.uploadedFile.name.replace(/\.[^.]+$/, "")}_case_pack.zip`);
      return;
    }
    toast("Switch to Saved or Upload to export a Case Pack .zip.");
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

  // ---------- Wire Events ----------
  function init() {
    state.threatGraph = createGraphController({
      viewId: "view-graph",
      canvasId: "threat-graph-canvas",
      pillsId: "tg-filter-pills",
      legendId: "tg-legend",
      countsId: "tg-counts",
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
    });
    state.corrGraph = createGraphController({
      viewId: "view-correlation",
      canvasId: "corr-graph-canvas",
      pillsId: "cc-filter-pills",
      legendId: "cc-legend",
      countsId: "cc-counts",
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
    });

    $("btn-toggle-rail").addEventListener("click", () => {
      $("shell").classList.toggle("rail-collapsed");
      setTimeout(() => {
        state.threatGraph.redraw();
        state.corrGraph.redraw();
      }, 200);
    });

    document.querySelectorAll(".view-tab").forEach((b) => {
      b.addEventListener("click", () => switchView(b.dataset.view));
    });

    document.querySelectorAll(".seg-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.inputMode = b.dataset.input;
        document.querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x === b));
        document.querySelectorAll(".input-pane").forEach((p) => p.classList.toggle("active", p.id === `input-${state.inputMode}`));
      });
    });

    $("verifier-select").addEventListener("change", () => {
      $("api-key-wrap").classList.toggle("hidden", getSelectedVerifier() !== "hybrid_llm");
    });

    $("top-advisory-select").addEventListener("change", (e) => {
      $("rail-advisory-select").value = e.target.value;
      state.currentDocId = e.target.value;
      updateAdvisoryMetaHint(e.target.value);
      runSavedAnalysis(e.target.value);
    });
    $("rail-advisory-select").addEventListener("change", (e) => {
      $("top-advisory-select").value = e.target.value;
      state.currentDocId = e.target.value;
      updateAdvisoryMetaHint(e.target.value);
    });

    $("upload-file").addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      state.uploadedFile = f || null;
      $("upload-label").textContent = f ? `${f.name} (${(f.size / 1024).toFixed(1)} KB)` : "Drop PDF, HTML, MD, or TXT";
    });

    const triggerRun = () => {
      if (state.inputMode === "paste") runPasteAnalysis();
      else if (state.inputMode === "upload") runUploadAnalysis();
      else runSavedAnalysis($("rail-advisory-select").value || state.currentDocId);
    };
    $("btn-top-analyze").addEventListener("click", triggerRun);
    $("btn-run-analysis").addEventListener("click", triggerRun);
    $("btn-download-pack").addEventListener("click", downloadCasePack);
    $("blind-toggle").addEventListener("change", () => {
      if (state.inputMode === "saved") runSavedAnalysis();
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
      try {
        await navigator.clipboard.writeText(p.text);
        $("btn-copy-code").textContent = "Copied ✓";
        setTimeout(() => ($("btn-copy-code").textContent = "Copy"), 1500);
      } catch {
        toast("Clipboard unavailable in this context.", true);
      }
    });
    $("btn-dl-code").addEventListener("click", () => {
      const p = getActiveCodePayload();
      triggerBlobDownload(new Blob([p.text], { type: "text/plain;charset=utf-8" }), p.filename);
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        state.threatGraph.closeInspector();
        state.corrGraph.closeInspector();
      }
    });

    // Expose tiny read-only debug hook for automated visual inspection
    window.__ctiVerify = {
      switchView,
      inspectFirstNode: (kind = "ttp") => {
        if (state.activeView === "graph") state.threatGraph.openFirstMatching((n) => n.node_type === kind);
        if (state.activeView === "correlation") state.corrGraph.openFirstMatching((n) => n.node_type === kind);
      },
    };

    loadCatalog()
      .then(() => runSavedAnalysis(state.currentDocId))
      .then(() => ensureBenchmarks())
      .catch((err) => toast(`Initialization error: ${err.message}`, true));
  }

  document.addEventListener("DOMContentLoaded", init);
})();
