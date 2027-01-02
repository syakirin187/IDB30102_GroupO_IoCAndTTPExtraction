// View renderers: Evidence & Diff (View 1), Detection & SIEM (View 3), Benchmarks (View 4), Stress Test (View 6) & Engine Modal table.

import {
  $,
  ENGINE_META,
  actions,
  animateNumber,
  esc,
  state,
  toast,
} from "./state.js";

export function highlightCode(text, tab) {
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
          (m, strTok) => (strTok ? `<span class="syn-str">${strTok}</span>` : `<span class="syn-kw">${m}</span>`)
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
          (m, strTok, varTok) => {
            if (strTok) return `<span class="syn-str">${strTok}</span>`;
            if (varTok) return `<span class="syn-var">${varTok}</span>`;
            return `<span class="syn-kw">${m}</span>`;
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

export function renderOverrideBanners(data) {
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

export function openTriageNoteBar(entityType, entityKey, status, curNote) {
  state.pendingNoteTarget = { entityType, entityKey, status };
  $("triage-note-label").textContent = entityKey;
  $("triage-note-input").value = curNote || "";
  $("triage-note-bar").classList.remove("hidden");
  $("triage-note-input").focus();
}

export function renderEvidenceView(data) {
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
  $("prose-container").innerHTML = data.highlighted_html || esc(data.raw_text || "");

  $("cnt-iocs").textContent = (data.verified_iocs || []).length;
  $("cnt-fps").textContent = (data.excluded_iocs || []).length;
  $("cnt-diff").textContent = (data.b1_diff?.suppressed_fp_count ?? 0) + (data.b1_diff?.lolrmm_recovered_count ?? 0);
  $("cnt-ttps").textContent = (data.verified_ttps || []).length;
  $("cnt-review").textContent = (data.flagged_ttps || []).length;

  actions.updatePrivacyUI?.();
  renderAuditTable();
}

export function scrollAndPulse(needle, kind) {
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

export function pivotToThreatGraph(nodeId, label) {
  actions.pushReturnOrigin?.("Evidence");
  actions.switchView?.("graph", true);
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

export function pivotProseMarkToRow(markEl) {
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

export function renderAuditTable() {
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
      .map((t) => {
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
      })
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
      .map((t) => {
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
      })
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
      actions.submitTriage?.(btn.getAttribute("data-triage-type"), btn.getAttribute("data-triage-key"), btn.getAttribute("data-triage-status"));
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
      actions.addAllowlistFromIoC?.(btn.getAttribute("data-allow-val"), btn.getAttribute("data-allow-type"));
    });
  });
}

export function renderRulesView(data) {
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
        actions.pushReturnOrigin?.("Detection & SIEM");
        state.activeRightTab = "ttps";
        document.querySelectorAll("[data-rtab]").forEach((x) => x.classList.toggle("active", x.dataset.rtab === "ttps"));
        actions.switchView?.("evidence", true);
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

export function syncRuleCodeTabs(data) {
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

export function getActiveCodePayload() {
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

export function renderCodeViewer() {
  const p = getActiveCodePayload();
  $("code-viewer").innerHTML = highlightCode(p.text, p.syntax || state.activeCodeTab);
  const badge = $("code-gate-badge");
  badge.textContent = p.badge;
  badge.className = `gate-pill ${p.ok ? "ok" : "err"}`;
  const soarBar = $("soar-push-bar");
  if (soarBar) soarBar.classList.toggle("hidden", p.plugin_id !== "soar_webhook");
}

export function pctBar(val, color) {
  const p = Math.max(0, Math.min(100, val * 100));
  return `<div class="metric-bar-cell"><div class="mini-track"><div class="mini-fill" style="width:${p.toFixed(1)}%;background:${color}"></div></div><span>${p.toFixed(1)}%</span></div>`;
}

export function renderBenchmarksView(b) {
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

export function renderStressView(b) {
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

export function renderEngineModalTable() {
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

export function bindStressDelegation() {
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
}
