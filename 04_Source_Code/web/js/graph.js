// Threat Graph & Correlation vis.Network controllers, native forceAtlas2Based physics & 360° telemetry overlay.

import { fetchCorrelation } from "./api.js";
import {
  $,
  actions,
  esc,
  extractErrorText,
  formatCorrelationLabel,
  formatVerdict,
  setLoading,
  state,
  toast,
} from "./state.js";
import { getActiveTheme, themePalette } from "./themes.js";

export function createGraphController(cfg) {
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
  const focusChipEl = cfg.focusChipId ? $(cfg.focusChipId) : null;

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
      borderWidth: theme === "noir" ? 1.8 : orig.borderWidth || 1.5,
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
          : { color: pal.edgeColor || (typeof base.color === "string" ? base.color : base.color?.color) || "#475569", opacity: 0.08 },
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
    const haloId = cfg.isCorrelation ? pulseNodeId || rootNodeId : rootNodeId;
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

  function isDrawerOpen() {
    return viewEl.classList.contains("drawer-open");
  }

  function fitVisible(duration = 350) {
    if (!network) return;
    const visibleIds = nodesDS ? nodesDS.get({ filter: (n) => !n.hidden }).map((n) => n.id) : [];
    const ids = visibleIds.length ? visibleIds : nodesDS ? nodesDS.getIds() : [];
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
        actions.pushReturnOrigin?.("Correlation");
        state.inputMode = "saved";
        document.querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x.dataset.input === "saved"));
        document.querySelectorAll(".input-pane").forEach((p) => p.classList.toggle("active", p.id === "input-saved"));
        actions.switchView?.("evidence", true);
        actions.runSavedAnalysis?.(advId);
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
      if (isStabilized) fitVisible(350);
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

export function initGraphs() {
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
}

export function scheduleGraphRedraw() {
  clearTimeout(state.resizeTimer);
  state.resizeTimer = setTimeout(() => {
    state.threatGraph?.handleViewportResize();
    state.corrGraph?.handleViewportResize();
  }, 80);
}

export function syncCorrelationToActiveDoc() {
  if (!state.corrGraph || !state.corrGraph.hasData()) return;
  const isSaved = state.inputMode === "saved";
  const activeDocId = isSaved ? state.currentDocId : state.analysis?.doc_id || "custom_input";
  state.corrGraph.syncActiveAdvisory(activeDocId, isSaved);
}

export async function switchCorrelationScope(scope) {
  state.corrScope = scope === "live" ? "live" : "corpus";
  document.querySelectorAll("[data-corr-scope]").forEach((b) => {
    const act = b.dataset.corrScope === state.corrScope;
    b.classList.toggle("active", act);
    b.setAttribute("aria-pressed", act ? "true" : "false");
  });
  setLoading(true);
  try {
    const res = await fetchCorrelation(state.corrScope);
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
    const docForFocus = state.currentCaseId ? state.analysis?.doc_id || state.currentDocId : state.currentDocId;
    state.corrGraph.syncActiveAdvisory(docForFocus, state.inputMode === "saved" || Boolean(state.currentCaseId));
  } catch (err) {
    toast(`Correlation load failed: ${err.message}`, true);
  } finally {
    setLoading(false);
  }
}

export async function initCorrelationGraph() {
  if (state.corrScope === "live") {
    await switchCorrelationScope("live");
    return;
  }
  const b = await actions.ensureBenchmarks?.();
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
