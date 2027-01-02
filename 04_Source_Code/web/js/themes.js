// Obsidian / Forensic Paper / Noir OLED theme palettes, switcher binding & live canvas re-theming.

import { VALID_THEMES, state } from "./state.js";

export function getActiveTheme() {
  const t = document.documentElement.getAttribute("data-theme") || "obsidian";
  return VALID_THEMES.has(t) ? t : "obsidian";
}

export function themePalette(theme = getActiveTheme()) {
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

export function applyTheme(theme, persist = true) {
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

export function bindThemeSwitcher() {
  applyTheme(getActiveTheme(), false);
  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => {
      applyTheme(btn.getAttribute("data-theme-choice"), true);
    });
  });
}
