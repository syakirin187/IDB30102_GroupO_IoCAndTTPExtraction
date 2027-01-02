"""CTI-Verify v4.6 — Drop-In Plugin Architecture & Fault-Isolated Loader.

Discovers subclasses of `CTIPlugin` from the repository root `plugins/` folder.
Every import and execution runs inside an isolated try/except wrapper so a faulty
third-party plugin records its error status cleanly without crashing CTI-Verify.
"""

from __future__ import annotations

import importlib.util
import inspect
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Type

import workspace

logger = logging.getLogger(__name__)

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
DEFAULT_PLUGINS_DIR = _REPO_ROOT / "plugins"


class CTIPlugin:
    """Base contract for drop-in CTI-Verify plugins."""

    plugin_id: str = ""
    name: str = ""
    version: str = "1.0.0"
    kind: str = "exporter"  # exporter | enricher | post_processor
    description: str = ""
    enabled_by_default: bool = True

    # Exporter presentation metadata
    tab_label: str = ""
    filename: str = ""
    syntax: str = "text"

    def run(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Execute plugin against normalized analysis context.

        Exporters should return:
          {"content": str, "filename": str, "syntax": str, "badge": str}
        """
        raise NotImplementedError


class PluginManager:
    """Discovers, tracks state, and safely executes CTI-Verify plugins."""

    def __init__(self, plugins_dir: Optional[Path] = None) -> None:
        self.plugins_dir = Path(plugins_dir) if plugins_dir is not None else DEFAULT_PLUGINS_DIR
        self._plugins: Dict[str, CTIPlugin] = {}
        self._load_errors: List[Dict[str, str]] = []
        self._plugin_sources: Dict[str, str] = {}
        self._last_fingerprint: tuple = ()
        self.discover()

    def _dir_fingerprint(self) -> tuple:
        if not self.plugins_dir.exists():
            return ()
        entries = []
        for py_file in sorted(self.plugins_dir.glob("*.py")):
            if py_file.name.startswith("__"):
                continue
            try:
                st = py_file.stat()
                entries.append((py_file.name, st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        return tuple(entries)

    def ensure_fresh(self) -> None:
        if self._dir_fingerprint() != self._last_fingerprint:
            self.discover()

    def discover(self) -> List[Dict[str, Any]]:
        self._plugins = {}
        self._load_errors = []
        self._plugin_sources = {}
        self._last_fingerprint = self._dir_fingerprint()
        if not self.plugins_dir.exists():
            return []

        for py_file in sorted(self.plugins_dir.glob("*.py")):
            if py_file.name.startswith("__"):
                continue
            mod_name = f"cti_verify_plugin_{py_file.stem}"
            try:
                spec = importlib.util.spec_from_file_location(mod_name, str(py_file))
                if spec is None or spec.loader is None:
                    raise ImportError(f"Could not create module spec for {py_file.name}")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                found_any = False
                for _obj_name, obj in inspect.getmembers(module, inspect.isclass):
                    if obj is CTIPlugin or not issubclass(obj, CTIPlugin):
                        continue
                    if obj.__module__ != module.__name__:
                        continue
                    inst = obj()
                    pid = (inst.plugin_id or py_file.stem).strip()
                    if not pid:
                        raise ValueError(f"Plugin class {obj.__name__} in {py_file.name} has empty plugin_id.")
                    inst.plugin_id = pid
                    self._plugins[pid] = inst
                    self._plugin_sources[pid] = py_file.name
                    found_any = True
                if not found_any:
                    logger.debug("No CTIPlugin subclass found in %s", py_file.name)
            except Exception as exc:
                logger.warning("Failed to load plugin %s: %s", py_file.name, exc)
                self._load_errors.append(
                    {
                        "plugin_id": py_file.stem,
                        "name": py_file.stem,
                        "version": "—",
                        "kind": "invalid",
                        "description": f"Plugin load error in {py_file.name}",
                        "enabled": False,
                        "source_file": py_file.name,
                        "error": str(exc),
                    }
                )
        return self.list_plugins()

    def is_enabled(self, plugin_id: str, states: Optional[Dict[str, Dict[str, Any]]] = None) -> bool:
        plugin = self._plugins.get(plugin_id)
        if not plugin:
            return False
        st = states if states is not None else workspace.get_plugin_states()
        if plugin_id in st:
            return bool(st[plugin_id]["enabled"])
        return bool(plugin.enabled_by_default)

    def list_plugins(self) -> List[Dict[str, Any]]:
        self.ensure_fresh()
        states = workspace.get_plugin_states()
        items: List[Dict[str, Any]] = []
        for pid, plugin in sorted(self._plugins.items()):
            items.append(
                {
                    "plugin_id": pid,
                    "name": plugin.name or pid,
                    "version": plugin.version,
                    "kind": plugin.kind,
                    "description": plugin.description,
                    "tab_label": plugin.tab_label or plugin.name or pid,
                    "filename": plugin.filename or f"{pid}.txt",
                    "syntax": plugin.syntax or "text",
                    "enabled": self.is_enabled(pid, states),
                    "source_file": self._plugin_sources.get(pid, ""),
                    "error": None,
                }
            )
        items.extend(self._load_errors)
        return items

    def toggle_plugin(self, plugin_id: str, enabled: bool) -> Dict[str, Any]:
        self.ensure_fresh()
        if plugin_id not in self._plugins:
            raise KeyError(f"Plugin '{plugin_id}' not found.")
        workspace.set_plugin_enabled(plugin_id, enabled)
        for item in self.list_plugins():
            if item["plugin_id"] == plugin_id:
                return item
        return {"plugin_id": plugin_id, "enabled": enabled}

    def run_exporters(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        self.ensure_fresh()
        states = workspace.get_plugin_states()
        outputs: List[Dict[str, Any]] = []
        for pid, plugin in sorted(self._plugins.items()):
            if plugin.kind != "exporter" or not self.is_enabled(pid, states):
                continue
            try:
                res = plugin.run(context) or {}
                doc_id = str(context.get("doc_id") or "advisory")
                raw_fn = str(res.get("filename") or plugin.filename or f"{pid}.txt")
                content = str(res.get("content") or "")
                outputs.append(
                    {
                        "plugin_id": pid,
                        "name": plugin.name or pid,
                        "tab_label": str(res.get("tab_label") or plugin.tab_label or plugin.name or pid),
                        "filename": f"{doc_id}_{raw_fn}",
                        "base_filename": raw_fn,
                        "syntax": str(res.get("syntax") or plugin.syntax or "text"),
                        "badge": str(res.get("badge") or f"{plugin.name} OK"),
                        "content": content,
                        "error": None,
                    }
                )
            except Exception as exc:
                logger.warning("Exporter plugin '%s' failed: %s", pid, exc)
                outputs.append(
                    {
                        "plugin_id": pid,
                        "name": plugin.name or pid,
                        "tab_label": plugin.tab_label or plugin.name or pid,
                        "filename": f"{context.get('doc_id', 'advisory')}_{plugin.filename or pid}.txt",
                        "base_filename": plugin.filename or f"{pid}.txt",
                        "syntax": "text",
                        "badge": "Plugin Error",
                        "content": f"// Plugin '{pid}' failed cleanly without affecting CTI-Verify:\n// {exc}\n",
                        "error": str(exc),
                    }
                )
        return outputs
