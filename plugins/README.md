# CTI-Verify Drop-In Plugins

Drop any `.py` file containing a `CTIPlugin` subclass into this directory. CTI-Verify automatically discovers it on startup (and isolates load/runtime errors so faulty plugins never crash the platform).

```python
from typing import Any, Dict
from plugins import CTIPlugin

class MyCustomExporter(CTIPlugin):
    plugin_id = "my_exporter"
    name = "My Custom Exporter"
    version = "1.0.0"
    kind = "exporter"  # exporter | enricher | post_processor
    description = "Generates custom hunting rules from verified IoCs/TTPs."
    tab_label = "My Rules"
    filename = "my_rules.txt"
    syntax = "text"

    def run(self, context: Dict[str, Any]) -> Dict[str, Any]:
        iocs = [i["value"] for i in context.get("verified_iocs", [])]
        return {"content": "\n".join(iocs), "badge": f"{len(iocs)} IoCs"}
```

List discovered plugins from CLI: `cti-verify plugins list`.
