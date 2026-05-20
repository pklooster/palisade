# Plugin Author Guide

Palisade is built around four small plugin contracts. Implement one of them
in your own Python package, register an entry point, `pip install` it — done.

All plugin types live under `src/palisade/<type>/base.py`. The contracts are
`Protocol`s (structural typing); you don't need to inherit from a base class.

## 1. Scanner

A `Scanner` walks a target and yields `Finding`s.

```python
from typing import Iterable
from palisade.models import Finding, FileTarget, ScanContext, Severity, Target


class HelloScanner:
    name = "hello"                  # entry-point name
    target_kinds = {"repo"}         # which Target kinds we handle

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        for path in ctx.workspace.rglob("*.config"):
            if b"DEBUG=true" in path.read_bytes():
                yield Finding(
                    rule_id="hello.debug-enabled",
                    scanner=self.name,
                    severity=Severity.MEDIUM,
                    title="Debug mode enabled",
                    target=FileTarget(path=str(path.relative_to(ctx.workspace))),
                    remediation="Set DEBUG=false in production.",
                )
```

Register in `pyproject.toml`:

```toml
[project.entry-points."palisade.scanners"]
hello = "my_package.scanners:HelloScanner"
```

### Rules

If your scanner uses YAML rules, drop them in `src/palisade/scanners/rules/<scanner>.yaml`
and load with `palisade.scanners.base.load_rules("<scanner>.yaml")`. External
plugins can load rules from their own package data the same way.

### Using the intel cache

`ctx.intel_lookup` (type `IntelLookup`) exposes:

```python
ctx.intel_lookup.find_advisories(ecosystem: str, package: str, version: str | None) -> list[Advisory]
ctx.intel_lookup.is_kev(cve_id: str) -> bool
ctx.intel_lookup.scorecard_for(repo: str) -> dict | None
```

Scanners **never** make HTTP calls. If you need new data, write an IntelFeed.

## 2. IntelFeed

```python
from palisade.intel.base import IntelFeed
from palisade.models import RefreshResult


class MyFeed:
    name = "myfeed"

    def refresh(self, cache, ctx) -> RefreshResult:
        # Fetch from your source, normalize to Advisory, call cache.upsert_advisory(adv).
        # Honour ctx.get("offline") and ctx.get("timeout").
        return RefreshResult(feed=self.name, advisories_added=42)
```

Register:

```toml
[project.entry-points."palisade.intel"]
myfeed = "my_package.intel:MyFeed"
```

### Normalizing to Advisory

If your feed has OSV-shaped records, use `palisade.intel.normalize.normalize_osv`.
Otherwise construct `Advisory(...)` directly. See `src/palisade/intel/normalize.py`
for examples covering OSV, GHSA, and NVD.

## 3. Reporter

```python
from typing import IO
from palisade.models import ScanRun


class CSVReporter:
    name = "csv"

    def render(self, run: ScanRun, sink: IO[str]) -> None:
        sink.write("rule_id,severity,path,title\n")
        for f in run.findings:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            target = f.target.model_dump() if hasattr(f.target, "model_dump") else f.target
            sink.write(f"{f.rule_id},{sev},{target.get('path', '')},{f.title}\n")
```

```toml
[project.entry-points."palisade.reporters"]
csv = "my_package.reporters:CSVReporter"
```

Users invoke with `palisade scan repo . --format csv`.

## 4. Notifier

Notifiers are `async`. The orchestrator runs all enabled notifiers concurrently.

```python
import httpx
from palisade.models import ScanRun


class PagerDutyNotifier:
    name = "pagerduty"

    async def notify(self, run: ScanRun, config) -> None:
        cfg = config.model_dump() if hasattr(config, "model_dump") else (config or {})
        if not cfg.get("enabled"):
            return
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(cfg["url"], json={"summary": f"{len(run.findings)} findings"})
```

```toml
[project.entry-points."palisade.notifiers"]
pagerduty = "my_package.notifiers:PagerDutyNotifier"
```

## Conventions

- **`name`** must be unique within a plugin group. Use lowercase, dashes/underscores
  OK. Avoid `palisade-` prefix — it's redundant.
- **`Finding.fingerprint`** must be stable across runs for the same finding.
  Build it from `(rule_id, location, evidence)`. Use `palisade.utils.fingerprint.fingerprint()`.
- **`Finding.evidence`** must redact secrets. Use `palisade.utils.redact.redact_secret`.
- **Severity**: map to the closest of `critical|high|medium|low|info`. We use
  CVSS bands: ≥9.0 critical, ≥7.0 high, ≥4.0 medium, >0 low, else info.
- **Errors**: raise `palisade.errors.ScanError(msg)` for fatal scanner errors.
  The orchestrator catches and adds to `ScanRun.errors`. Don't `sys.exit`.
- **No side effects**: scanners must not modify files, network, or environment.

## Testing your plugin

```python
import pytest
from palisade.models import ScanContext, RepoTarget

def test_scans_correctly(tmp_path):
    (tmp_path / "app.config").write_text("DEBUG=true")
    target = RepoTarget(path=str(tmp_path))
    ctx = ScanContext(workspace=tmp_path, config={}, offline=True, intel_lookup=None)
    findings = list(HelloScanner().scan(target, ctx))
    assert any(f.rule_id == "hello.debug-enabled" for f in findings)
```

## Publishing

Put your plugin on PyPI as `palisade-<plugin-name>` (suggested but not required).
Document the entry point and any config keys it consumes. Users install with
`pip install palisade-myplugin`, then it shows up in `palisade list-scanners`.
