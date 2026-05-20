"""Markdown reporter — suitable for pasting into a GitHub issue or PR comment."""

from __future__ import annotations

from typing import IO

from palisade.models import ScanRun, Severity


class MarkdownReporter:
    name = "markdown"

    def render(self, run: ScanRun, sink: IO[str]) -> None:
        counts = run.by_severity()
        sink.write("# Palisade scan report\n\n")
        sink.write(f"- **Scan ID**: `{run.id}`\n")
        if run.started_at:
            sink.write(f"- **Started**: {run.started_at.isoformat()}\n")
        if run.finished_at:
            sink.write(f"- **Finished**: {run.finished_at.isoformat()}\n")
        sink.write(f"- **Scanners run**: {', '.join(run.scanners_run) or '—'}\n\n")
        sink.write("## Summary\n\n")
        sink.write("| Severity | Count |\n|---|---|\n")
        for s in Severity:
            if counts[s.value]:
                sink.write(f"| {s.value.title()} | {counts[s.value]} |\n")
        if not run.findings:
            sink.write("\n_No findings — clean run._\n")
            return
        sink.write("\n## Findings\n")
        for f in sorted(run.findings, key=lambda x: -Severity(_sev(x)).rank):
            sev = _sev(f)
            sink.write(f"\n### {sev.upper()}: {f.title}\n\n")
            sink.write(f"- **Rule**: `{f.rule_id}` · **Scanner**: `{f.scanner}`\n")
            sink.write(f"- **Where**: {_target_md(f.target)}\n")
            if f.description:
                sink.write(f"\n{f.description}\n")
            if f.evidence:
                sink.write("\n**Evidence**:\n```\n")
                for e in f.evidence[:3]:
                    sink.write(f"{e}\n")
                sink.write("```\n")
            if f.remediation:
                sink.write(f"\n**Remediation**: {f.remediation}\n")
            if f.references:
                sink.write("\n**References**:\n")
                for r in f.references[:6]:
                    url = r.url if hasattr(r, "url") else r["url"]
                    sink.write(f"- {url}\n")
        if run.errors:
            sink.write("\n## Errors\n")
            for e in run.errors:
                sink.write(f"- {e}\n")


def _sev(f) -> str:
    return f.severity if isinstance(f.severity, str) else f.severity.value


def _target_md(t) -> str:
    target = t if isinstance(t, dict) else t.model_dump()
    kind = target.get("kind")
    if kind == "file":
        line = target.get("line")
        return f"`{target.get('path', '?')}`" + (f":{line}" if line else "")
    if kind == "package":
        return f"`{target.get('ecosystem')}:{target.get('name')}@{target.get('version')}`" + (
            f" (from `{target.get('lockfile')}`)" if target.get("lockfile") else ""
        )
    if kind == "image":
        return f"image `{target.get('reference')}`" + (
            f" → `{target.get('os_package')}@{target.get('os_package_version')}`"
            if target.get("os_package")
            else ""
        )
    if kind == "github":
        return f"github:{target.get('owner')}/{target.get('repo')}"
    return str(target)
