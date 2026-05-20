"""Rich-formatted human-readable terminal reporter."""

from __future__ import annotations

from typing import IO

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from palisade.models import ScanRun, Severity

_SEVERITY_COLOR = {
    "critical": "bright_red",
    "high": "red",
    "medium": "yellow",
    "low": "blue",
    "info": "dim",
}


class TextReporter:
    name = "text"

    def render(self, run: ScanRun, sink: IO[str]) -> None:
        console = Console(file=sink, force_terminal=True, color_system="truecolor")
        counts = run.by_severity()
        summary_line = (
            " · ".join(
                f"[{_SEVERITY_COLOR.get(s.value, 'white')}]{counts[s.value]} {s.value}[/]"
                for s in Severity
                if counts[s.value]
            )
            or "[green]no findings[/green]"
        )
        scanners = ", ".join(run.scanners_run) or "—"
        targets = ", ".join(_target_str(t) for t in run.targets) or "—"
        console.print(
            Panel(
                f"Targets: {targets}\nScanners: {scanners}\nFindings: {summary_line}",
                title="Palisade scan",
                expand=False,
            )
        )
        if not run.findings:
            return
        table = Table(show_lines=False, expand=True)
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Rule", width=32, overflow="fold")
        table.add_column("Where", width=40, overflow="fold")
        table.add_column("Title", overflow="fold")
        for f in sorted(run.findings, key=_severity_key):
            sev_value = f.severity if isinstance(f.severity, str) else f.severity.value
            table.add_row(
                f"[{_SEVERITY_COLOR.get(sev_value, 'white')}]{sev_value.upper()}[/]",
                f.rule_id,
                _target_str(f.target),
                f.title,
            )
        console.print(table)
        for err in run.errors:
            console.print(f"[red]error:[/red] {err}")


def _severity_key(f) -> tuple:
    sev = f.severity if isinstance(f.severity, str) else f.severity.value
    return (-Severity(sev).rank, f.rule_id, f.fingerprint)


def _target_str(t) -> str:
    if hasattr(t, "model_dump"):
        t = t.model_dump()
    if isinstance(t, dict):
        kind = t.get("kind", "?")
        if kind == "file":
            line = t.get("line")
            return f"{t.get('path', '?')}" + (f":{line}" if line else "")
        if kind == "package":
            return f"{t.get('ecosystem', '?')}:{t.get('name', '?')}@{t.get('version', '?')}"
        if kind == "image":
            base = t.get("reference", "?")
            return base + (f" → {t.get('os_package')}" if t.get("os_package") else "")
        if kind == "github":
            return f"github:{t.get('owner', '?')}/{t.get('repo', '?')}"
        if kind == "repo":
            return f"repo:{t.get('path', '?')}"
        return str(t)
    return str(getattr(t, "path", t))
