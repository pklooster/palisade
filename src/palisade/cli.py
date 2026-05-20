"""Palisade command-line interface."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.logging import RichHandler

from palisade.config import Config, load_config
from palisade.errors import PalisadeError
from palisade.models import Severity
from palisade.orchestrator import Palisade
from palisade.version import __version__

app = typer.Typer(
    name="palisade",
    help="Open-source supply-chain & container security scanner.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
scan_app = typer.Typer(help="Run a security scan.", no_args_is_help=True)
list_app = typer.Typer(help="List registered plugins.", no_args_is_help=True)
rules_app = typer.Typer(help="Inspect built-in detection rules.", no_args_is_help=True)
watch_app = typer.Typer(help="Watch a target and notify on new findings.", no_args_is_help=True)
app.add_typer(scan_app, name="scan")
app.add_typer(list_app, name="list")
app.add_typer(rules_app, name="rules")
app.add_typer(watch_app, name="watch")

stderr = Console(stderr=True)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"palisade {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True
    ),
    config_path: Path | None = typer.Option(
        None, "--config", "-c", exists=True, dir_okay=False, help="Path to palisade.yaml"
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Refuse network access; use cached intel only."
    ),
    severity_threshold: str = typer.Option(
        "info",
        "--severity-threshold",
        case_sensitive=False,
        help="Minimum severity to include in output (info, low, medium, high, critical).",
    ),
    fail_on: str = typer.Option(
        "none",
        "--fail-on",
        case_sensitive=False,
        help="Exit non-zero if any finding meets this severity (none, low, medium, high, critical).",
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file."),
    fmt: str = typer.Option(
        "text",
        "--format",
        "-f",
        case_sensitive=False,
        help="text, json, sarif, markdown",
    ),
    no_color: bool = typer.Option(False, "--no-color", help="Disable colored output."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose logging."),
) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(message)s",
        handlers=[RichHandler(console=stderr, show_path=False, show_time=False)],
    )
    workspace = Path.cwd()
    try:
        config = load_config(explicit_path=config_path, workspace=workspace)
    except PalisadeError as e:
        stderr.print(f"[red]config error:[/red] {e}")
        raise typer.Exit(2) from e
    config = config.model_copy(
        update={"severity_threshold": severity_threshold.lower(), "fail_on": fail_on.lower()}
    )
    config.intel.offline = config.intel.offline or offline
    config.reporters.format = fmt.lower()
    if output is not None:
        config.reporters.output = str(output)
    ctx.obj = _CLIState(config=config, no_color=no_color)


class _CLIState:
    def __init__(self, config: Config, no_color: bool) -> None:
        self.config = config
        self.no_color = no_color
        self.palisade = Palisade(config)


# ---- scan ----------------------------------------------------------------


@scan_app.command("repo")
def scan_repo(
    ctx: typer.Context,
    path: Path = typer.Argument(..., exists=True, file_okay=False, resolve_path=True),
) -> None:
    state: _CLIState = ctx.obj
    run = state.palisade.scan_repo(path)
    _finalize(state, run)


@scan_app.command("image")
def scan_image(ctx: typer.Context, reference: str = typer.Argument(...)) -> None:
    state: _CLIState = ctx.obj
    run = state.palisade.scan_image(reference)
    _finalize(state, run)


@scan_app.command("github")
def scan_github(ctx: typer.Context, repo: str = typer.Argument(..., help="owner/repo")) -> None:
    state: _CLIState = ctx.obj
    if "/" not in repo:
        stderr.print("[red]error:[/red] expected owner/repo format")
        raise typer.Exit(2)
    owner, name = repo.split("/", 1)
    run = state.palisade.scan_github(owner, name)
    _finalize(state, run)


# ---- watch ---------------------------------------------------------------


@watch_app.command("github")
def watch_github(
    ctx: typer.Context,
    repo: str = typer.Argument(..., help="owner/repo"),
    interval: int = typer.Option(900, "--interval", help="Poll interval in seconds."),
) -> None:
    stderr.print(
        "[yellow]watch mode is a v0.4 feature; see docs/roadmap.md[/yellow]"
        f" — would poll {repo} every {interval}s"
    )
    raise typer.Exit(0)


# ---- intel ---------------------------------------------------------------


@app.command("update-intel")
def update_intel(
    ctx: typer.Context,
    feed: list[str] | None = typer.Option(None, "--feed", help="Refresh only these feeds."),
) -> None:
    state: _CLIState = ctx.obj
    results = state.palisade.refresh_intel(feed)
    for r in results:
        typer.echo(
            f"{r.feed}: +{r.advisories_added} added, ~{r.advisories_updated} updated, "
            f"{r.bytes_downloaded:,} bytes in {r.duration_seconds:.1f}s"
        )
        for err in r.errors:
            stderr.print(f"  [red]error:[/red] {err}")


# ---- sbom / audit --------------------------------------------------------


@app.command("generate-sbom")
def generate_sbom(ctx: typer.Context, target: Path = typer.Argument(...)) -> None:
    stderr.print("[yellow]SBOM generation is a v0.2 feature.[/yellow]")
    raise typer.Exit(0)


@app.command("audit-config")
def audit_config(
    ctx: typer.Context,
    path: Path = typer.Argument(..., exists=True, resolve_path=True),
) -> None:
    state: _CLIState = ctx.obj
    state.config.scanners.enabled = ["github", "dockerfile"]
    run = state.palisade.scan_repo(path)
    _finalize(state, run)


# ---- listing -------------------------------------------------------------


@list_app.command("scanners")
def list_scanners(ctx: typer.Context) -> None:
    for name in ctx.obj.palisade.list_scanners():
        typer.echo(name)


@list_app.command("feeds")
def list_feeds(ctx: typer.Context) -> None:
    for name in ctx.obj.palisade.list_intel_feeds():
        typer.echo(name)


@list_app.command("reporters")
def list_reporters(ctx: typer.Context) -> None:
    for name in ctx.obj.palisade.list_reporters():
        typer.echo(name)


@list_app.command("notifiers")
def list_notifiers(ctx: typer.Context) -> None:
    for name in ctx.obj.palisade.list_notifiers():
        typer.echo(name)


# ---- rules ---------------------------------------------------------------


@rules_app.command("list")
def rules_list(ctx: typer.Context) -> None:
    from palisade.scanners.base import load_all_rules

    for rule in load_all_rules():
        typer.echo(f"{rule['id']}\t{rule.get('severity', 'info')}\t{rule.get('description', '')}")


@rules_app.command("explain")
def rules_explain(rule_id: str = typer.Argument(...)) -> None:
    from palisade.scanners.base import load_all_rules

    for rule in load_all_rules():
        if rule["id"] == rule_id:
            import json as _json

            typer.echo(_json.dumps(rule, indent=2, default=str))
            return
    stderr.print(f"[red]rule not found:[/red] {rule_id}")
    raise typer.Exit(2)


# ---- finalize ------------------------------------------------------------


def _finalize(state: _CLIState, run) -> None:
    threshold = Severity(state.config.severity_threshold)
    run.findings = run.filter(threshold)
    fmt = state.config.reporters.format
    if state.config.reporters.output:
        with open(state.config.reporters.output, "w", encoding="utf-8") as fh:
            state.palisade.report(run, fmt, fh)
    else:
        state.palisade.report(run, fmt, sys.stdout)
    state.palisade.notify(run)
    _exit_for_findings(run, state.config.fail_on)


def _exit_for_findings(run, fail_on: str) -> None:
    if fail_on == "none":
        raise typer.Exit(0)
    threshold = Severity(fail_on)
    blocking = run.filter(threshold)
    if blocking:
        raise typer.Exit(1)
    raise typer.Exit(0)


if __name__ == "__main__":
    app()
