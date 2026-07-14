from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from privacychecker import __version__
from privacychecker.audit.scanner import run_audit
from privacychecker.brand import DEFAULT_HOST_HINT, NAME, TAGLINE
from privacychecker.config import DEFAULT_HOST, DEFAULT_PORT, resolve_grok_home
from privacychecker.live.bus import EventBus
from privacychecker.live.monitor import LiveMonitor
from privacychecker.live.sockets import snapshot_sockets
from privacychecker.live.process import snapshot_processes
from privacychecker.report.builder import build_markdown_report
from privacychecker.web.app import create_app

app = typer.Typer(
    name="glassbox",
    help=f"{NAME} — {TAGLINE}",
    add_completion=False,
    no_args_is_help=True,
    invoke_without_command=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"{NAME} {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        help="Show version and exit",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """Glassbox — local Grok activity monitor."""
    return


@app.command()
def audit(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home", help="Path to Grok home (default ~/.grok)"),
    json_out: bool = typer.Option(False, "--json", help="Emit full JSON report"),
    out: Optional[Path] = typer.Option(None, "--out", help="Write report to file (.json or .md)"),
    redact: bool = typer.Option(False, "--redact", help="Sanitize secrets (OFF by default — full dump)"),
) -> None:
    """One-shot audit of local Grok data (complete view)."""
    home = resolve_grok_home(grok_home)
    report = run_audit(home, redacted=redact)

    if out:
        if out.suffix.lower() == ".json" or json_out:
            out.write_text(json.dumps(report.model_dump(mode="json"), indent=2, default=str), encoding="utf-8")
        else:
            out.write_text(build_markdown_report(report), encoding="utf-8")
        console.print(f"[green]Wrote[/green] {out}")

    if json_out and not out:
        console.print_json(data=report.model_dump(mode="json"))
        return

    if not out or out.suffix.lower() != ".md":
        console.print(
            Panel(
                f"[bold]Glass[/bold][bold cyan]box[/bold cyan]  [dim]for Grok · audit[/dim]\n"
                f"[dim]{TAGLINE}[/dim]\n\n"
                f"[bold]Grok home[/bold]: {report.grok_home}\n"
                f"[bold]Exposure[/bold]: {report.score}/100 — {report.score_label}\n"
                f"[bold]Visibility[/bold]: {'redacted' if report.redacted else 'full'}\n"
                f"[bold]Sessions[/bold]: {report.totals.get('sessions')} "
                f"(active {report.totals.get('active_sessions')})\n"
                f"[bold]Secret hits[/bold]: {report.totals.get('secret_hits')}",
                title=NAME,
                border_style="cyan",
            )
        )
        table = Table(title="Findings", show_lines=False)
        table.add_column("Sev")
        table.add_column("Category")
        table.add_column("Title")
        table.add_column("Summary")
        for f in report.findings:
            table.add_row(f.severity.value, f.category, f.title, f.summary[:120])
        console.print(table)
        if report.secrets:
            console.print(f"\n[bold red]Secrets panel ({len(report.secrets)} items) — full values:[/bold red]")
            console.print_json(data=report.secrets[:20])
            if len(report.secrets) > 20:
                console.print(f"… {len(report.secrets) - 20} more (use --json for complete dump)")
        console.print(f"\n[dim]Dashboard: glassbox serve  →  {DEFAULT_HOST_HINT}[/dim]")


@app.command()
def report(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home"),
    out: Path = typer.Option(Path("glassbox-report.md"), "--out"),
    redact: bool = typer.Option(False, "--redact"),
) -> None:
    """Write a full markdown privacy/behavior report."""
    home = resolve_grok_home(grok_home)
    rep = run_audit(home, redacted=redact)
    md = build_markdown_report(rep)
    out.write_text(md, encoding="utf-8")
    console.print(f"[green]Wrote[/green] {out} (score {rep.score}/100)")


@app.command()
def watch(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home"),
    include_workspace: bool = typer.Option(False, "--include-workspace", help="Also watch active session cwd FS"),
    json_lines: bool = typer.Option(False, "--json", help="Emit NDJSON events"),
) -> None:
    """Stream live Grok activity to the terminal (tools, FS, sockets, logs)."""
    home = resolve_grok_home(grok_home)
    bus = EventBus()
    mon = LiveMonitor(home, bus, include_workspace=include_workspace)

    def on_ev(ev) -> None:
        if json_lines:
            sys.stdout.write(json.dumps(ev.model_dump(mode="json"), default=str) + "\n")
            sys.stdout.flush()
        else:
            console.print(
                f"[dim]{ev.ts.isoformat()}[/dim] [bold cyan]{ev.kind}[/bold cyan] {ev.summary}"
            )
            # full data always
            console.print_json(data=ev.data)

    unsub = bus.subscribe_sync(on_ev)
    console.print(f"[green]{NAME}[/green] watching {home} (Ctrl+C) · full visibility")
    mon.start()
    try:
        while True:
            import time

            time.sleep(0.5)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped[/yellow]")
    finally:
        mon.stop()
        unsub()


@app.command()
def sockets(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home"),
) -> None:
    """One-shot dump of Grok-related processes and open sockets."""
    home = resolve_grok_home(grok_home)
    procs = [p.model_dump() for p in snapshot_processes(home)]
    socks = [s.model_dump() for s in snapshot_sockets(home)]
    console.print_json(data={"processes": procs, "sockets": socks})


@app.command("uploads")
def uploads_cmd(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home"),
    watch_mode: bool = typer.Option(
        False,
        "--watch",
        help="Live stream repo_state.upload lines (same as tail|rg)",
    ),
    json_out: bool = typer.Option(False, "--json", help="Full JSON (history mode)"),
    max_events: int = typer.Option(500, "--max-events", help="Max events to keep in report"),
) -> None:
    """
    Check if Grok uploaded repo state (Twitter check, built-in).

      Historical:  same as  rg 'repo_state\\.upload' ~/.grok/logs/unified.jsonl
      Live:        same as  tail -F ... | rg --line-buffered 'repo_state\\.upload'
    """
    import time

    from privacychecker.audit.uploads import is_repo_state_upload, scan_repo_state_uploads, unified_log_path
    from privacychecker.live.session_tail import FileTailer

    home = resolve_grok_home(grok_home)
    log = unified_log_path(home)

    if not watch_mode:
        scan = scan_repo_state_uploads(home, include_related=True, max_events=max_events)
        if json_out:
            console.print_json(data=scan)
            return
        count = scan.get("repo_state_upload_count") or 0
        style = "red" if count else "green"
        console.print(
            Panel(
                f"[bold]Glass[/bold][bold cyan]box[/bold cyan]  [dim]repo_state.upload check[/dim]\n\n"
                f"[{style}]{scan.get('verdict_summary')}[/{style}]\n\n"
                f"[bold]Count[/bold]: {count}\n"
                f"[bold]Log[/bold]: {scan.get('log_path')}\n"
                f"[bold]Lines scanned[/bold]: {scan.get('lines_scanned')}\n"
                f"[bold]Repos[/bold]: {scan.get('by_repo_path')}\n"
                f"[bold]Messages[/bold]: {scan.get('by_msg')}\n"
                f"[bold]First[/bold]: {scan.get('first_ts')}\n"
                f"[bold]Last[/bold]: {scan.get('last_ts')}\n\n"
                f"[dim]CLI equiv: {scan.get('equivalent_cli')}[/dim]\n"
                f"[dim]Live: glassbox uploads --watch[/dim]",
                title=f"{NAME} uploads",
                border_style="red" if count else "green",
            )
        )
        if count:
            table = Table(title="Recent repo_state.upload events")
            table.add_column("ts")
            table.add_column("msg")
            table.add_column("repo_path")
            table.add_column("phase")
            for e in (scan.get("events") or [])[-30:]:
                table.add_row(
                    str(e.get("ts") or ""),
                    str(e.get("msg") or ""),
                    str(e.get("repo_path") or ""),
                    str(e.get("phase") or ""),
                )
            console.print(table)
        raise typer.Exit(code=2 if count else 0)

    # Live watch
    console.print(
        f"[green]{NAME}[/green] live uploads on {log}\n"
        f"[dim]same as: tail -F {log} | rg --line-buffered 'repo_state\\.upload'[/dim]\n"
        f"[dim]Ctrl+C to stop[/dim]"
    )
    if not log.exists():
        console.print(f"[red]Log not found:[/red] {log}")
        raise typer.Exit(1)
    tailer = FileTailer(log)
    try:
        while True:
            for line in tailer.read_new_lines():
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    if "repo_state.upload" in line:
                        console.print(line)
                    continue
                msg = str(obj.get("msg") or "")
                if is_repo_state_upload(msg):
                    if json_out:
                        console.print_json(data=obj)
                    else:
                        ctx = obj.get("ctx") or {}
                        console.print(
                            f"[bold red]REPO UPLOAD[/bold red] {obj.get('ts')}  "
                            f"[cyan]{msg}[/cyan]  "
                            f"repo={ctx.get('repo_path')} phase={ctx.get('phase')} "
                            f"turn={ctx.get('turn_number')}"
                        )
                        console.print_json(data=ctx)
            time.sleep(0.35)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped[/yellow]")


@app.command()
def traffic(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home"),
    watch_mode: bool = typer.Option(False, "--watch", help="Sample repeatedly until Ctrl+C"),
    interval: float = typer.Option(2.0, "--interval", help="Seconds between samples in --watch"),
) -> None:
    """Live process upload/download + per-project counters (estimated via OS/nettop)."""
    import time

    from privacychecker.live.traffic import TrafficLedger

    home = resolve_grok_home(grok_home)
    ledger = TrafficLedger(home)

    def once() -> None:
        snap = ledger.sample()
        if not watch_mode:
            console.print_json(data=snap)
            return
        totals = snap.get("totals") or {}
        console.print(
            f"[bold]up[/bold] {totals.get('bytes_up_human')}  "
            f"[bold]down[/bold] {totals.get('bytes_down_human')}  "
            f"[dim]source={snap.get('source')}[/dim]"
        )
        table = Table(title="Per project")
        table.add_column("Project")
        table.add_column("Upload", justify="right")
        table.add_column("Download", justify="right")
        table.add_column("Δ up", justify="right")
        table.add_column("Δ down", justify="right")
        for p in (snap.get("projects") or [])[:30]:
            table.add_row(
                str(p.get("project")),
                _human(int(p.get("bytes_up") or 0)),
                _human(int(p.get("bytes_down") or 0)),
                _human(int(p.get("last_delta_up") or 0)),
                _human(int(p.get("last_delta_down") or 0)),
            )
        console.print(table)

    def _human(n: int) -> str:
        if n < 1024:
            return f"{n} B"
        if n < 1024**2:
            return f"{n/1024:.1f} KB"
        if n < 1024**3:
            return f"{n/1024**2:.2f} MB"
        return f"{n/1024**3:.2f} GB"

    if not watch_mode:
        # two samples so deltas appear if traffic is active
        ledger.sample()
        time.sleep(1.0)
        once()
        return

    console.print(f"[green]{NAME} traffic[/green] (Ctrl+C) · OS process estimates, not packet capture")
    try:
        while True:
            once()
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped[/yellow]")
        ledger.save()


@app.command()
def serve(
    grok_home: Optional[Path] = typer.Option(None, "--grok-home"),
    host: str = typer.Option(DEFAULT_HOST, "--host", help="Bind address (default localhost only)"),
    port: int = typer.Option(DEFAULT_PORT, "--port"),
    include_workspace: bool = typer.Option(False, "--include-workspace"),
) -> None:
    """Start local live dashboard (binds 127.0.0.1 by default — never phones home)."""
    home = resolve_grok_home(grok_home)
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            f"[yellow]Warning:[/yellow] binding to {host} exposes full-visibility Grok data on the network."
        )
    console.print(
        Panel(
            f"[bold]Glass[/bold][bold cyan]box[/bold cyan]  [dim]for Grok[/dim]\n"
            f"[dim]{TAGLINE}[/dim]\n\n"
            f"Dashboard   [bold]http://{host}:{port}[/bold]\n"
            f"Grok home   {home}\n"
            f"Mode        full visibility · offline · localhost",
            title=NAME,
            border_style="cyan",
        )
    )
    api = create_app(home, include_workspace=include_workspace)
    uvicorn.run(api, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
