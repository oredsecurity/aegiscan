"""AegiScan CLI — Headless malware triage scanner, single-file inspector, and Local Triage Console launcher."""

from __future__ import annotations

import json
import sys
import webbrowser
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from . import __version__
from .analyzers.defender_bridge import locate_mpcmdrun
from .analyzers.disasm_capa import run_deep_binary_analysis
from .analyzers.emulator_unpacker import get_unicorn_plugin_status, run_emulation_and_unpacking
from .analyzers.yara_engine import compile_ruleset
from .config import DEFAULT_DB_PATH, DEFAULT_RULES_DIR
from .db import ScanDatabase
from .engine import ScanOrchestrator, analyze_single_file
from .mcp_server import get_mcp_client_config, run_mcp_stdio_server
from .models import BlocklistEntry, ScanConfig, ScanProfile
from .realtime_guard import run_host_forensic_audit
from .reporting import export_csv, export_html, export_json, export_sarif
from .rules_manager import (
    import_yara_zip_bytes,
    install_unicorn_plugin,
    save_custom_yara_rule,
    sync_capa_rules,
    sync_yara_forge_core,
    uninstall_unicorn_plugin,
)

app = typer.Typer(
    name="aegiscan",
    help="AegiScan by ORED Security (oredsecurity.com) — Read-only static malware triage, CPU emulation, disassembly & Live Guard.",
    add_completion=False,
)
console = Console()


def _sev_style(level: str) -> str:
    return {
        "critical": "bold red",
        "high": "bold orange3",
        "medium": "bold yellow",
        "low": "cyan",
        "info": "dim",
        "clean": "green",
    }.get(level, "white")


@app.command()
def scan(
    target: Path = typer.Argument(..., help="Directory or file path to scan (strictly read-only)."),
    profile: ScanProfile = typer.Option(ScanProfile.FAST_TRIAGE, "--profile", "-p", help="Scan profile: fast_triage, balanced, or forensic."),
    workers: int = typer.Option(0, "--workers", "-w", help="Parallel worker count (0 = auto CPU count)."),
    rules_dir: Optional[Path] = typer.Option(None, "--rules", "-r", help="Additional directory of custom .yar/.yara rules."),
    defender: bool = typer.Option(False, "--defender", help="Enable read-only Windows Defender cross-check (-DisableRemediation)."),
    malwarebazaar: bool = typer.Option(False, "--malwarebazaar", help="Opt-in hash-only SHA-256 lookup against MalwareBazaar."),
    virustotal: bool = typer.Option(False, "--virustotal", help="Opt-in hash-only SHA-256 lookup against VirusTotal (uses VT_API_KEY)."),
    no_incremental: bool = typer.Option(False, "--no-incremental", help="Disable incremental cache and re-scan every file."),
    no_archives: bool = typer.Option(False, "--no-archives", help="Skip in-memory archive inspection."),
    audit_git: bool = typer.Option(False, "--audit-git", help="Even when .git is excluded, inspect .git/config and active .git/hooks/* (skips .git/objects)."),
    exclude: list[str] = typer.Option([], "--exclude", "-x", help="Glob patterns to exclude (repeatable)."),
    min_score: int = typer.Option(15, "--min-score", help="Minimum score to display in CLI summary table."),
    export_sarif_path: Optional[Path] = typer.Option(None, "--export-sarif", help="Write SARIF 2.1.0 report to path."),
    export_html_path: Optional[Path] = typer.Option(None, "--export-html", help="Write standalone offline HTML report to path."),
    export_json_path: Optional[Path] = typer.Option(None, "--export-json", help="Write JSON audit report to path."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db", help="SQLite database path."),
) -> None:
    """Scan a directory tree (optimized for large multi-GB folders) and display flagged threats."""
    if not target.exists():
        console.print(f"[bold red]Error:[/bold red] Path does not exist: {target}")
        raise typer.Exit(code=1)

    db = ScanDatabase(db_path)
    orch = ScanOrchestrator(db)
    cfg = ScanConfig(
        target_path=str(target.resolve()),
        profile=profile,
        workers=workers,
        custom_rules_dir=str(rules_dir.resolve()) if rules_dir else None,
        enable_defender=defender,
        enable_malwarebazaar=malwarebazaar,
        enable_virustotal=virustotal,
        incremental=not no_incremental,
        scan_archives=not no_archives,
        audit_git_metadata=audit_git,
        exclude_patterns=exclude,
    )

    console.print(
        Panel.fit(
            f"[bold cyan]AegiScan v{__version__}[/bold cyan] — Read-Only Static Analysis Engine\n"
            f"Target: [bold]{cfg.target_path}[/bold]\n"
            f"Profile: [bold]{profile.value}[/bold] | Incremental: {cfg.incremental} | Defender: {cfg.enable_defender} | Offline: {not (cfg.enable_virustotal or cfg.enable_malwarebazaar)}",
            border_style="cyan",
        )
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.fields[stats]}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task_id = progress.add_task("Scanning...", total=100, stats="Starting...")

        def _on_progress(snap: dict) -> None:
            pct = snap.get("progress_percent", 0.0)
            stats_str = (
                f"{snap['files_scanned']:,}/{snap['total_files_discovered']:,} files | "
                f"{snap['mb_per_sec']:.1f} MB/s | "
                f"Crit:{snap['critical_count']} High:{snap['high_count']} Med:{snap['medium_count']}"
            )
            progress.update(task_id, completed=pct, stats=stats_str)

        record = orch.run_scan_sync(cfg, progress_callback=_on_progress)
        progress.update(task_id, completed=100)

    console.print(
        f"\n[bold green]Scan Complete[/bold green] (ID: [cyan]{record.scan_id}[/cyan]) — "
        f"{record.files_scanned:,} files ({record.bytes_scanned / (1024**2):.1f} MB), "
        f"[bold red]Critical: {record.critical_count}[/bold red], "
        f"[bold orange3]High: {record.high_count}[/bold orange3], "
        f"[bold yellow]Medium: {record.medium_count}[/bold yellow], "
        f"[cyan]Low: {record.low_count}[/cyan], Clean: {record.clean_count:,}"
    )

    flagged, total = db.query_file_results(record.scan_id, min_score=min_score, limit=40, include_details=True)
    if flagged:
        table = Table(title=f"Top Flagged Files (Score >= {min_score}, showing {len(flagged)} of {total})", show_lines=True)
        table.add_column("Score", justify="right", width=6)
        table.add_column("Level", width=9)
        table.add_column("File", overflow="fold")
        table.add_column("Type", width=22)
        table.add_column("Top Findings", overflow="fold")

        for item in flagged:
            lvl = item["risk_level"]
            top = "; ".join(f["title"] for f in item.get("findings", [])[:2])
            table.add_row(
                f"[{_sev_style(lvl)}]{item['risk_score']}[/{_sev_style(lvl)}]",
                f"[{_sev_style(lvl)}]{lvl.upper()}[/{_sev_style(lvl)}]",
                item["file_path"],
                item["magic_type"],
                top,
            )
        console.print(table)
    else:
        console.print(f"[green]No files scored >= {min_score}.[/green]")

    if export_sarif_path:
        export_sarif_path.write_text(json.dumps(export_sarif(db, record.scan_id), indent=2), encoding="utf-8")
        console.print(f"Wrote SARIF 2.1.0 report: [cyan]{export_sarif_path}[/cyan]")
    if export_html_path:
        export_html_path.write_text(export_html(db, record.scan_id), encoding="utf-8")
        console.print(f"Wrote offline HTML report: [cyan]{export_html_path}[/cyan]")
    if export_json_path:
        export_json_path.write_text(json.dumps(export_json(db, record.scan_id), indent=2), encoding="utf-8")
        console.print(f"Wrote JSON audit report: [cyan]{export_json_path}[/cyan]")


@app.command()
def inspect(
    file_path: Path = typer.Argument(..., help="Single file to deeply analyze statically."),
    rules_dir: Optional[Path] = typer.Option(None, "--rules", "-r"),
    defender: bool = typer.Option(False, "--defender", help="Include read-only Windows Defender cross-check."),
    as_json: bool = typer.Option(False, "--json", help="Output raw JSON."),
) -> None:
    """Perform an immediate deep static inspection of a single file."""
    if not file_path.is_file():
        console.print(f"[bold red]Error:[/bold red] File not found: {file_path}")
        raise typer.Exit(code=1)

    bundle = compile_ruleset(custom_rules_dir=rules_dir)
    cfg = ScanConfig(
        target_path=str(file_path.resolve()),
        profile=ScanProfile.FORENSIC,
        enable_defender=defender,
    )
    res = analyze_single_file(str(file_path.resolve()), config=cfg, yara_rules=bundle.rules)
    if as_json:
        console.print(res.model_dump_json(indent=2))
        return

    lvl = res.risk_level.value
    console.print(
        Panel(
            f"[bold]File:[/bold] {res.file_path}\n"
            f"[bold]Verdict:[/bold] [{_sev_style(lvl)}]{res.verdict} (Score {res.risk_score}/100 — {lvl.upper()})[/{_sev_style(lvl)}]\n"
            f"[bold]Magic Type:[/bold] {res.magic_type} ({res.file_category.value}) | Size: {res.file_size:,} B | Entropy: {res.entropy}\n"
            f"[bold]SHA-256:[/bold] {res.sha256}\n"
            f"[bold]Authenticode:[/bold] {res.signature.status} ({res.signature.signer or 'N/A'})",
            title="AegiScan Static Inspection",
            border_style="cyan",
        )
    )
    if res.findings:
        t = Table(title="Findings", show_lines=True)
        t.add_column("Rule / Engine", width=26)
        t.add_column("Severity", width=10)
        t.add_column("MITRE", width=14)
        t.add_column("Details", overflow="fold")
        for f in sorted(res.findings, key=lambda x: x.score_delta, reverse=True):
            t.add_row(
                f"{f.rule_id}\n[dim]({f.engine})[/dim]",
                f"[{_sev_style(f.severity.value)}]{f.severity.value.upper()} (+{f.score_delta})[/{_sev_style(f.severity.value)}]",
                ", ".join(f.mitre_attack) or "-",
                f"[bold]{f.title}[/bold]\n{f.description}",
            )
        console.print(t)
    if res.iocs:
        console.print(f"[bold]Defanged IOCs ({len(res.iocs)}):[/bold]")
        for i in res.iocs[:15]:
            console.print(f"  - \\[{i.ioc_type}] {i.value_defanged} ({i.context})")


@app.command()
def rules(
    custom_dir: Optional[Path] = typer.Option(None, "--rules", "-r", help="Optional custom rules directory."),
) -> None:
    """Inspect active YARA-X rulesets, compilation status, and SHA-256 manifest digest."""
    bundle = compile_ruleset(custom_rules_dir=custom_dir)
    console.print(f"[bold]Default Rules Directory:[/bold] {DEFAULT_RULES_DIR}")
    console.print(f"[bold]Ruleset SHA-256 Manifest:[/bold] [cyan]{bundle.ruleset_sha256}[/cyan]")
    console.print(f"[bold]Total Active YARA-X Rules:[/bold] {bundle.total_rules}\n")
    t = Table(title="Loaded YARA-X Rule Files")
    t.add_column("File")
    t.add_column("Status")
    t.add_column("SHA-256 (prefix)")
    t.add_column("Size")
    for rf in bundle.rule_files:
        status = "[green]COMPILED[/green]" if rf.compiled else f"[red]ERROR: {rf.error}[/red]"
        t.add_row(rf.name, status, rf.sha256[:16], f"{rf.size_bytes:,} B")
    console.print(t)


@app.command(name="export")
def export_cmd(
    scan_id: str = typer.Argument(..., help="Scan ID to export."),
    fmt: str = typer.Option("sarif", "--format", "-f", help="sarif, json, csv, or html"),
    output: Path = typer.Option(..., "--output", "-o", help="Destination report file."),
    min_score: int = typer.Option(1, "--min-score", help="Minimum file risk score to include."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db"),
) -> None:
    """Export a completed scan to SARIF 2.1.0, JSON, CSV, or offline HTML."""
    db = ScanDatabase(db_path)
    fmt_low = fmt.lower()
    if fmt_low == "sarif":
        content = json.dumps(export_sarif(db, scan_id, min_score=min_score), indent=2)
    elif fmt_low == "json":
        content = json.dumps(export_json(db, scan_id, min_score=min_score), indent=2)
    elif fmt_low == "csv":
        content = export_csv(db, scan_id, min_score=min_score)
    elif fmt_low == "html":
        content = export_html(db, scan_id, min_score=min_score)
    else:
        console.print("[red]Unsupported format. Use sarif, json, csv, or html.[/red]")
        raise typer.Exit(code=1)

    output.write_text(content, encoding="utf-8")
    console.print(f"[green]Exported {fmt_low.upper()} report to {output}[/green]")


@app.command(name="blocklist-import")
def blocklist_import(
    hash_file: Path = typer.Argument(..., help="Text/CSV file containing SHA-256 hashes (one per line or first CSV column)."),
    source: str = typer.Option("custom_feed", "--source", help="Source label."),
    family: str = typer.Option("KnownMalware", "--family", help="Default family label."),
    db_path: Path = typer.Option(DEFAULT_DB_PATH, "--db"),
) -> None:
    """Import an offline SHA-256 threat-intelligence blocklist into SQLite."""
    if not hash_file.is_file():
        console.print(f"[red]File not found: {hash_file}[/red]")
        raise typer.Exit(code=1)
    entries: list[BlocklistEntry] = []
    for line in hash_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip().strip('"') for p in line.split(",")]
        h = parts[0].lower()
        if len(h) == 64 and all(c in "0123456789abcdef" for c in h):
            fam = parts[1] if len(parts) > 1 and parts[1] else family
            entries.append(BlocklistEntry(sha256=h, family=fam, source=source))
    db = ScanDatabase(db_path)
    added = db.add_blocklist_hashes(entries)
    console.print(f"[green]Imported {added:,} SHA-256 hash(es) into local offline blocklist.[/green]")


@app.command(name="deep-inspect")
def deep_inspect(
    file_path: Path = typer.Argument(..., help="PE/ELF/.NET binary to disassemble (Capstone) & analyze with Mandiant capa."),
    as_json: bool = typer.Option(False, "--json", help="Output full JSON."),
) -> None:
    """Run deep machine-code disassembly (Capstone) + Mandiant FLARE capa capability analysis."""
    if not file_path.is_file():
        console.print(f"[bold red]Error:[/bold red] File not found: {file_path}")
        raise typer.Exit(code=1)

    deep = run_deep_binary_analysis(file_path.resolve())
    if as_json:
        out = {
            **{k: v for k, v in deep.items() if k != "findings"},
            "findings": [f.model_dump(mode="json") for f in deep["findings"]],
        }
        console.print(json.dumps(out, indent=2))
        return

    dis = deep["disassembly"]
    cap = deep["capa"]
    console.print(
        Panel(
            f"[bold]File:[/bold] {file_path.resolve()}\n"
            f"[bold]Architecture:[/bold] {dis.get('architecture', 'N/A')} | Entry Point: {dis.get('entry_point_va', 'N/A')} | Time: {deep['duration_ms']} ms\n"
            f"[bold]Opcode Signals:[/bold] {dis.get('opcode_signals', {})}\n"
            f"[bold]Mandiant capa:[/bold] {cap.get('capability_count', 0)} capability match(es) ({cap.get('rules_loaded', 0)} rules loaded)",
            title="AegiScan Deep Code Disassembly & Capability Report",
            border_style="cyan",
        )
    )
    caps = cap.get("capabilities", [])
    if caps:
        t = Table(title="Mandiant capa Capabilities", show_lines=True)
        t.add_column("Capability")
        t.add_column("Namespace")
        t.add_column("MITRE ATT&CK")
        t.add_column("Matches", justify="right")
        for c in caps[:30]:
            t.add_row(c["name"], c["namespace"], ", ".join(c["mitre_attack"]) or "-", str(c["match_count"]))
        console.print(t)

    lines = dis.get("entry_disassembly", [])
    if lines:
        asm = "\n".join(f"{ln['address']}  {ln['bytes']:<24}  {ln['mnemonic']:<8} {ln['op_str']}" for ln in lines[:24])
        console.print(Panel(asm, title="Entry Point Disassembly (Capstone)", border_style="dim"))


@app.command(name="rules-sync")
def rules_sync(
    source: str = typer.Argument("yara-forge", help="Source to sync explicitly: 'yara-forge' or 'capa'"),
) -> None:
    """Explicitly opt in to download vetted community YARA-Forge Core or Mandiant capa-rules."""
    src = source.strip().lower()
    if src == "yara-forge":
        console.print("[cyan]Syncing official YARA-Forge Core ruleset from GitHub...[/cyan]")
        res = sync_yara_forge_core()
        console.print(f"[green]Installed {res['files_installed']} file(s) ({res['release_tag']}). Total active YARA-X rules: {res['total_active_rules']:,}[/green]")
    elif src == "capa":
        console.print("[cyan]Syncing official Mandiant FLARE capa-rules from GitHub...[/cyan]")
        res = sync_capa_rules()
        console.print(f"[green]Installed {res['rule_files_installed']:,} capa YAML rule(s) ({res['release_tag']}) into {res['capa_rules_dir']}[/green]")
    else:
        console.print("[red]Unknown source. Use 'yara-forge' or 'capa'.[/red]")
        raise typer.Exit(code=1)


@app.command(name="rules-import")
def rules_import(
    pack_path: Path = typer.Argument(..., help="Local .yar, .yara, or .zip YARA ruleset pack to import."),
    pack_name: Optional[str] = typer.Option(None, "--name", help="Name for imported ZIP pack."),
) -> None:
    """Compile-validate and import a local .yar/.yara file or .zip YARA pack into rules/community/."""
    if not pack_path.is_file():
        console.print(f"[red]File not found: {pack_path}[/red]")
        raise typer.Exit(code=1)
    if pack_path.suffix.lower() == ".zip":
        res = import_yara_zip_bytes(pack_name or pack_path.stem, pack_path.read_bytes())
        console.print(f"[green]Imported pack '{res['pack_name']}' ({res['files_installed']} files, {res['total_active_rules']:,} active rules).[/green]")
    else:
        res = save_custom_yara_rule(pack_path.name, pack_path.read_text(encoding="utf-8", errors="replace"))
        console.print(f"[green]Imported {res['file_name']} ({res['rules_in_file']} rules, {res['total_active_rules']:,} active rules).[/green]")


@app.command(name="emulate")
def emulate_cmd(
    file_path: Path = typer.Argument(..., help="Binary to emulate in isolated Unicorn RAM & unpack statically."),
    as_json: bool = typer.Option(False, "--json", help="Output raw JSON."),
) -> None:
    """Run isolated Unicorn CPU emulation + PyInstaller/PE/XOR static unpacking on a single file."""
    if not file_path.is_file():
        console.print(f"[bold red]Error:[/bold red] File not found: {file_path}")
        raise typer.Exit(code=1)
    bundle = compile_ruleset()
    res = run_emulation_and_unpacking(file_path.resolve(), yara_rules=bundle.rules)
    if as_json:
        out = {**{k: v for k, v in res.items() if k != "findings"}, "findings": [f.model_dump(mode="json") for f in res["findings"]]}
        console.print(json.dumps(out, indent=2))
        return
    emu = res["emulation"]
    console.print(
        Panel.fit(
            f"[bold cyan]AegiScan by ORED Security[/bold cyan] — Isolated CPU Emulation & Unpacker\n"
            f"File: {file_path.resolve()}\n"
            f"Instructions Emulated: {emu.get('instructions_executed', 0):,} | Stop: {emu.get('stop_reason', emu.get('skipped', 'N/A'))}\n"
            f"Self-Modifying: {emu.get('self_modifying_detected')} | OEP Jump: {emu.get('oep_jump_detected')} | Unpacked PE: {emu.get('unpacked_pe_found')}\n"
            f"Carved PEs: {res['carving'].get('carved_pe_count', 0)} | XOR Hits: {len(res['xor_hits'])} | PyInstaller: {bool(res['pyinstaller'])}",
            border_style="cyan",
        )
    )


@app.command(name="host-audit")
def host_audit_cmd() -> None:
    """Run a fast read-only forensic audit of Windows Startup Autoruns and active running processes."""
    rep = run_host_forensic_audit()
    console.print(
        f"[bold cyan]AegiScan by ORED Security[/bold cyan] — Read-Only Host Audit ({rep['duration_ms']} ms)\n"
        f"Autoruns checked: {len(rep['autoruns'])} ({rep['autorun_suspicious_count']} suspicious) | "
        f"Active processes checked: {len(rep['processes'])} ({rep['process_suspicious_count']} suspicious)"
    )


@app.command(name="plugin-status")
def plugin_status_cmd() -> None:
    """Show availability and mode of optional external plugins (Unicorn GPLv2 CPU Emulator)."""
    st = get_unicorn_plugin_status()
    console.print(
        Panel.fit(
            f"[bold cyan]AegiScan Optional Plugins[/bold cyan]\n"
            f"Unicorn CPU Emulator: {'[green]AVAILABLE[/green]' if st['available'] else '[yellow]NOT INSTALLED[/yellow]'} "
            f"(mode: [bold]{st['mode']}[/bold])\n"
            f"License: {st['license']}\n"
            f"Plugin Path: {st['plugin_path'] or 'Not installed (install dir: ' + st['install_dir'] + ')'}\n"
            f"Pinned SHA-256: {st['pinned_sha256']}",
            border_style="cyan",
        )
    )


@app.command(name="plugin-install")
def plugin_install_cmd(
    plugin_name: str = typer.Argument("unicorn", help="Optional plugin name: 'unicorn' (GPLv2 CPU emulator)."),
    local_file: Optional[Path] = typer.Option(None, "--file", "-f", help="Offline local aegiscan-unicorn-win64.zip archive."),
    skip_sha256: bool = typer.Option(False, "--skip-sha256", help="Skip pinned SHA-256 check (custom/dev builds only)."),
) -> None:
    """Explicit opt-in installer for optional external plugins with SHA-256 verification."""
    if plugin_name.lower() != "unicorn":
        console.print("[red]Unknown plugin. Supported optional plugin: 'unicorn'[/red]")
        raise typer.Exit(code=1)
    try:
        if local_file is not None:
            if not local_file.is_file():
                console.print(f"[red]File not found: {local_file}[/red]")
                raise typer.Exit(code=1)
            res = install_unicorn_plugin(local_zip_bytes=local_file.read_bytes(), verify_sha256=not skip_sha256)
        else:
            console.print("[cyan]Downloading & SHA-256 verifying optional GPLv2 Unicorn plugin...[/cyan]")
            res = install_unicorn_plugin(verify_sha256=not skip_sha256)
        console.print(
            f"[green]Installed Unicorn plugin v{res['version_info'].get('plugin_version')} "
            f"(Unicorn {res['version_info'].get('unicorn_version')}) -> {res['plugin_path']}[/green]"
        )
    except Exception as exc:
        console.print(f"[bold red]Plugin installation failed:[/bold red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="plugin-uninstall")
def plugin_uninstall_cmd(
    plugin_name: str = typer.Argument("unicorn", help="Optional plugin name: 'unicorn'."),
) -> None:
    """Uninstall an optional locally installed plugin."""
    if plugin_name.lower() != "unicorn":
        console.print("[red]Unknown plugin. Supported optional plugin: 'unicorn'[/red]")
        raise typer.Exit(code=1)
    res = uninstall_unicorn_plugin()
    console.print("[green]Unicorn plugin removed.[/green]" if res["uninstalled"] else "[yellow]No local Unicorn plugin was installed.[/yellow]")


@app.command(name="mcp")
def mcp_cmd() -> None:
    """Start AegiScan's read-only Model Context Protocol (MCP) stdio server for AI assistants."""
    run_mcp_stdio_server()


@app.command(name="mcp-config")
def mcp_config_cmd(
    as_json: bool = typer.Option(False, "--json", help="Print raw mcpServers JSON snippet only."),
) -> None:
    """Print the ready-to-paste MCP client configuration and AI system prompt for Claude/Cursor/Antigravity."""
    cfg = get_mcp_client_config()
    if as_json:
        print(json.dumps(cfg["mcp_servers_json"], indent=2))
        return
    console.print(
        Panel.fit(
            f"[bold cyan]AegiScan v{__version__} MCP Server (AI Agent Integration)[/bold cyan]\n"
            f"Transport: stdio (JSON-RPC 2.0) | Strictly Read-Only & 100% Offline\n"
            f"Tools Exposed: {len(cfg['tools'])} | Prompt Templates: {len(cfg['prompts'])} | Resources: {len(cfg['resources'])}\n\n"
            f"[bold]Paste into Claude Desktop / Cursor / Antigravity / Windsurf MCP config:[/bold]\n"
            f"{json.dumps(cfg['mcp_servers_json'], indent=2)}\n\n"
            f"[bold]Recommended AI Agent Rule / System Prompt:[/bold]\n"
            f"{cfg['recommended_ai_prompt']}",
            border_style="cyan",
        )
    )


@app.command(name="self-test")
def self_test() -> None:
    """Verify YARA-X engine compilation, native OS integrations, and static analyzers."""
    bundle = compile_ruleset()
    mpcmd = locate_mpcmdrun()
    ok = bundle.rules is not None and not bundle.compile_errors
    console.print(
        Panel.fit(
            f"[bold]AegiScan Self-Test (v{__version__})[/bold]\n"
            f"YARA-X Rust Engine: {'[green]OK[/green]' if ok else '[red]FAILED[/red]'} ({bundle.total_rules} rules, SHA-256 {bundle.ruleset_sha256[:16]})\n"
            f"Compile Errors: {len(bundle.compile_errors)}\n"
            f"Windows Authenticode (WinVerifyTrust): {'[green]Available[/green]' if sys.platform == 'win32' else '[yellow]Non-Windows[/yellow]'}\n"
            f"Windows Defender Bridge (Read-Only): {'[green]' + str(mpcmd) + '[/green]' if mpcmd else '[yellow]Not Found[/yellow]'}",
            border_style="green" if ok else "red",
        )
    )
    if not ok:
        for err in bundle.compile_errors:
            console.print(f"[red]{err}[/red]")
        raise typer.Exit(code=1)


@app.command()
def ui(
    port: int = typer.Option(8765, "--port", help="Local loopback port."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not automatically open the browser."),
) -> None:
    """Start the local-only (127.0.0.1) AegiScan Local Triage Console."""
    import uvicorn

    from .api import app as fastapi_app

    url = f"http://127.0.0.1:{port}"
    console.print(f"[bold cyan]Starting AegiScan Local Triage Console at {url}[/bold cyan] (bound strictly to 127.0.0.1)")
    if not no_browser:
        webbrowser.open(url)
    uvicorn.run(fastapi_app, host="127.0.0.1", port=port, log_level="info")


def main() -> None:
    import multiprocessing

    multiprocessing.freeze_support()
    # When double-clicked as a standalone frozen Windows executable with no args, launch the Local Triage Console directly.
    if getattr(sys, "frozen", False) and len(sys.argv) == 1:
        sys.argv.append("ui")
    app()


if __name__ == "__main__":
    main()
