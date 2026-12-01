import argparse
import sys
from contextlib import closing
from pathlib import Path

# Enable UTF-8 output on Windows consoles
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from rich.console import Console

from analyzer.alerting.notifier import print_alert_rich, print_incident_rich
from analyzer.detection.correlation_engine import CorrelationEngine
from analyzer.detection.threat_intel import ThreatIntelEngine
from analyzer.ingestion import ArchivedBatch, IngestionSource, ingest_archived_batch
from analyzer.models import NormalizedAlert
from analyzer.parsers.eve_parser import stream_eve_log
from analyzer.parsers.snort_parser import stream_snort_log
from analyzer.parsers.host_observation import (
    HostObservationError,
    SourceObservation,
    stream_host_observations,
)
from analyzer.raw_archive import RawArchive

console = Console()


def run_batch_analysis(
    eve_path: Path | None, snort_path: Path | None, *, archive: RawArchive | None = None,
) -> ArchivedBatch | None:
    """Analyze logs, optionally retaining a reviewed offline batch first.

    Archive creation, classification and real permission/policy guards belong to
    the trusted local caller. CLI defaults do not grant storage or raw export.
    The returned receipt covers retained input alerts, not investigation or E2E
    acceptance. Archive failures abort analysis and preserve partial evidence.
    """
    console.print("\n[bold cyan]🛡️  SOC Lab Log Analyzer - Batch Processing Mode[/bold cyan]\n")
    
    correlation_engines = {}
    alerts: list[NormalizedAlert] = []
    archived_batch = None

    if archive is not None:
        sources = []
        if eve_path is not None:
            sources.append(IngestionSource(eve_path, "suricata_eve"))
        if snort_path is not None:
            sources.append(IngestionSource(snort_path, "snort_alert"))
        archived_batch = ingest_archived_batch(sources, archive=archive)
        alerts.extend(archived_batch.alerts)
        console.print(f"[green]✔[/green] Retained {len(alerts)} offline input alerts; runtime acceptance NOT VERIFIED")

    # 1. Ingest Suricata
    if archive is None and eve_path and eve_path.exists():
        console.print(f"[green]✔[/green] Parsing Suricata EVE log: [bold]{eve_path}[/bold]")
        count = 0
        for alert in stream_eve_log(eve_path):
            alerts.append(alert)
            count += 1
        console.print(f"  └ Found {count} Suricata alerts")

    # 2. Ingest Snort
    if archive is None and snort_path and snort_path.exists():
        console.print(f"[green]✔[/green] Parsing Snort 3 log: [bold]{snort_path}[/bold]")
        count = 0
        for alert in stream_snort_log(snort_path):
            alerts.append(alert)
            count += 1
        console.print(f"  └ Found {count} Snort alerts")

    # Sort chronologically
    alerts.sort(key=lambda x: x.timestamp)
    console.print(f"\n[bold yellow]🔍 Analyzing {len(alerts)} Total Security Events...[/bold yellow]\n")

    incidents = []
    for alert in alerts:
        # References must retain their source; a fixture never changes a verdict
        # or the source event's category. Ordinary lookups exclude Lab samples.
        ti_match = ThreatIntelEngine.check_ip(alert.src_ip)
        if ti_match:
            console.print(
                f"IOC reference: {ti_match.indicator} provenance={ti_match.data_provenance} "
                f"source={ti_match.source} runtime_verified=False; no event category changed",
                markup=False,
            )

        print_alert_rich(alert)
        
        # Correlate
        # Keep declared runtime/unknown records and synthetic inputs in
        # separate sessions, matching the existing HTTP/telemetry boundaries.
        engine = correlation_engines.setdefault(alert.data_provenance, CorrelationEngine())
        incident = engine.process_alert(alert)
        if incident:
            incidents.append(incident)

    if incidents:
        console.print("\n[bold red]🔥 High Priority Correlated Incidents:[/bold red]\n")
        for inc in incidents:
            console.print(
                f"Correlation candidate: provenance={inc.alerts[0].data_provenance.value} "
                "runtime_verified=False", markup=False,
            )
            print_incident_rich(inc)
    else:
        console.print("\n[bold green]✅ No Multi-stage Critical Incidents Detected.[/bold green]\n")

    return archived_batch


def run_host_observation_analysis(
    *, wazuh_path: Path | None = None, gateway_path: Path | None = None,
    audit_path: Path | None = None, max_records: int = 128,
    max_total_bytes: int = 8 * 1024 * 1024,
) -> tuple[SourceObservation, ...]:
    """Read explicitly selected host files without manufacturing IDS alerts.

    Returns private analysis objects; metadata output omits message/original and
    never claims authentication attempt counts, runtime origin or ECS acceptance.
    No archive or original-export permission is created by these CLI arguments.
    """
    if (type(max_records) is not int or not 0 < max_records <= 4096 or
            type(max_total_bytes) is not int or not 0 < max_total_bytes <= 64 * 1024 * 1024):
        raise HostObservationError("BOUNDED_HOST_BATCH_REQUIRED") from None

    observations = []
    total_bytes = 0
    for path, source_type in ((wazuh_path, "wazuh_alert"),
                              (gateway_path, "gateway_nftables"), (audit_path, "audit")):
        if path is None:
            continue
        with closing(stream_host_observations(path, source_type=source_type,
                                              max_records=max_records)) as records:
            for observation in records:
                evidence = observation.raw_evidence
                if evidence is None:
                    raise HostObservationError("HOST_READER_EVIDENCE_REQUIRED") from None
                evidence.assert_record(observation.raw_data)
                if len(observations) >= max_records or total_bytes + evidence.byte_length > max_total_bytes:
                    raise HostObservationError("HOST_BATCH_RECORD_BUDGET") from None
                observations.append(observation)
                total_bytes += evidence.byte_length

    # Do not emit a successful prefix if a later source record is rejected.
    for observation in observations:
        console.print(
            f"{observation.source_type} {observation.source_timestamp.isoformat()} "
            f"provenance={observation.data_provenance.value} "
            f"declared_authentication={observation.authentication_outcome or 'NOT VERIFIED'} "
            f"runtime_verified=False",
            markup=False,
        )
    return tuple(observations)


def main():
    parser = argparse.ArgumentParser(description="SOC Lab Suricata & Snort Log Analyzer")
    parser.add_argument("--eve", type=Path, default=Path("logs/suricata/eve.json"), help="Path to eve.json")
    parser.add_argument("--snort", type=Path, default=Path("logs/snort/alert_json.txt"), help="Path to snort alert json")
    parser.add_argument("--wazuh", type=Path, help="Explicit offline Wazuh alert JSON lines")
    parser.add_argument("--gateway", type=Path, help="Explicit gateway timestamp/message JSON lines")
    parser.add_argument("--audit", type=Path, help="Explicit structured timestamp/action/outcome audit JSON lines")
    args = parser.parse_args()

    run_batch_analysis(args.eve, args.snort)
    if any(path is not None for path in (args.wazuh, args.gateway, args.audit)):
        run_host_observation_analysis(wazuh_path=args.wazuh, gateway_path=args.gateway,
                                      audit_path=args.audit)


if __name__ == "__main__":
    main()
