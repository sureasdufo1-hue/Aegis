from collections import defaultdict
from datetime import datetime, timedelta

from pydantic import BaseModel, ConfigDict, Field

from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity

DEFAULT_WINDOW_MINUTES = 15
SEVERITY_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class Incident(BaseModel):
    incident_id: str
    src_ip: str
    target_ips: list[str]
    attack_stages: list[str]
    alerts: list[NormalizedAlert]
    start_time: datetime
    last_seen: datetime
    highest_severity: Severity
    verdict: str
    playbook_ref: str | None = None
    activity_status: str = Field(default="SUSPICIOUS_ATTEMPT", description="ATTEMPT vs CONFIRMED_COMPROMISE")


class MetadataCorrelationAlert(BaseModel):
    """Explicit metadata inputs, without NormalizedAlert's inferred defaults.

    Time/src/dst/SID drive the window, grouping, target and stage classifier.
    Signature and severity are optional classifier/escalation inputs; missing
    values do not become a signature, MEDIUM severity, protocol, revision or GID.
    Native rule identity/display fields remain on the separate received row.
    """
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str
    timestamp: datetime
    engine: EngineType
    data_provenance: DataProvenance
    signature: str | None
    sid: int
    gid: int | None
    severity: Severity | None
    src_ip: str
    dst_ip: str
    mitre_technique: str | None


class CorrelationEngine:
    def __init__(self, window_minutes: int = DEFAULT_WINDOW_MINUTES):
        self.window = timedelta(minutes=window_minutes)
        self.ip_sessions: dict[str, list[NormalizedAlert | MetadataCorrelationAlert]] = defaultdict(list)

    def classify_stage(self, alert: NormalizedAlert | MetadataCorrelationAlert) -> str:
        """
        Classifies an alert into Cyber Kill Chain stages using SID/technique metadata first,
        falling back to signature keyword analysis. Non-malicious diagnostic telemetry (Ping)
        is classified as Diagnostic and never escalates to an attack incident.
        """
        sid = alert.sid
        sig = (alert.signature or "").upper()
        mitre = (alert.mitre_technique or "").upper()

        # These exact owned rules observe volume or self-declared User-Agent
        # strings. Neither proves scanned ports, scanner execution or intent.
        # Override old SCAN/RECON/T1046 labels before range/keyword/MITRE
        # classification;
        # keep the source event in the window without adding an attack stage.
        if ((alert.engine == EngineType.SURICATA and sid in (9000005, 9000010, 9000011, 9020001, 9020010) and
                (alert.gid == 1 or isinstance(alert, MetadataCorrelationAlert) and alert.gid is None))
                or (alert.engine == EngineType.SNORT and alert.gid == 1 and sid == 9100023)
                or (alert.engine == EngineType.WAZUH and (sid == 100103 or alert.gid == 1 and sid == 100122))):
            return "Generic Security Activity"

        # 1. Non-attack diagnostic telemetry
        if sid in [9000020, 9100001] or ("PING" in sig and "FLOOD" not in sig and "SWEEP" not in sig and "ATTACK" not in sig):
            return "Diagnostic / Telemetry"

        # 2. Official SID / Technique / Category Allocations
        if (9000001 <= sid <= 9009999 or 9100020 <= sid <= 9100029 or sid in [9000021, 9100002] or 
                "T1046" in mitre or "T1595" in mitre or "T1498" in mitre):
            return "1. Reconnaissance"
        elif (9010000 <= sid <= 9029999 or 9100010 <= sid <= 9100019 or 
                "T1190" in mitre or "T1189" in mitre or "T1083" in mitre or "T1110" in mitre or
                any(k in sig for k in ["SQL INJECTION", "XSS", "TRAVERSAL", "BRUTE FORCE", "LOG4J"])):
            return "2. Initial Access / Exploitation"
        elif (9030010 <= sid <= 9039999 or 9100030 <= sid <= 9100039 or 
                "T1059" in mitre or "T1571" in mitre or "T1071.001" in mitre or
                any(k in sig for k in ["REVERSE SHELL", "METERPRETER", "COBALT", "BEACON"])):
            return "3. Command & Control / Execution"
        elif (9030001 <= sid <= 9030009 or "T1048" in mitre or "T1071.004" in mitre or
                any(k in sig for k in ["EXFILTRATION", "CREDIT CARD", "LEAK", "TUNNELING"])):
            return "4. Exfiltration"

        # 3. Fallback Heuristics on Signature text (strictly excluding bare 'PING')
        if any(k in sig for k in ["SCAN", "RECON", "NULL", "XMAS", "FIN", "NIKTO", "DIRBUSTER", "FLOOD"]):
            return "1. Reconnaissance"
        elif any(k in sig for k in ["SQL", "INJECTION", "EXPLOIT"]):
            return "2. Initial Access / Exploitation"
        elif any(k in sig for k in ["SHELL"]):
            return "3. Command & Control / Execution"

        return "Generic Security Activity"

    def process_alert(self, alert: NormalizedAlert) -> Incident | None:
        candidate = self._process_candidate(alert)
        return Incident(**candidate) if candidate is not None else None

    def process_metadata(self, alert: MetadataCorrelationAlert) -> dict | None:
        """Use the existing window/rules, returning metadata rather than Incident.

        The caller owns bounded reader/provenance/target sessions. This method
        grants neither source acceptance nor a production incident/action.
        """
        if type(alert) is not MetadataCorrelationAlert:
            raise ValueError("EXPLICIT_METADATA_CORRELATION_INPUT_REQUIRED")
        candidate = self._process_candidate(alert)
        if candidate is not None:
            candidate["alerts"] = [row for row in candidate["alerts"] if self.classify_stage(row)
                not in {"Diagnostic / Telemetry", "Generic Security Activity"}]
        return candidate

    def _process_candidate(self, alert: NormalizedAlert | MetadataCorrelationAlert) -> dict | None:
        src = alert.src_ip

        # Add to sliding window
        self.ip_sessions[src].append(alert)
        # Anchor the event-time window to the latest retained source event.
        # Late arrival must neither widen the window nor revive expired stages.
        def same_scope(item):
            return type(item) is type(alert) and item.data_provenance == alert.data_provenance

        window_end = max(item.timestamp for item in self.ip_sessions[src] if same_scope(item))
        self.ip_sessions[src] = [
            a for a in self.ip_sessions[src] if not same_scope(a) or window_end - a.timestamp <= self.window
        ]

        alerts = [item for item in self.ip_sessions[src] if same_scope(item)]
        
        # Classify stages, filtering out non-attack diagnostic events
        classified_stages = [self.classify_stage(a) for a in alerts]
        actionable = [(a, stage) for a, stage in zip(alerts, classified_stages)
                      if stage not in ["Diagnostic / Telemetry", "Generic Security Activity"]]
        actionable_stages = sorted({stage for _, stage in actionable})
        
        # Escalation criteria:
        # 1. At least 2 distinct actionable attack stages, OR
        # 2. Any alert with CRITICAL severity that is an actionable attack stage
        has_critical = any(
            a.severity == Severity.CRITICAL for a, _ in actionable
        )

        # Authentication SIDs/signature words do not establish account takeover.
        # A supported host-authentication evidence contract is a separate path.
        if len(actionable_stages) >= 2 or has_critical:
            first_actionable_time = min(a.timestamp for a, _ in actionable)
            last_actionable_time = max(a.timestamp for a, _ in actionable)
            severities = [a.severity for a, _ in actionable]
            provided = [value for value in severities if value is not None]
            highest = max(provided, key=SEVERITY_RANK.__getitem__) if provided else None
            
            targets = list({a.dst_ip for a, _ in actionable})
            
            # Map Playbook
            playbook = None
            if "3. Command & Control / Execution" in actionable_stages or "4. Exfiltration" in actionable_stages:
                playbook = "playbooks/04_malware_c2_investigation.md"
            elif "2. Initial Access / Exploitation" in actionable_stages:
                # Distinguish web attack vs SSH brute force if possible
                if any("SSH" in (a.signature or "").upper() or "BRUTE" in (a.signature or "").upper()
                       for a, stage in actionable if stage == "2. Initial Access / Exploitation"):
                    playbook = "playbooks/05_ssh_brute_force_investigation.md"
                else:
                    playbook = "playbooks/03_web_attack_investigation.md"
            elif "1. Reconnaissance" in actionable_stages:
                playbook = "playbooks/01_port_scan_investigation.md"

            # A network classification does not prove successful execution,
            # unauthorized use or compromise. No verified outcome provider is wired.
            status = "SUSPICIOUS_ATTEMPT"
            verdict = (
                f"UNRESOLVED: Correlation candidate with stages {' -> '.join(actionable_stages)} "
                f"from {src} across {len(targets)} target host(s); compromise not established."
            )

            return dict(
                incident_id=f"INC-{src}-{alert.data_provenance.value.lower()}-{int(last_actionable_time.timestamp())}",
                src_ip=src,
                target_ips=targets,
                attack_stages=actionable_stages,
                alerts=alerts,
                start_time=first_actionable_time,
                last_seen=last_actionable_time,
                highest_severity=highest,
                verdict=verdict,
                playbook_ref=playbook,
                activity_status=status,
            )

        return None
