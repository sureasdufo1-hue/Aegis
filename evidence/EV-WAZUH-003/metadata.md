# EV-WAZUH-003 — bounded recon/diagnostic SIEM event chain

Evidence ID: EV-WAZUH-003
Implementation Phase:19–20 and26, explicit case scope.
Test: same raw EVE → Agent001 → Manager alert → exact Indexer/Dashboard document, four cases/eight selected events.
Expected: SYN1 retained before/after; diagnostics3 retained while incorrect recon classification3→0.
Actual: exact counts, raw full_log/packet/hash/document identity and full TLS verification passed. Both Agents Active4.14.7 on canonical addresses after restart.
Result: PASS

Requirement: AGENTS.md sections14/17/18/21; evidence-backed SOC integration and measured tuning.
Design: Approved ADR-013 VMware Workstation and ADR-014 controlled egress; pinned versions unchanged.
Timestamp: 2026-11-24, UTC timestamps retained in linked raw events; generated 2026-11-24T11:06:19.290651+00:00.
Component: Suricata8.0.6 → Sensor Agent4.14.7 → Manager/Filebeat → Indexer → Wazuh4.14.7 Dashboard search API.
Scenario: authorized 10.77.20.20 → 10.77.30.20; bounded SYN and ordinary ICMP diagnostic traffic.
PCAP: [EV-PCAP-003](../EV-PCAP-003/metadata.md); exact whole-frame hashes joined to selected EVE.
Rule: Suricata9000005/rev1,9000020/rev2; Wazuh100101/100121. Canary100120 unchanged.
Incident: independent investigation acceptance is separate; this record does not assert compromise.
ATT&CK: controlled service-probe case retains observed T1046; ordinary ICMP requires no ATT&CK mapping.
Git Commit: based on 3db8b8af434e824f664f72f4a31957a8afa9f00d; branch main; no task commit asserted by this record.

## Phase Result

Phase: scoped baseline and fresh post-tuning SIEM tracing
Status: PASS

### Completed
- Eight selected runtime EVE lines and eight original Manager lines are preserved without reserialization. Other append-range rows are not exported.
- Stored MITRE was explicitly queried in both APIs: baseline diagnostics T1046; fresh diagnostics have no rule.mitre field. This is not inferred from a field projection.

### Runtime Values
- Before: diagnostic100101/level6/T1046 (incorrect). After: diagnostic100121/level3/no MITRE, three information events retained.
- Positive SYN remains100101/level6, one matched event before and one after.

### Tests
- See [correlation.json](correlation.json), [stored MITRE comparison](stored-mitre-before-after.json), and [Agents](agents-after-restart.json).
- The linked [native Snort retest](../EV-SNORT-003/retest-summary.json) independently verified the preserved two-SYN negative plus fresh three-SYN and three-ICMP PCAPs: alerts0/1/3 on3.12.2.0/libDAQ3.0.27. The Wazuh acceptance remains the eight explicitly traced case events.

### Evidence
- Four eve-*.jsonl and four manager-*.jsonl files contain only the controlled Lab rows.
- Indexer and actual Dashboard search API selected identical documents with CA/hostname/leaf checks and no client-certificate bypass.

### Issues
- New-case browser rendering is not claimed by these API checks; prior three-event GUI acceptance is [EV-SIEM-002](../EV-SIEM-002/metadata.md).
- Whole unexported EVE append-range SHA values remain collector observations, not independently recomputed host hashes.
- Victim ingress/Sensor bidirectional capture asymmetry and initial checksum failure remain documented in EV-PCAP-003; total network loss is NOT VERIFIED.

### Changes
- This evidence publication does not change runtime. Actual owned rule deployment is [EV-TUNE-002](../EV-TUNE-002/metadata.md).

### Git
Branch: main
Commit: no task commit asserted
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate
Gate: eight selected case events through the approved Wazuh/SIEM path
Result: PASS
Full scenario catalogue, investigation/tuning/release gates are not inherited from this result.

### Next Phase
Independent investigation, broader normal workload and final release acceptance.
