# EV-TUNE-002 — correct normal ICMP classification without dropping information

Evidence ID: EV-TUNE-002
Implementation Phase:24–26, bounded SIEM classification loop.
Test: actual normal3 and SYN1 baseline, native configuration validation, exact rule change, same-original-EVE native replay, fresh live retest.
Expected: remove diagnostic reconnaissance/T1046 misclassification; retain diagnostic information and SYN detection.
Actual: incorrect normal reconnaissance3→0; diagnostic information3→3; SYN1→1. Explicit stored MITRE absence and exact raw-event/document joins passed.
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

Phase: measured tuning of the diagnostic SIEM classification
Status: PASS

### Completed
- Broad100101 prefix ^9000 wrongly labelled real diagnostic SID9000020 as reconnaissance/T1046.
- Narrowed100101 to ^900000[1-5]$ and added exact diagnostic100121 level3 without MITRE; canary and other rule definitions retained.
- Fresh native analysisd -t passed before the owned restart. Config/key bytes and permissions were preserved; client.keys inode replacement is recorded separately.
- Same original runtime EVE inputs passed native logtest after the change. Fresh network traffic independently passed the full SIEM chain.

### Runtime Values
- Original rules SHA:0628f05f1d80b281febb96f56dd052ca73e4f5ecc2d5471f357f7b7980c8ae18.
- Tuned rules SHA:da0fb41f32441ada34d674b94db1765c08a074998a06f52d0857f95d3ec754f7.
- Wazuh4.14.7 and approved single-node bindings/image remain unchanged.

### Tests
- [Comparison](comparison.json), [native apply](native-apply.json), [same original EVE replay](same-original-eve-native-replay.json), and [fresh chain](../EV-WAZUH-003/correlation.json).
- Replay is historical native rule testing, not live Agent ingestion; fresh live retests are separately linked.

### Evidence
- [Before](rules-before.xml) and [after](rules-after.xml) preserve actual source bytes.
- Original PCAP/SID/Raw EVE links are in EV-PCAP-003 and EV-SURI-003. [Native Snort baseline and retest](../EV-SNORT-003/metadata.md) passed on Snort3.12.2.0/libDAQ3.0.27: the preserved two-SYN negative and fresh three-SYN/three-ICMP PCAPs produced0/1/3 alerts. This bounded result does not establish general rule equivalence.

### Issues
- [Earlier failures](preserved-failures.json) remain recorded. The first completed restart replaced only the client.keys inode; recovery preserved its contents/permissions and used a fresh native check plus one owned restart.
- The first replay observer inspected stdout only; actual native Phase2/3 and Unit test OK were on stderr. Raw failure was preserved and independently reviewed by hash without rerunning or changing the input.
- These four-event samples do not establish production precision/recall, a representative normal workload, full rule equivalence, all attack coverage, or complete E2E acceptance.

### Changes
- Classification criteria changed only in Wazuh. Information events were retained; no firewall relaxation, topology/version change, inline mode or automatic response was introduced.

### Git
Branch: main
Commit: no task commit asserted
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate
Gate: this measured diagnostic classification fix and positive detection retention
Result: PASS
Full GATE-TUNE-01 / E2E / release: BLOCKED in this record; broader required cases, commit/release and other acceptance are not asserted.

### Next Phase
Independent investigation and remaining project acceptance; do not infer completed release from this bounded improvement.
