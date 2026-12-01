# EV-SURI-006 — 수정 선택 후보의 실제 native 구성 검사

Evidence ID: EV-SURI-006
Requirement: AGENTS12·17·18·24·28; 변경 후보 native 검사와 객관적 원문·원본 동일성.
Design: ADR013 VMware; Suricata8.0.6 Primary/passive/AF_PACKET와 기존 production 유지.
Implementation Phase: selected web9010001rev3+auth9020001rev2의 private whole-configuration 사전 검사.
Test: pinned native -V 및 `-T --init-errors-fatal -v -c <RUN02/stage-full.yaml> -l <RUN02/native-logs>`.
Scenario: 기존 managed/canary/recon와 선택 custom2, 5rulefiles/sourceSID52595. 전체7개 웹룰 검사 아님.
Timestamp: job 2026-11-24T18:00:29.027045+00:00–2026-11-24T18:01:40.752664+00:00; native-T 2026-11-24T18:00:32.032638+00:00–2026-11-24T18:01:40.003397+00:00; terminal 2026-11-24T18:03:36.943318+00:00; cleanup 2026-11-24T18:06:03.709836+00:00; postcleanup 2026-11-24T18:07:43.844980+00:00; publication 2026-11-24T18:10:52.644487+00:00.
Component: Sensor boota736428e…; productionPID1312/start1872; jobPID10649/native-T10660, unit soc-suri-fullt-20261125-fullt-02.service.
Expected: native-T exit0; reported5files/52595loaded/0failed/0skipped; unchanged inputs/production/full frozen guard.
Actual: native-V/T exits0/0; actual5files/52595loaded/0failed/0skipped; source/production pre/post equality and terminal/postcleanup full guard PASS.
Result: **PASS — RUN02 private selected-profile native configuration validation only.** New SID live deployment/detection, catalogue and global acceptance remain BLOCKED.
PCAP: none; traffic/capture/replay/model calls0.
Rule: [exact selected9010001rev3](corrected-selected-web-rule.rules), SHA d874aff3…; unchanged auth9020001rev2 included by exact plan/input hashes.
Incident / ATT&CK: no new incident or observed attack; rule metadata is not a runtime technique verdict.
Git Commit: none created; stage/commit/push0.

## Phase Result

Phase: Corrected selected-profile private native configuration test

Status: PASS

### Completed / Runtime Values / Tests

[Original stdout](native-T.stdout), [stderr](native-T.stderr) and [suricata.log](suricata.log) are exact collected bytes, total3746B (stderr0B). Actual read-only chunks09–11 each cover offset0/EOF and agree with native output metadata/wholeSHA. [Collection proof](collection-proof.json) records the separate byte acceptance. The native stdout directly identifies Suricata8.0.6. Native -V exit0 and executable identity are recorded in the selected command object; no uncollected -V output bytes are reconstructed.

[Native selected result](native-config-result.json) preserves actual command argv/exits/times, reported counters, input pre/post hashes/metadata and production pre/post identity. It is a new JSON projection of selected parsed fields, **not** the whole original guest result.json bytes. [Exact3191B plan](exact-plan.json) is original run02 input. The raw native `52595 rules successfully loaded` is distinct from its separate `52600 signatures processed` line; neither counter is replaced or equated.

### Warnings / Issues

The actual stdout/log still contain a duplicate `http_uri` warning for SID9010001rev3 and the existing SID9000005 SYN direction warning. Native exit0 does not mean warning-free or prove intended payload matching, normal suppression, false-positive rate or live detection. This evidence does not modify those rules or reinterpret the warnings as validated behavior.

The product source fix changed SID9010001 and9010040 to rev3. **RUN02 contains only SID9010001 of those two changed web rules.** SID9010040 and the full seven-rule web catalogue are NOT VERIFIED here; a later catalogue native test is separate. Auth9020001rev2 is the second selected custom input. The first rev2 native failure remains immutable in [EV-SURI-005](../EV-SURI-005/metadata.md) and [TRB-015](../../docs/09-troubleshooting/TRB-015-SURICATA-WEB-CONTENT-SYNTAX.md).

### Evidence / Changes

[Unit/resource proof](unit-and-resource-proof.json) records actual1GiB cgroup max/Swap0/Tasks64/runtime180s, own kernel/RLIMIT pre/post and sampled metrics. Samples are not a universal no-OOM/exact per-process RSS guarantee; monitored reserve/combined-output limits can overshoot between samples.

[Continuity/cleanup](continuity-and-cleanup.json) joins distinct actual windows: existing productionPID1312/start1872, binary/config/managed/canary/recon hashes and ONLINE gen11/finalized/unarmed frozen full guard. Cleanup reports exact owned unit not-found/MainPID0/inactive/dead with productionserviceactions0/artifactdeletion0. Absent-unit default infinite properties do not imply live-job limit relaxation. Selected new rules remain private inputs, not canonical deployed rule files.

[Source index](source-index.json) identifies exact original wrappers/collector source versus public selected projections. This publication performed local read/byte joins only: new guest/native execution0, service/policy/config/rule changes0. Existing sealed failure/evidence were not rewritten.

### Git / Gate / Next Phase

Branch: existing main. Commit/SHA: no new commit.

Gate: private selected configuration PASS only. Entire catalogue, production deployment, new-SID live load, bounded normal/pattern traffic, paired original PCAP/EVE, same-PCAP Snort, Wazuh/UI and overall release are not accepted by this test. Global gates remain BLOCKED. The next native catalogue test and later deployment/behavior steps require their own actual artifacts.

Child public review checked eight actual Wazuh values and encoded variants/private-key/JWT patterns with zero findings. Parent Lab-inclusive nine-value final review is separate.
