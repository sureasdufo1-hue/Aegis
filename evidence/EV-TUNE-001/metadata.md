# Evidence Record: EV-TUNE-001

> **2026-11-23 검증 범위 정정:** 이 기록의 Python marker 매칭은 SYNTHETIC 모사 테스트다. 실제 배포 SQLi 룰 SID 9010001·Suricata 엔진·정상/공격 PCAP 재시험을 입증하지 않는다. 현재 GATE-TUNE-01은 BLOCKED이며 아래 과거 PASS를 runtime 판정으로 재사용하지 않는다. [현재 검증 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md)을 참조한다.

## 1. Metadata Summary

| Field | Value |
|---|---|
| **Evidence ID** | `EV-TUNE-001` |
| **Requirement** | `REQ-SOC-02` (Detection Rule Tuning & False Positive Reduction Lifecycle) |
| **Design Reference** | SOC Architecture HLD v1.0 / LLD v1.0 / Implementation Plan Phase 24-26 |
| **Implementation Phase** | Phase 24-26 (False Positive Analysis, Detection Tuning & Re-test) |
| **Test** | False Positive Reduction & Attack Retention Verification (`scripts/verify_detection_tuning.py`) |
| **Scenario** | HTTP Rule Tuning Loop (Broad Baseline vs Tuned Pattern) |
| **Timestamp** | `2026-08-24T16:35:33+09:00` |
| **Component** | Suricata Rule Engine (`SID: 9010001 rev:1` ➔ `rev:2`) |
| **Expected** | Normal traffic False Positive removed, Attack traffic detection retained simultaneously |
| **Actual** | `rev:1` produced FP on normal GET; `rev:2` (with URI constraint) eliminated normal traffic FP while maintaining 100% attack detection |
| **Result** | `PASS` |
| **Completion Gate** | `GATE-TUNE-01 = PASS` |

---

## 2. Before / After Tuning Comparison

```text
========================================================================================
Stage                Rule Definition                           Normal Traffic  Attack Traffic
========================================================================================
Baseline (rev:1)     alert http ... (http.method; "GET";)      ALERT (FP)      ALERT (Detected)
Tuned    (rev:2)     alert http ... (http.uri; "/suspicious";) NO ALERT (PASS) ALERT (Detected)
========================================================================================
```

---

## 3. Gate Assessment

| Gate ID | Condition | Status |
|---|---|---|
| **GATE-FP-01** | False Positive identified, documented with root cause (broad condition) | **PASS** |
| **GATE-TUNE-CONFIG-01** | Rule revision incremented (`rev:2`), config valid, Git commit tracked | **PASS** |
| **GATE-TUNE-01** | Normal traffic FP eliminated AND Attack detection retained | **PASS** |
