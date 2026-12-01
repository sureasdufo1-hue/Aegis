# EV-E2E-003 — 단일 정찰·진단 분류 수정 사슬 및 종료 상태

Evidence ID: EV-E2E-003

Requirement: AGENTS.md §7/17/18/19/21/28/29, 승인 Implementation Plan의 관측 가능한 SOC 사슬

Design: 승인 ADR-013·ADR-014; 기존 네 역할·세 zone·무L3 passive sensor·고정 버전

Implementation Phase: 20–26 중 아래 단일 시나리오 범위; 전체 Phase 인수 아님

Test: 실제 baseline 음성·양성·진단 / 새 양성·진단 live 재시험 / 같은 PCAP native 비교 / 실제 ONLINE·timer·소유 터널 종료 확인

Scenario: `10.77.20.20 → 10.77.30.20`; TCP22/80/443 각 SYN1, 무해한 ICMP3; 승인된 Lab만

Timestamp: 2026-11-24 UTC; 개별 실제 시각과 원본 report SHA는 `closure-proof.json` 참조

Component: Suricata8.0.6/AF_PACKET; Snort3.12.2.0/libDAQ3.0.27 offline; Wazuh4.14.7

Expected: SYN 탐지 유지1; 정상 진단3 보존·잘못된 정찰 분류0; INTERNET ONLINE과 원래 정기 작업 복원·소유 임시 터널 종료

Actual: baseline 오분류3→새 live 오분류0; 양성1→1; 정보 이벤트3 유지; baseline 및 재시험 PCAP 묶음 Snort0/1/3; 네 HTTPS200/TLS0; 두 호스트 ONLINE finalized/unarmed generation9; APT timer active/enabled; 소유 PID10492와 세 listener 부재

Result: **PASS — 한정된 단일 사슬 및 종료 상태 검사**

PCAP: [EV-PCAP-003](../EV-PCAP-003/metadata.md)의 수정하지 않은 원본10개·5172B·파일별 SHA256

Rule: Suricata9000005/rev1,9000020/rev2; Snort9100023/rev1,9100001/rev2; Wazuh100101,100121

Incident: 실제 침해 사고 아님. 승인 SYN 시험의 case verdict BENIGN; 정상 진단의 과거 SIEM 정찰 분류 FALSE_POSITIVE. [조사](../../docs/07-investigation/RECON_CASE_INVESTIGATION_2026-11-24.md) / [재시험](../../docs/07-investigation/RECON_CASE_RETEST_CLOSURE_2026-11-24.md)

ATT&CK: 승인19.2 T1046/Discovery는 실제 다중 포트 서비스 탐색 행동에 한정. 정상 ICMP 매핑 없음. 악의·침해 성공 주장 없음.

Git Commit: 신규 커밋 없음. 기반 main/`3db8b8af434e824f664f72f4a31957a8afa9f00d`

Data provenance: **RUNTIME**. `closure-proof.json`은 실제 별도 관측 report들의 SHA와 선택 결과를 재검사한 요약이다. 원시 명령 출력이나 새 시험으로 가장하지 않는다. synthetic fixture PASS를 포함해 대체하지 않았다.

SHA256(`closure-proof.json`): `a5e924260d10c4820c05474c9e89e398be87ee7ad64195f7896f9021ec4a8100`

`global_gates: BLOCKED`를 유지한다. 새 검색 API 추적을 브라우저 화면 확인이라고 하지 않는다. 재시험 음성은 기존 PCAP 재사용이며 새 live 음성 시험이 아니다. Victim ingress/Sensor 양방향 record 수는 다르며 전체 망 손실0은 NOT VERIFIED다. 전역 TUNE/E2E/Release, 등록 CA·재부팅 지속성·전체 queue 복구는 미인수다.

[전체 Phase Result·증거·문제·변경·Git·다음 단계](../../docs/04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md)
