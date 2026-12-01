# EV-E2E-008 — 새 경보의 동일 PCAP Snort·Manager 원문 대조

Evidence ID: EV-E2E-008.
Requirement: 같은 실측 source의 보조 IDS 비교와 원문 동일성의 독립 판정.
Design: 승인 VMware4VM/3zone·passive Primary Suricata8.0.6·secondary/offline Snort3.12.2.0/DAQ3.0.27·Wazuh4.14.7 유지.
Implementation Phase: Phase14의 두 보존 PCAP 비교·Phase19/22의 새1건 원문/조사 보충 범위.
Test: native6명령·동결 기대값·전체 readback/경보·bounded native Manager 행/body 대조·소유 작업 정리.
Scenario: `web-sql-20261126-01`, 원 source E2E007의 정상/무해 SQL 표식 대조.
Timestamp: source2026-11-26T10:53:43.474708Z; Manager관측12:12:12Z·Snort명령12:16:19–20Z, 원 시각과 구분.
Component: canonical Snort offline·native Manager alerts.json·이미 보존한 exact Wazuh metadata.
Expected: 정상 전체0·SQL1:9100010:5 정확1·기타0, 원 EVE본문과 same-ID full_log exact UTF8.
Actual: 두 PCAP20records 완전 readback·전체 경보0/1·기타0, EVE본문/full_log각1,300B bytes/SHA 일치·metadata23개 일치, 소유 unit 정리·기존 ONLINE23 유지.
Result: **PASS — 이 두 입력·새1건의 대조만**.
PCAP: normal1,188B/SHA9375615bb451e1f24a4a772cece27fdfe97ab28194207313bacdcde0ab32435f; SQL1,203B/SHA95bda8fb3b74790e58fb78c3e36f02064e8ad68e286d378c0373c3088e9eb2ad. 원본은 private 보존.
Rule: Suricata9010001/r3 ↔ Snort9100010/r5. 같은 흐름이며 동일 패킷/지연 비교 아님.
Incident: web-sql-20261126-01, 기존 무해 표식 BENIGN 유지.
ATT&CK: 공식 매핑 미인수, rule metadata를 침해 성공으로 승격하지 않음.
Git Commit: main / 기존3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 commit 없음.

[선택 실측](selected-observations.json), [artifact manifest](artifact-manifest.json), [실행 기록](../../docs/04-deployment/CURRENT_CASE_SNORT_MANAGER_EXECUTION_2026-11-26.md), [같은 조사 보충](../../docs/07-investigation/WEB_CURRENT_CASE_COMPARISON_2026-11-26.md)을 연결한다. raw EVE·Manager 행/본문·PCAP·native 출력·SSH·명령은 protected ignored runtime에 보존하며 공개 payload/자격정보를 추가하지 않는다.

과거 E2E005 UTF8 FAIL과 Snort 실패·기타 BLOCKED는 유지한다. 이번 Manager의 정확히 마지막 LF1개를 제외한 본문 일치는 source 전체 framing/SIEM 전체 원문 저장을 뜻하지 않는다. 새 Indexer raw 조회·native GUI·ECS event.original 저장/재조회·전체 E2E·Release는 인수하지 않았다. 원장9최소PASS/5BLOCKED와 SHA82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25는 그대로다.
