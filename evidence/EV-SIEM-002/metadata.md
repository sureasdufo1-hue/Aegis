# EV-SIEM-002 — 기존 실측 이벤트 3건의 실제 Dashboard 화면 검증

Evidence ID: EV-SIEM-002  
Requirement: AGENTS §8/9/17/18/28 — Phase20 Dashboard와 같은 사건의 증거 연결  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [직전 실측 기록](../../docs/04-deployment/SURICATA_EVE_WAZUH_VALIDATION_2026-11-24.md)  
Implementation Phase: 20 — 기존 benign canary의 브라우저 표시 인수  
Test: TC-SIEM-GUI-20261124-01  
Scenario: 이전 `siem-pos-20261124-01`에서 생성된 이벤트 3건을 실제 Chrome Wazuh 화면에서 다시 조회  
Timestamp: 2026-11-24 Asia/Seoul. API 조회 시각·원본 이벤트 시각·증거 검토 시각은 [gui-api-proof.json](gui-api-proof.json), 원본 스크린샷 파일 mtime은 [screenshot-crops.json](screenshot-crops.json). 개별 UI 행의 독립 캡처 시각은 NOT VERIFIED이며 파일 mtime을 캡처 시각으로 대신하지 않음  
Component: Windows Chrome / Wazuh4.14.7 Dashboard / Indexer / Agent001 `soc-sensor`  
Expected: 화면의 같은 문서3개가 API의 `_index`/`_id`·Manager alert ID·Agent·SID·규칙·원문과 일치  
Actual: 실제 화면3hits·서로 다른 Document Details3개를 관측했고, 원문 UTF-8 bytes·packet SHA와 Manager/Indexer 문서 식별자를 각각 일대일 대조  
Result: **PASS — 위 기존 benign 이벤트3건의 Phase20 브라우저 표시와 API 일치 범위 한정**  
PCAP: [EV-WAZUH-002](../EV-WAZUH-002/metadata.md)의 기존 원본 PCAP·SHA 참조. 이번 화면 조회가 새 패킷 캡처나 탐지를 수행한 것은 아님  
Rule: Suricata SID9039001/rev1, Wazuh100120/level3  
Incident / Verdict: 기존 승인 Lab 검증 / BENIGN  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## Phase Result

Phase: 20 — 실제 Dashboard 화면 검증
Status: PASS

### Completed

- [검색 화면](events-three-hits.png)에서 Agent001·규칙100120·SID9039001의 실제3hits를 확인했다.
- 실제 Document Details를 행별로 열어 수집한 [UIA1](ui-document-row-1.txt)·[UIA2](ui-document-row-2.txt)·[UIA3](ui-document-row-3.txt)를 API의 같은3개 문서와 독립 대조했다.
- [행1](document-row-1.png)·[행2](document-row-2.png)·[행3](document-row-3.png) 이미지는 실제 캡처의 사각 영역만 잘랐다. 화면에서 스크롤 아래에 위치한 full_log/ID 전체의 일치 근거는 UIA 원문과 API 대조이며, 이미지 한 장에 모두 보인다고 주장하지 않는다.

### Runtime Values

승인 관리 주소 `https://10.77.10.10`, 인덱스 `wazuh-alerts-4.x-2026.11.24`, Agent001 `soc-sensor`, Suricata9039001/rev1, Wazuh100120/level3. 화면 KST 표시와 원문 UTC 시각을 대조했다. 버전·네트워크·센서 역할은 변경하지 않았다.

### Tests

실제 브라우저 `_id`3개 집합과 API 문서 집합의 일치, 각 Manager alert ID, 각 `full_log` UTF-8 바이트와 packet SHA, Agent/SID/규칙/화면 시각을 확인했다. 화면 크롭의 디코딩 픽셀은 원본의 정확한 영역과 일치한다. [검증 원장](gui-api-proof.json)에 원본·선택 자료의 SHA를 기록했다.

### Evidence

[selected-documents.json](selected-documents.json), [gui-api-proof.json](gui-api-proof.json), UIA3개, 실제 화면4개, [크롭 원장](screenshot-crops.json), [artifact-manifest.json](artifact-manifest.json).

### Issues

최초09:38UTC 브라우저의 `NET::ERR_CERT_AUTHORITY_INVALID` 및 이후 로딩 정지 관측은 원문 그대로 private runtime에 보존했다. 사용자 수동 인증 이후 실제 GUI를 새로 관측해 위 범위만 인수했다. 인증서 경고·로딩 정지의 확정 원인, 시스템 신뢰 저장소 변경, 전체 복구 완료를 주장하지 않는다. 원본 개별 행의 `BLOCKED / PENDING_JOIN` 표시는 최초 단계의 검사 범위이며 수정하지 않았다. 본 기록은 독립 join의 인수다.

### Changes

새 선택 증거와 실제 화면 크롭만 추가했다. Chrome 탭·프로필 영역은 공개 이미지와 UIA에서 제외했고, 원본 이미지의 해시와 private 보존 사본을 유지했다. 새 공격·탐지·튜닝·전체 E2E 인수를 수행한 기록이 아니다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: Phase20 — 기존 동일3건의 실제 Dashboard 표시  
Result: PASS

전체 공격 커버리지·조사·튜닝·E2E·포트폴리오·최종 릴리스는 별도 게이트이며 이 기록으로 승격하지 않는다.

### Next Phase

선행 방화벽·가시성·실제 로드 규칙을 확인한 뒤 승인 Lab의 제한된 정찰 시험과 정상 대조군을 새 원본 증거로 검증한다.
