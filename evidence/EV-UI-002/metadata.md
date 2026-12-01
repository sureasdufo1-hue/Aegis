# EV-UI-002 — 현재 제한 조회와 과거 실측·만료의 분리

Evidence ID: EV-UI-002  
Requirement: 합성/미확인/과거 수치를 현재 실측으로 표시하지 않는 관제 화면  
Design: [실측 콘솔 설계](../../docs/03-design/EVIDENCE_CONSOLE_DESIGN_2026-11-25.md), [현재 연동 실행 기록](../../docs/04-deployment/WAZUH_LIVE_METADATA_EXECUTION_2026-11-25.md)  
Implementation Phase: read-only console/API 현재 조회의 한정 확인  
Test: 로컬 회귀·JS 구문, 실제 서비스 reader/API HTTP200, 실제 browser 범위/만료/새로고침  
Scenario: 만료 자료 비우기 → 제한 현재 조회 → 과거5경보/3사례 → 현재 범위 복귀  
Timestamp: 2026-11-25, 정확한 JUnit/API/browser 시각은 [verification.json](verification.json)  
Component: FastAPI current query adapter + vanilla console  
Expected: 정확한 조회 범위·유효기한, 실패/미확인 비우기, 과거/현재 분리, 자동 polling 없음  
Actual: 로컬 결과·tested source SHA·실제 제한 조회0과 browser 관측을 개별 기록  
Result: **PASS — LOCAL/RESTRICTED READ/BROWSER DISPLAY SCOPE ONLY**  
PCAP: 새 capture 없음; 기존 역사 자료를 현재 문서에 연결하지 않음  
Rule: 기존 역사 SID/rev 표시만; 새 runtime 탐지 인수 없음  
Incident: 보존된5경보/3사례와 현재 원천 인수를 분리  
ATT&CK: 새 technique 판정 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

로컬 회귀는 합성 fixture·HTTP/DOM harness다. 실제 Wazuh reader의 FLS/DLS 검증은 [EV-WAZUH-007](../EV-WAZUH-007/metadata.md)과 구분한다. 최초32 failed/182 passed를 보존하고 native ID fixture와 Windows UTF-8 해독을 교정했다. 최종 결과만 대표 cohort로 사용하며 중간39/23회귀와 합산하지 않는다. 최종 source와 회귀 원본의 hash는 JSON에 있다.

현재15분 조회의0은 정확한 두 index·Sensor/Suricata 조건의 완결된0이다. 전체 무경보/정상이나 EPS·센서 가동 인수가 아니다. source admissions는0이고 UNKNOWN/합성/offline replay 문서를 현재 실측으로 승격하지 않는다. 과거 선택5경보/3사례를 현재로 복사하지 않았다.

실제 browser는 현재 조회의 만료 시 집계 `—`·경보 비움, 새로고침의 새 구간/기한, 보존 범위5/3와 현재 복귀를 확인했다. 도구 응답에 실제 screenshot을 표시했고 screenshot 파일을 별도 저장했다고 주장하지 않는다. 전체 mobile/접근성/다운로드나 Wazuh 원래 Dashboard의 새5문서 GUI를 재검증한 결과가 아니다.

최종224개 통과 코드로 재시작한 뒤의60초 만료와 수동 새로고침 복귀는 [browser-final.json](browser-final.json)에 별도 기록했다. 다음날 application 검토기한까지 실제 대기했다고 주장하지 않는다.

실제 현재 원천→PCAP/EVE→문서→조사, 원문 UTF-8, 전체 SIEM/E2E/Release는 계속 BLOCKED다. 정식 원장·VMware·고정 버전은 변경하지 않았으며 ES/Trial도 활성화하지 않았다. [manifest](artifact-manifest.json)는 공개 선별 metadata의 무결성만 기록한다.
