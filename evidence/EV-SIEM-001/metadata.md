# EV-SIEM-001 — 같은 세 경보의 Indexer·Dashboard API 추적

Evidence ID: EV-SIEM-001  
Requirement: AGENTS §14/17/18 — 실제 Suricata 이벤트를 Agent→Manager→Indexer→Dashboard까지 추적  
Design: [실제 Agent·Manager·PCAP 근거](../EV-WAZUH-002/metadata.md), [현재 Wazuh 규칙](../../wazuh/rules/local_rules.xml)  
Implementation Phase: Phase19–20의 실제 이벤트 검색 API 검증  
Test: 정확한 Manager alert ID3개·Agent001·rule100120·SID9039001·시간 범위 검색 후 두 API의 동일 문서 검증  
Scenario: `siem-live-20261124-02` / `trace-full-02`  
Timestamp: 검색 검증2026-11-24T09:05:13.381665 UTC; 원래 EVE08:59:09–11 및 Manager08:59:11–13  
Component: Wazuh4.14.7 Manager → Filebeat → Indexer → Dashboard HTTPS console proxy 검색 API  
Expected: 동일 실제 EVE의 Manager 경보3개가 Indexer와 Dashboard API에 정확히3문서로 존재하고 원문·packet SHA가 일치  
Actual: 두 실제 HTTPS 검색 경로 모두200, 정확한3문서·index/document ID·선택 `_source`가 동일. `full_log` bytes와 packet SHA는 실제 EVE·Manager·PCAP과 일치  
Result: **PASS — 같은 세 정상 마커의 실제 Indexer·Dashboard API 검색 범위**  
PCAP: [EV-WAZUH-002의 실제 양성·음성4개](../EV-WAZUH-002/metadata.md)  
Rule: Suricata9039001/rev1 → Wazuh100120/level3  
Incident / Verdict: 해당 없음 / **BENIGN**  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 정확히 어떤 Dashboard 검증인가

[trace-proof.json](trace-proof.json)은 원래 성공 관측 보고서를 그대로 복사한 파일이며 SHA는 `2104d9ada70d6e305720a10efd31df475d6517289741ee2d5f332654a9918606`다. 실제 경로는 localhost9200의 Indexer `_search`와 `10.77.10.10:443/api/console/proxy?.../_search`의 Dashboard API다. **브라우저에서 화면이 렌더링되는지, 차트나 화면 검색 결과가 보이는지는 NOT VERIFIED**다.

[selected-documents.json](selected-documents.json)은 두 실제 응답이 정확히 같음을 확인한 뒤 보존한 **공유 선택 문서3개**다. 두 독립 원본 HTTP 응답 파일을 각각 export했다고 주장하지 않는다. 조회는 읽기 전용이며 재색인·문서 patch·replay·설정 변경0이다. 요청의 Basic 인증값, 비밀번호, JWT·세션·개인키는 공개 파일에 없다. CA·hostname 검증과 정확한 peer leaf SHA, 비기본 암호 인증은 실제 관측 보고서로 확인했다.

| Manager alert ID | 실제 Indexer/Dashboard document ID |
|---|---|
| `1795510751.1195917` | `1ErHDKIBhpH2XjaZ1C0n` |
| `1795510751.1198133` | `1UrHDKIBhpH2XjaZ2C0O` |
| `1795510753.1200351` | `1krHDKIBhpH2XjaZ4y3I` |

세 문서의 index는 `wazuh-alerts-4.x-2026.11.24`, Agent ID는001, Wazuh rule은100120/level3이다. 이름이나 SID만 검색한 것이 아니라 정확한 ID3개·시간 창·원문 bytes·실제 packet bytes를 함께 검증했다. [summary.json](summary.json)에 실제 요청·field mapping·연결 SHA를 보존했다.

## 실패 보존과 숫자 해석

원래 EVE `flow_id`는 정수 `1662139566789978`이다. Manager/Indexer의 해당 keyword 필드는 문자열 `1662139566789978.000000`으로 관측됐다. **같은 정수의 문자열 표현 차이이며 숫자 정밀도 손실은 관측되지 않았다.** `full_log`는 원래 EVE 정수와 bytes를 그대로 유지한다.

첫 `trace-full-01.json`은 예상 문자열 비교가 이 표현 차이를 허용하지 않아 **BLOCKED**로 남겼다. R02는 정수 또는 소수부가0뿐인 십진 문자열을 부동소수점 변환 없이 정확한 정수로 비교한다. 비영(非零) 소수부·지수표현·다른 packet/원문·중복 문서는 거부한다. producer·Manager 경보·Indexer 문서를 고쳐서 PASS로 만든 것이 아니다.

Manager의 최초 single-hardlink 가정으로 중단된 checkpoint도 별도로 보존했다. 성공 원문으로 실패 파일을 덮어쓰지 않았다. 서로 다른 관측 시점의 상태와 전역 gate를 합쳐 과장하지 않는다.

## Gate / 다음 단계

GATE-SIEM-01의 동일 이벤트3개에 대한 Indexer·Dashboard API 연결은 위 범위에서 PASS다. **브라우저 UI 검증, 다른 탐지·공격·사건 조사·튜닝·최종 E2E/Release는 BLOCKED**다. 이 정상 canary를 공격 성공이나 ATT&CK 탐지로 분류하지 않는다. 각 공개 파일의 무결성은 [artifact-manifest.json](artifact-manifest.json)을 참조한다.
