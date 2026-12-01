# C2 지표의 실행·침해 단정 제거

2026-11-29 KST. [DESIGN-ISSUE-012](../02-architecture/DESIGN-ISSUE-012-C2-INDICATOR-CLAIMS.md)의 설명 결함을 표준 Wazuh/Host 경로에서 수정했다. 증거는 [EV-WAZUH-013](../../evidence/EV-WAZUH-013/metadata.md)이며 실제 C2 실행·침해·새 전체 전송의 증거가 아니다.

## 변경과 적용

- Wazuh100104의 SID·level13·parent·selector `^9030`을 유지하고 설명을 C2 네트워크 지표·실행/침해 미확정으로 바꿨다. 포괄 T1071/T1059.004 선언을 제거했다. 다른 rule6개·100130·decoder·512 옵션·Compose·Suricata/Snort 조건/rev는 그대로다.
- XML은3312B/b911에서3329B/SHA `b00f402eb89bb3f92fdd9bded947382449297164fcaefb0e7b53f023b2b7c746`로 바뀌었다. [b911 역사 snapshot](../../evidence/EV-WAZUH-012/deployed-local-rules.snapshot.xml)은 수정하지 않았다. 현재 auth 회귀는 역사 전체 SHA와 현재 auth 노드 보존을 구분한다.
- 한국어 CRITICAL과 generic/legacy 셸 지표의 설명에서 침해 확정·제어권 획득·즉시 격리 명령을 제거했다. 원문/PCAP·host 기록의 읽기 대조와 조치의 별도 승인·검증을 안내한다. 원 signature·우선순위는 같다.
- 정확한 canonical100104/100103 설명은 일반 키워드보다 먼저 처리한다. 내부 SSH/SQL/MALWARE 문자열 때문에 중립 지표/빈도를 인증 공격 등으로 바꾸지 않는다. 표현 일치는 원천 신원/진실성 검증이 아니며 C2의 ATT&CK 정의는 원천 참고로 표시한다.
- 복구 사본과 native/Compose 검사를 확보하고 기존 Manager 내부 `wazuh-control restart`1회 exit0을 확인했다. analysisd PID만 새로 시작됐고 세 컨테이너의 ID/image/StartedAt·mount·port·network는 같다. host bind inode/ACL과 보호 설정/key bytes·권한도 유지했다. client.keys inode2112354→565432는 소유 재시작 후의 변경으로 별도 기록했다.

## 실측 범위

변경 전 합성9030002 입력은100104/13에서 셸 수립·두 MITRE가 붙어 의미 FAIL이었다. 같은 합성 입력의 적용 후 출력은100104/13·중립 설명·MITRE 없음이다. 정상 표식9039001→100120/3, 빈도9020001→100103/8, 진단9000020→100121/3도 유지했다. 입력23:00은 fixture 시각이다. [logtest](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html)의 sandbox 결과를 실제 Agent/Indexer 전송이나 공격 성공으로 확대하지 않는다.

2026-11-28T23:07:29.144845Z에 필수 daemon10개/Agent001002 Active를 확인했다. 최종124개 회귀는 source·consumer·상관 후보·한국어/API 경계를 확인한다. 앞선116개와 중복돼 합산하지 않는다. 선택 lint의 문자열 괄호2건은 수정 후 통과했다. 새 모델 요청은0이다.

같은 private 설정으로 표준8878을 재실행하고 실제 사전 GET에서 새 CRITICAL/legacy shell 안내를 확인했다. 기존 해석 POST는 전후403/LEGACY_WRITE_ENDPOINT_DISABLED이며 활성화하지 않았다. 로컬 해석 회귀를 실제 HTTP 해석 성공이나 모델 품질로 표시하지 않는다.

복구 사본·원 native·키/설정 영수증은 접근 제한된 `runtime/c2-classification-2026-11-29/`에 있다. 원복은 이전 소스의 검토·복원·native 검사·정확한 소유 서비스 재시작이 필요하며 이번에 실행하지 않았다. 실제 C2/셸/유출·전체 탐지 정확도·튜닝·새 PCAP→EVE→Indexer→화면·인증 상관·AI V2 native·Release는 별도다. 기존 FAIL/원문·정식10 PASS/4 BLOCKED를 유지한다.

## Phase Result

Phase:100104와 한국어 소비 경로의 근거 없는 실행·침해 확정 제거  
Status: PASS — 위 소스/기존 Manager 적용·합성 native4입력·로컬124회귀·실제 사전 조회만.

Completed: 중립 설명/no MITRE·조건/level 보존·wrapper 오해석 제거·소유 재시작1회.  
Runtime Values: Wazuh4.14.7/level13, daemon10/Agent001002 Active, 컨테이너 재생성/모델0.  
Tests:124 passed, native/config·보호 대조, 사전 GET200/retired POST403, 선택 lint 통과.  
Evidence: EV-WAZUH-013와 위 private 사본/영수증.  
Issues: 실제 C2/침해·전체 탐지/튜닝/E2E·AI 품질·Release 미인수.  
Changes:100104·한국어 dictionary/interpreter·좁은 회귀·문서. VMware/버전·수집·방화벽·권한 변경0.  
Git: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.  
Gate: 정식10 PASS/4 BLOCKED 유지. IMPLEMENTATION IN PROGRESS.  
Next Phase: 기존 개선 후보 검토 전달과 자산 영향·조사/개선의 남은 조건을 닫는다.
