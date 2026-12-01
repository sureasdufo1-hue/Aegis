# 다음 실행 계획 — 운영 인수에서 보안 인텔리전스 검증까지

> **현재 작업 진입점 — 2026-11-26:** [Core 완료·잔여](CORE_DELIVERY_EXECUTION_2026-11-26.md)를 보존하고, 다음 기능은 [보안 인텔리전스·AI for Security 전달 계획](SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26.md)의 카드2건→분석 전용 연결→조건 충족 후 실제 AI/환류로 진행한다. 신규 검증 도구 확장을 멈추고, suricatasc의 차단은 해당 서비스 변경에 한정한다. 아래 “최신/다음”은 각 시점의 이력이다. 승인 architecture·고정 버전·실측 PASS 기준은 그대로다.

> **최신 canonical source 반영 (2026-11-26):** [REPO028](../../evidence/EV-REPO-028/metadata.md)·[실행 기록](AUTH_CANONICAL_SOURCE_EXECUTION_2026-11-26.md)에서 저장소 auth를 검증 후보1161B/4d98로 반영하고85개 로컬 회귀를 확인했다. 과도한 인증/ATT&CK 선언을 제거하며 SID·매칭 조건을 유지했다. 저장소 전환 전1278B와 운영374B 사본은 별개다. 이번 배포/guest 접근은0이며 다음은 아래 실제 Root 통합·Ref/준비/복구다. canonical 반영을 운영 탐지·EVE/Wazuh 인수로 바꾸지 않는다.

> **최신 운영 준비 실측 (2026-11-26):** [HOST028](../../evidence/EV-HOST-028/metadata.md)·[HOST029](../../evidence/EV-HOST-029/metadata.md)·[HOST030](../../evidence/EV-HOST-030/metadata.md)에서 실제 ServiceIO/SC readonly·ABI, 소유 unit 두 normal stop/동일 연결 Ref·준비 전이, critical27·패키지·PSI·host 표본을 인수했다. [HOST031](../../evidence/EV-HOST-031/metadata.md)에서 새 ServiceIO02의 typed argv 관측을 실제 읽기로 확인했고 STATE 두 leaf 순수 제안/검증과 현재 ONLINE 원문 거부도 확인했다. 이전01–05는 실패 이력으로 유지하며 운영 Suricata 제어/auth 배포는0이다. 다음은 **실제 Root admission/core/operator·primary Ref·같은 born handle의 시작 준비/재조정 구현→fresh 양 role VALIDATION finalize·사본·자원→제한 적용/복구**다. Ref 없는 inactive 보존을 가정하거나 sleep2/15를 Suricata1/0 기준으로 전용하지 않는다. 실제 EVE/Wazuh·GUI·전체 gate와 원장9/5는 남아 있다.

> **최신 원문·C2 경계 (2026-11-26):** [HOST026](../../evidence/EV-HOST-026/metadata.md)의 읽기 전용 Sensor12경로·원문 사본과 [REPO027](../../evidence/EV-REPO-027/metadata.md)의 core/batch 확정 오판 수정·관련503개 로컬 합성 회귀를 인수했다. [Component 구현](AUTH_RULE_PROMOTION_COMPONENT_EXECUTION_2026-11-26.md)·[HOST027](../../evidence/EV-HOST-027/metadata.md)에서282fake와 실제 소유 chroot 파일 검사를 확인했다. 운영 배포·실제 사건 확정은 미인수다. 다음은 **실제 service backend readonly probe→소유 격리 unit의 lifecycle 의미→별도 Root admission/core 결속**이다. 영구 차단된 synthetic draft02를 실제 I/O로 실행하지 않으며, fresh 양 role VALIDATION 사본·기동/복구·원 EVE/Wazuh는 별도다. 아래 이전 “다음”은 그 시점의 이력이다.

> **최신 전체 규칙 인수 (2026-11-26):** [실행 기록](FULL_AUTH_CASE_EXECUTION_2026-11-26.md)·[SURI016](../../evidence/EV-SURI-016/metadata.md)의 같은run47–60에서14개 합성 offline native 작업·고정12조건·42명령/84스트림/28카운터/14EVE/643프레임·운영 보호/정리를 인수했다. 미정2행동·전체gate는BLOCKED다. [HTTP 문맥](../../evidence/EV-SURI-016/http-transaction-note.md)은 경보97번ACK와 요청94번을구분하고10레코드카빙을대조했다. 다음은 [단일 auth 승격 준비](AUTH_RULE_PROMOTION_PREPARATION_2026-11-26.md)의 **최신 source/복구 사본·실제 I/O transaction 구현/검사**다. 현재67fake검토용초안의입구는BLOCKED이며운영FD/syscall·서비스·Root원문검증backend는미구현이다. source/runtime·실제인증·Wazuh·GUI·원문저장/ADR018·AI·원장9/5는승격하지않는다.

> **최신 증거 소비 경계 (2026-11-26):** [실행 기록](EVIDENCE_TRUTH_BOUNDARY_EXECUTION_2026-11-26.md)·[REPO026](../../evidence/EV-REPO-026/metadata.md)의 로컬492회귀로 중립 volume 오판·가공 AI/가설·legacy 합성 E2E 승격을 차단했다. 이는 운영 배포나 실제 AI 인수가 아니다. [SURI013](../../evidence/EV-SURI-013/metadata.md)·[SURI014](../../evidence/EV-SURI-014/metadata.md)·[SURI015](../../evidence/EV-SURI-015/metadata.md)의 전체 규칙 시도는 각각 메모리 조건에서 중단됐고 실패를 보존했다. [HOST024](../../evidence/EV-HOST-024/metadata.md)의 관측과 [HOST025](../../evidence/EV-HOST-025/metadata.md)의 실제 저장 입력/stream processor 동등성 뒤 **새 source·14계획·run47–60을 고정하고 같은 전체 규칙14PCAP을 검사**한다. 한도·기대값은 유지하며 새 READY/GO·native·운영 인수는 아직 BLOCKED다. 실제 인증·GUI·원문 저장/ADR018·창/키/Redis/C2와 원장9/5는 그대로다.

> **최신 Suricata 후보 검사 (2026-11-26):** [실행 기록](AUTH_SURICATA_NATIVE_VALIDATION_2026-11-26.md)·[SURI012](../../evidence/EV-SURI-012/metadata.md)의 `AUTH_RULES_ONLY` 후보2규칙/사전 고정12개 합성 조건·출력 결속·운영 보호/정리를 한정 인수했다. 기대 미정2개는 BLOCKED다. [SURI011](../../evidence/EV-SURI-011/metadata.md)의 전체 후보 구성5파일/52,602 native-T는 별도 PASS지만 전체14사례는 시간 한도에 도달해 BLOCKED이며 [SURI010](../../evidence/EV-SURI-010/metadata.md)의 두 사전 중단도 보존한다. 다음은 측정된 비용으로 **전체 규칙 동일 PCAP을 별도 unit에 한 사례씩**, 이후 최신 사본/원복·가드를 갖춘 후보 canonical 반영·제한 배포·실제 EVE/Wazuh 대조다. 실제 실패 로그인·전체 상관·native GUI·원문 저장/ADR018·전체 gate와 원장9/5는 그대로다. 합성 입력을 live 증거로 표시하지 않는다.

> **최신 인증 후보 격리 검사 (2026-11-26):** [실행 기록](AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26.md)·[WAZUH009](../../evidence/EV-WAZUH-009/metadata.md)의 실제 고정 엔진 구성/DB 준비·11사례20개합성입력·정리·운영 보존은 한정 PASS다. [WAZUH008](../../evidence/EV-WAZUH-008/metadata.md)의 최초3개 BLOCKED/FAIL을 보존했다. **Suricata 후보의 native/PCAP, 사용자 제어 중인 Wazuh 인증서·로그인 후5문서 GUI, 최신 사본/원복을 갖춘 제한 배포**가 다음이다. 실제 인증 실패·19.2행동 매핑·원문 저장·전체 gate는 인수하지 않았다. helper의 fresh checkout 패키징/재현성도 별도다. 원장9/5·과거UTF8 FAIL·VMware/버전은 그대로다.

> **최신 인증 오판·GUI 준비 (2026-11-25):** [실행 기록](AUTH_CORRELATION_AND_GUI_EXECUTION_2026-11-25.md)·[REPO025](../../evidence/EV-REPO-025/metadata.md)의 Python 오판 제거와 전용31·소비자78 로컬 회귀·수정 전후3종을 인수했다. 운영 서비스는 미재시작·인증 상관과 미배포 volume 후보는 BLOCKED다. [SIEM004](../../evidence/EV-SIEM-004/metadata.md)는 실제 Dashboard CA/hostname/leaf 검증과 정확한5개 문서의 준비를 기록한다. 다음은 **사용자 직접 인증서/로그인 처리 후 native GUI5개 대조**, 독립 가능한 후보 native 검사 준비다. 전체900초/네 키/Redis·기존C2 확정 분기·과거UTF8 FAIL·전체 gate와 원장9/5는 이번 PASS로 승격하지 않는다.

> **최신 새 PCAP·사건 연결 (2026-11-25):** [실행 기록](FRESH_SNORT_CASE_EXECUTION_2026-11-25.md)·[SNORT010](../../evidence/EV-SNORT-010/metadata.md)에서 같은 새 실측2PCAP/20records의 고정 canonical Snort 정상0/9100010r5 SQL1·기타0·소유unit 정리/ONLINE15 보호를 확인했다. [ANALYSIS005](../../evidence/EV-ANALYSIS-005/metadata.md)·[UI004](../../evidence/EV-UI-004/metadata.md)는 source/facts를 매 읽기 재검증하는14단계 보존 사례·보고서와 한정 BENIGN 판정, 미검증 단계 라벨을 연결했다. 역사4사례/선택경보6이며 현재나 전체의 분모가 아니다. 다음은 **native Wazuh Dashboard의 같은 새 문서·이전 미확인 문서 GUI 대조**, 이후 잔여 인증/조사/튜닝이다. 과거 UTF8 FAIL·ADR018 미결정/ES·Trial·writer 미활성화·전체 gate BLOCKED·원장9/5를 유지한다. 아래 “다음”은 각 이전 관측 시점의 이력이다.

> **최신 새 웹 source 실측 (2026-11-25):** [실행 기록](FRESH_WEB_CHAIN_EXECUTION_2026-11-25.md)·[PCAP005](../../evidence/EV-PCAP-005/metadata.md)·[E2E006](../../evidence/EV-E2E-006/metadata.md)에서 실제 HEAD각1회·4PCAP·대상SID0/1·원 EVE와 같은 새 Wazuh 문서1건·ONLINE15 복원을 확인했다. [UI003](../../evidence/EV-UI-003/metadata.md)의 별도8866 화면은 검토된 source 한 건만 현재로 표시하며 미확인 집계·조사·전역 runtime PASS는 만들지 않는다. 이번 Manager full_log 한 건은 원 EVE본문과 byte 동일 PASS지만 과거 E2E005 UTF8 FAIL과 실제 전체 원문 저장·native Dashboard GUI·SIEM/E2E/Release BLOCKED는 유지한다. 다음은 **같은 새 PCAP의 고정 Snort 비교와 실제 사건 조사 연결**이다. 후보018은 미결정·ES/Trial/writer 미활성화, 원장9/5와 VMware/버전은 그대로다.

> **최신 current guard 복구 (2026-11-25):** [정합화 실행 기록](SENSOR_IDENTITY_RECONCILIATION_EXECUTION_2026-11-25.md)·[HOST023](../../evidence/EV-HOST-023/metadata.md)에서 실제 process/source/journal/IPC·복구 사본·후검사를 거쳐 정확한4개 측정값만 갱신하고 별도 G/S fullguard PASS를 확인했다. [REPO022](../../evidence/EV-REPO-022/metadata.md)는 로컬124개 범위다. 다음은 최신 guard 재확인→승인 VALIDATION→paired capture READY→Lab HEAD→원 EVE/같은 Wazuh 문서의 실측이다. 시작 요청자는 NOT VERIFIED로 유지하고 source/guard 인수를 새 탐지·ECS 저장·SIEM/E2E/Release로 승격하지 않는다. 아래 identity BLOCKED는 해소 전 이력이다. VMware/고정 버전·역사 원장9/5는 그대로다.

> **최신 source 결합 (2026-11-25):** [실행 기록](SOURCE_ADMISSION_EXECUTION_2026-11-25.md)·[REPO021](../../evidence/EV-REPO-021/metadata.md)·[ANALYSIS004](../../evidence/EV-ANALYSIS-004/metadata.md)의 구현/286회귀와 실제 보존 사건 결합은 한정 PASS다. 현재 source는 승격하지 않았다. 다음 선행 작업은 [TRB-020](../09-troubleshooting/TRB-020-SENSOR-SERVICE-IDENTITY-DRIFT.md)의 Sensor Suricata/systemd-networkd PID·시작시각4개 차이의 기동 원인·binary/config identity 확인이다. current guard를 복구·검증하기 전 새 capture/HEAD/VALIDATION은 BLOCKED다. 원문 UTF-8 FAIL·실제 ECS 저장·SIEM/E2E/Release·원장9/5는 유지하며 임의 rebase/버전·망 변경을 하지 않는다.

> **최신 현재 읽기 연동 (2026-11-25):** [Wazuh metadata 실행 기록](WAZUH_LIVE_METADATA_EXECUTION_2026-11-25.md)의 정확한2개 index·Sensor/Suricata 조건의 reader를 새8865 화면에 연결했다. 실제 FLS/DLS·관리/쓰기 거부·기존7계정 보존과 현재/과거/만료 표시만 인수했다. [WAZUH007](../../evidence/EV-WAZUH-007/metadata.md)·[UI002](../../evidence/EV-UI-002/metadata.md)를 따르며 전체SIEM/E2E/Release·현재 원천 실측 경보는 BLOCKED다. 다음은 source 원문·시각·PCAP의 exact commitment 인수와 새 실제 문서 조사 연결이다. 검토기한2026-11-26 09:00 KST/새 날짜 index는 자동 확장하지 않는다. 후보018은 미결정이며 일반 진행 지시로 ES/Trial을 활성화하지 않았다. 아래 준비·미연결 이력은 소급 수정하지 않는다.

> **최신 실제 readiness (2026-11-25):** [현재 대상·TLS·구 ES cold 복구·Data Stream 실행 기록](STORAGE_READINESS_EXECUTION_2026-11-25.md)과 [REPO020](../../evidence/EV-REPO-020/metadata.md)·[WAZUH006](../../evidence/EV-WAZUH-006/metadata.md)·[HOST021](../../evidence/EV-HOST-021/metadata.md)을 확보했다. 로컬416 PASS/2 SKIP과 실제 TLS·bytes 복구의 한정 범위만 인수했다. 새8.19.20은 고정 image/private입력/Compose 준비까지만이며 실제 ES/Trial/writer는 미활성화다. Basic에서는 필요한 FLS가 지원되지 않아 [후보018](../02-architecture/ADR-CANDIDATE-018-ELASTICSEARCH-ACTIVATION.md)의 A(명시30일 Trial·분리된 새 대상의 한정 실측)/B(ES 보류·현재 Wazuh metadata 읽기 우선)를 사용자에게 제시했다. 선택 후 최신 자원·identity·복구 gate부터 진행하며 source 누락값·권한 완화·새 PASS를 추정하지 않는다. 기존9/5와 전체 SIEM/E2E/Release BLOCKED는 유지한다.

> **최신 계획1~2 구현 (2026-11-25):** [승인 ADR-017 A안](../02-architecture/ADR-017-UNIFIED-EVENT-CONTRACT.md)과 [저장 계약 구현](STORE_CONTRACT_IMPLEMENTATION_2026-11-25.md)에서 공통 모델·strict mapping·원문 승인·최소권한/FLS 준비·장부·전체 문서 create/readback 연결을 추가했다. [REPO019](../../evidence/EV-REPO-019/metadata.md)는 최종 로컬370 PASS/2 SKIP이며 최초 시험 환경 오류를 보존한다. 다음은 실제 승인 목적지·저장소/복구·계정/RBAC/FLS·TLS·exact 원문 저장/재조회 인수다. 기존 Wazuh 경로를 교체하거나 새 backend/9200 재할당을 자동 적용하지 않는다. 그 결과를 바탕으로 현재 수집 연결·조사 흐름을 진행한다. 현재 지표 미확인, 전체 SIEM/E2E/Release BLOCKED, 원장9/5는 유지한다. 아래 구현 전·승인 전 항목은 역사로 읽는다.

> **최신 UI 우선 작업 (2026-11-25):** 사용자 후속 지시에 따라 [실측 전용 관제 콘솔](EVIDENCE_CONSOLE_IMPLEMENTATION_2026-11-25.md)을 새로 구현하고 묶음 완료 후 로컬55회귀·JS 구문·실제 desktop browser를 확인했다. [EV-UI-001](../../evidence/EV-UI-001/metadata.md)의 PASS는 이 범위뿐이다. 과거 선택 경보5건·사례3개와 현재 수집 미확인을 분리하며 합성 UI 연결을 제거했다. 다음 구현은 남은 전체 schema·최소권한·저장 매핑과 실제 수집 영수증/원문 저장 연결이다. 충돌은 승인 기준으로 정합화하고 미결정 사항을 임의 선택하지 않는다. 실제 저장·재조회와 Wazuh 새 문서 화면 인수 뒤에만 현재 지표를 활성화한다. 전체 SIEM/E2E/Release BLOCKED와 원장9개 최소조건 PASS/5개 BLOCKED는 유지한다. 아래 시간 결정 대기·이전 계획은 역사로 보존한다.

> **최신 진행 방식 — 구현 우선:** 사용자 요청에 따라 [실행 계획](IMPLEMENTATION_FIRST_PLAN_2026-11-25.md)의 원문 연결→조사·보고서→잔여 사례를 구현하고 새 시험은 묶음 준비 뒤 수행한다. [1차 기록](IMPLEMENTATION_FIRST_CHANGELOG_2026-11-25.md)에 이어 [관측 사건·입력·저장 코드](CORE_CASE_IMPLEMENTATION_2026-11-25.md)를 추가했다. 시각 충돌은 사용자 A안 승인/[ADR-016](../02-architecture/ADR-016-TIMESTAMP-AUTHORITY.md)으로 해소했고 변환·create-only 저장·재조회 코드를 연결했다. 운영 적용·전체 schema·최소권한·mapping/별칭·실제 저장 인수는 별도이며 새 PASS는 없다. 구성 적용 전 검사·가시성·복구 의존성은 유지한다. 아래 승인 전의 시간 결정 대기·과거 시험 계획은 역사와 후행 인수 조건으로 읽는다. 신규 AI 확장은 필수 Core P0/P1 인수 뒤다.

작성·갱신: 2026-11-25, Asia/Seoul. 최신 게스트·웹 실측은23:05–23:40 UTC(한국 시각11월25일08:05–08:40)이며, 별도의 로컬 NTFS 원문 보관은00:58:25–00:58:32 UTC(한국09:58)에 확인했다. 실제 Suricata 전환·두 HTTP 요청·원문/API 조회와 이전 합성·native-T 결과를 구분한다.

> **최신 기본 경로 배포:** [Snort 기본 경로 배포](SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md)·[SNORT009](../../evidence/EV-SNORT-009/metadata.md)에서 부재 상태/3파일 복구사본·독립 복원 파일 해시, canonical3 root0644 설치, 경로 override 없는 -T와 동일4PCAP의27flow/11경보 재검증·정리를 확인했다. 기존 private profile의 경보JSON4개와 전체 bytes도 같았다. 기본 구성 경로의 설치 미인수는 이 한정 범위에서 해소했으며 전체 protocol/catalogue·원문 저장·GUI/SIEM/E2E/Release와 물리DR 인수는 유지한다. 다음은 시각 권위·원문 저장 경계와 실제 GUI·조사/튜닝이다.

> **앞선 일반 구성·웹 결과:** [일반 Snort 구성과27flow](SNORT_GENERAL_WEB_EXECUTION_2026-11-25.md)는 [EV-SNORT-008](../../evidence/EV-SNORT-008/metadata.md)의 실제2/합성25·선택11경보 범위 PASS다. 기존22오류 구성 FAIL·CSV0666 보호 BLOCKED·기존 규칙20/27 FAIL을 보존했다. 수정 구성은 raw=false/builtin=true·659load이며 정상 token 오탐1→0, XSS/LFI 및 JNDI 위치별 탐지·분할/재전송을 검증했다. 기본 운영 경로의 전역 설치·타 프로토콜/전체 catalogue 인수는 별도다. 다음은 원문 저장 경계·시각 권위 결정과 실제 GUI·조사/튜닝이다. 전체 원문 UTF-8 FAIL과 정식 원장9개 최소조건 PASS/5개 BLOCKED는 유지한다.

> **앞선 후속 결과:** [Snort ID 매핑](SNORT_RULE_ID_MAPPING_EXECUTION_2026-11-25.md)의232개 로컬 회귀와 [실측 웹 PCAP 대조](SNORT_ACTUAL_WEB_PCAP_EXECUTION_2026-11-25.md)를 확인했다. 기존 r3는 기대SQL1에 실제0으로 FAIL이며, 별도 raw=false HTTP URI r4는 같은 Sensor 원본2개/20record에서 정상0/SQL1 PASS다. r4는 저장소 SQL 한 줄만 반영했고 다른9개 규칙은 같다. pkt_num5·헤더 일부75B를 원본 전체 프레임으로 오인하지 않는다. 다음은 일반 Snort 구성·나머지 웹/정상 사례와 원문 저장 경계, GUI·조사/튜닝이다. 정식 원장9개 최소조건 PASS/5개 BLOCKED와 기존 원문 UTF-8 FAIL은 유지한다.

> **앞선 웹 결과:** [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)에서 정상 stop/start·새 PID25207·52,601룰·상태2값 정합, 실제 HEAD2회와 원본4PCAP, 정상 대상 SID0/SQL 표식1, 같은 Manager 사건·두 API의 같은 문서1건을 확인했다. EVE 경보의 첨부는 ACK이고 요청은 별도 TCP stream으로 입증했다. Manager full_log의 flow ID 표현이 바뀌어 **원본 UTF-8 일치 FAIL**이며 [DESIGN-ISSUE-005](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 event.original 실제 인수는 BLOCKED다. 다음은 원문 수집·매핑 경계와 추가 웹 사례, 실제 GUI·조사·튜닝이다. ONLINE13/finalized/unarmed·네 VM HTTPS와 소유 relay 정리는 확인했다. 승인 VMware 구조·고정 버전과 정식 원장9개 최소조건 PASS/5개 BLOCKED를 유지한다.

> **후속 코드 차수:** [기존 EVE/Snort reader 원문 보존](RAW_EVENT_PRESERVATION_EXECUTION_2026-11-25.md)과 [최종 소스59개 회귀](../../evidence/EV-REPO-015/metadata.md)는 로컬 범위 PASS다. [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md)의 사용자 A안 승인으로 raw_event_ref는 해시 keyword, 위치는 기존 manifest로 확정했다. [A안의 실제 파일 보관·resolver](RAW_EVENT_ARCHIVE_EXECUTION_2026-11-25.md)는 [EV-REPO-016](../../evidence/EV-REPO-016/metadata.md)의 전용43회귀와 역사2원문/3보관관측/6,037B의 NTFS roundtrip 범위 PASS다. 최초20FAIL·실측 준비01/02BLOCKED와 보관 폴더를 보존하며, 이를 실제 ECS 저장/재조회 인수로 확대하지 않는다. 기존 원문 UTF-8 FAIL·5parser 미구현은 유지한다. 후속 [source timestamp·필수 IP 수정](STRICT_SOURCE_COORDINATES_EXECUTION_2026-11-25.md)은 [전용80개/소비자60개](../../evidence/EV-REPO-017/metadata.md) 로컬 회귀 PASS이며, 전체 ECS 저장·시간 의미의 인수는 아니다.

**이전 offline01 관측:** 첫 launch의 [공유 `/run` 부모 시간값 차이](../09-troubleshooting/TRB-017-OFFLINE-ANCESTOR-ANCHOR.md)는 BLOCKED 이력으로 보존했다. 비교 교정·새 preflight 뒤 실제 별도 mount namespace에서 운영7경로 읽기 전용/RUN 쓰기를 확인했다. Suricata native-T와 PCAP 읽기는 exit0, 부모 프로세스의 원문 대조는17사례·선택 경보9건 PASS다. 이어 Snort native-T가9개 parser 오류로 exit1이어서 **전체 offline01은 FAIL**이며 그 실행의 Snort PCAP 읽기는 미실행이다. 실제 정리 후 운영 소켓·PID·캐시457항목/129,153,512B·source·서비스 identity·ONLINE generation11의 관측 동등성과 소유 unit not-found를 확인했다. [과거 캐시 영향 미확인](../09-troubleshooting/TRB-016-SURICATA-NATIVE-CACHE-ISOLATION.md)을 소급 해소하지 않는다. [PCAP 요청 검증 수정](../../evidence/EV-REPO-013/metadata.md)의 직접 handler까지와 후속 EV-REPO-014의 실제 HTTP 인수를 구분한다.

**그 뒤의 실제 결과:** [문법 교정 후 Snort 시험](../../evidence/EV-SNORT-005/metadata.md)은 전체10개 로드·PCAP170개/HTTP17개 처리에 성공했지만 기대6경보가0이어서 FAIL이다. 규칙·데이터·기대값을 유지한 채 새 private Lua의 `search_engine.detect_raw_tcp=true` 하나를 추가한 [후속 진단](../../evidence/EV-SNORT-006/metadata.md)은17사례·6경보 PASS다. 입력/운영/설치본/한도 전후와 별도의20:30 정리 후 source/full guard/소켓·PID·캐시 동등성을 확인했고 소유 unit은 not-found다. 앞선 FAIL은 그대로다. 별도의 [실제 in-process HTTP 검증](../../evidence/EV-REPO-014/metadata.md)도 원본6개·동일23query/파생14개/no-match9개와 잘못된 요청 거부까지 PASS다. 최초/R03의 가드 BLOCKED 이력과 실제 TLS·인증·UI·SIEM 전체 미인수는 유지한다.

프로젝트 상태: **IMPLEMENTATION IN PROGRESS**. 이 문서는 다음 작업의 순서·산출물·종료 조건을 정리한다. 실행하지 않은 작업이나 전체 게이트를 PASS로 판정하지 않는다.

## 유지할 기준

[AGENTS.md](../../AGENTS.md), [구현 기준선](10_IMPLEMENTATION_PLAN.md), [LLD](../03-design/08_LOW_LEVEL_DESIGN.md), [HLD](../02-architecture/07_HIGH_LEVEL_DESIGN.md), [요구사항](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md)와 승인 [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)·[ADR-014](../02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)를 따른다.

- 기존 VMware 네 역할·세 zone·고정 주소·gateway 경계·Default Deny·무L3 passive sensor를 유지한다.
- Suricata8.0.6/AF_PACKET, Snort3.12.2.0/libDAQ3.0.27/offline, Wazuh4.14.7, ATT&CK19.2를 유지한다.
- 패킷 가시성→IDS→EVE→동일 SIEM 이벤트의 의존성을 유지한다. 판정은 PASS/FAIL/BLOCKED와 적용 범위를 함께 기록한다.
- [AI·인텔리전스 재계획](AI_SECURITY_INTELLIGENCE_REPLAN_2026-11-23.md)은 현재 파일 상태가 DRAFT다. 사용자가 요청한 방향을 반영하되 제안 수치·기술 선택을 승인된 기준선으로 승격하지 않는다. 상위 문서의 미해결 충돌은 해당 작업을 BLOCKED로 두고 DESIGN-ISSUE/필요한 ADR로 해결한다.

## 출발점: 확보한 결과와 남은 인수

아래 표는 각 증거의 관측 시각·한정 범위를 구분한다. EV-E2E-005의 새 실측은 이전 stage/native-T 또는 합성 결과를 소급 변경하지 않는다.

| 작업 | 확보한 범위 | 아직 남은 범위 |
|---|---|---|
| 복구·저장소 | [전체 cold 사본](../../evidence/EV-HOST-016/metadata.md), [선택 파일 복원](../../evidence/EV-HOST-017/metadata.md), [Manager 한정 native 복원](../../evidence/EV-HOST-018/metadata.md) | 다음 변경 직전 작업별 여유 공간 재측정, 같은 물리 디스크인 C:/I: 외 독립 복구 매체 확보 |
| Host·관리 경로 | [EV-HOST-019](../../evidence/EV-HOST-019/metadata.md)의 Windows/VMware/WSL2/local Docker·기존4VM·관리 IP/route·실제 listener 관측 | 새 대형 작업의 RAM·디스크 보장은 별도. 최초 Docker 조회 timeout 이력 보존 |
| 1515 CA·Agent | [EV-WAZUH-005](../../evidence/EV-WAZUH-005/metadata.md)의 두 Agent CA·loaded config·신뢰 음성 시험·기존 key 보존, Sensor 새 reboot 후 자동 시작 | 새 등록·재등록 및 Victim CA 적용 후 추가 재부팅은 미수행 |
| 재부팅 후 탐지·PCAP | [EV-SURI-004](../../evidence/EV-SURI-004/metadata.md)의 SYN2→선택 EVE0, SYN3→1, ICMP3→진단3과 대기 조건; [EV-PCAP-004](../../evidence/EV-PCAP-004/metadata.md)의 원본6개·32record·SHA | 새 웹·인증의 TCP stream·패킷/호스트 사건 연결과 별도 증거 |
| Snort 교차 검증 | [SNORT008](../../evidence/EV-SNORT-008/metadata.md)의 일반27flow·[SNORT009](../../evidence/EV-SNORT-009/metadata.md)의 복구사본/기본3파일·canonical -T659/같은27flow11·이전JSON bytes동일 | 타 프로토콜·전체 catalogue/동등성·실제 운영 원복/독립DR은 미인수; 과거 FAIL 보존 |
| SIEM | [EV-SIEM-003](../../evidence/EV-SIEM-003/metadata.md)의 기존4사건과 [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)의 실제 SQL 표식1건을 Manager→Indexer→Dashboard 검색 API로 추적했다. 새100102/level10/T1190은 저장 분류다. 두 API의 full_log는 실제 Manager 문자열과 같다 | 새 원문 EVE와 Manager의 UTF-8 동일성은 FAIL. Decimal의 같은 정수·같은 사건 식별을 원문보존·event.original 준수로 대체하지 않는다. 기존4+새1문서의 실제 GUI와 조사·판정은 미인수 |
| 종료 운영 상태 | [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)의 ONLINE generation13/finalized/unarmed, 네 VM source-bound HTTPS200/TLS0, G/S fresh full guard, 소유 rollback unit not-found·미실행과 relay PID33860/loopback22125·22126 부재를 확인했다. [EV-E2E-004](../../evidence/EV-E2E-004/metadata.md)의 이전ONLINE11은 이력으로 보존 | 다음 변경 전에 해당 조건을 새로 확인한다. 기존 연결 강제차단·독립 재해복구·전체 firewall 회귀를 이번 복원 관측으로 대체하지 않는다 |
| 웹·인증 사전 관측 | [EV-HOST-020](../../evidence/EV-HOST-020/metadata.md) 이후 Victim 정적 index27B·cwd/WorkingDirectory와 선택 NSS/PAM·ban·SSHD 검사를 확보했다. [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)에서 실제 정상/SQL 표식 HEAD200·본문0·PCAP/EVE를 확인했다. 이전 Manager AR 분석 목록0·Agent AR disabled=no 관측은 그대로다 | 실제 SSH 연결·인증 시험은 미수행이다. AR 수신 활성·목록0을 잠금 안전성으로 해석하지 않는다. one_failure_safe=NOT VERIFIED이며 실패 시험은 해당 판정 전 BLOCKED |
| 이전 stage·native-T와 후속 전환 | [EV-SURI-009](../../evidence/EV-SURI-009/metadata.md)의 새2파일 O_EXCL·private 사본·5file/52,601/실패0/생략0 native-V/T를 보존했다. 후속 [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)에서 YAML rule-files2경로 추가·stop/start각1회·새PID25207/UID110·상태2값과 source/guard를 확인했다 | 개별 새 SID 실측은 SQL9010001r3 한 건과 정상0에 한정한다. 전체7web/auth의 live 탐지·재부팅 재현성은 별도다. 이전 raw mountinfo SHA 차이 원인 NOT VERIFIED도 유지 |
| 신규 규칙의 native 구성 검사 이력 | [첫 후보 FAIL](../../evidence/EV-SURI-005/metadata.md)과 [수정 선택 후보 PASS](../../evidence/EV-SURI-006/metadata.md)를 보존했다. [RUN03 전체7web+auth1 PASS](../../evidence/EV-SURI-007/metadata.md): native-V/T exit0/0,5파일·52,601로드·실패0·생략0, 기존 source/서비스·ONLINE gen11 full guard 동일성과 소유 unit 정리·정리 후 재조회 확인 | [TRB-016](../09-troubleshooting/TRB-016-SURICATA-NATIVE-CACHE-ISOLATION.md): 그 후보의 공유 캐시 경로 격리는 FAIL, 실제 과거 캐시 영향은 NOT VERIFIED다. 후속 교정 결과는 다음 행의 새 실행에 한정한다. 경고2종과 별도52,606 signatures processed를 보존하고 서로 다른 수치를 혼동하지 않음 |
| 교정된 격리 프로필과 합성 웹 동작 | [EV-SURI-008](../../evidence/EV-SURI-008/metadata.md): 실제 운영7경로 RO·private RUN RW·별도 namespace, 전체5파일·52,601/실패0/생략0, native-T/readback exit0. 동결 SYNTHETIC PCAP170frame의17사례에서 HTTP17·선택 경보9건과 기대 SID/rev/flow/패킷을 부모 분석·독립 분석으로 대조 | 데이터는 합성이며 엔진 실행만 실제다. 타 SID 경보9건은 미평가다. Snort-T exit1 때문에 전체 job은 FAIL, guest의 최종 behavior 분기는 미실행이며 종료 후 입력 해시는 미수집이다. 새 규칙의 실제 Victim 탐지·배포·전체 catalogue 인수를 의미하지 않음 |
| Snort 문법 교정과 단일 변수 진단 | 두 SID만 rev3, 나머지8개 row byte·전체10개 유지. [EV-SNORT-005](../../evidence/EV-SNORT-005/metadata.md)의 native-T10/readback170·HTTP17 성공이나 경보0 FAIL을 보존했다. [EV-SNORT-006](../../evidence/EV-SNORT-006/metadata.md)의 raw 검색 설정 하나를 명시한 실제 재검증에서는 같은 동결17사례/기대6경보가 일치하며 입력·운영·한도 전후와 소유 작업 정리를 확인 | 분할/재전송/본문·전체10개 규칙의 탐지·일반 엔진 동등성·canonical 프로필 승격은 미인수다. 실제 경보 service는6개 모두 unknown 그대로다. ICMP threshold24/25/26·시간창 재설정은 별도 시험 대상. 기본 false는 고정 소스의 추론이며 omitted 설정을 새 runtime dump로 꾸미지 않음 |
| PCAP 요청·카빙 처리 | [EV-REPO-013](../../evidence/EV-REPO-013/metadata.md)의 요청 검증 수정과108개 로컬 회귀/보존 실측 원본 대조 후, [EV-REPO-014](../../evidence/EV-REPO-014/metadata.md)에서 실제 in-process HTTP 원본6개 다운로드·동일23query의14개 파생 바이트/9개 no-match·422/400 거부·별칭 양성/음성을 확인했다. 모델 호출0, 검증된 내부 pair 정리와 원본/제품 source 전후 SHA 일치 | 새 capture·시간 구간 카빙 기능·전체 PCAPNG·배포된 TLS/인증/UI·실제 SIEM·모델 인수는 아니다. 원래 capture 시각/RUNTIME 원본 출처와 현재 오프라인 API 처리 시각을 구분하며 최초/R03의 audit BLOCKED를 보존.53요청은 검토한 runner의 산술이며 server access-log counter가 아님 |
| AI 선행 코드 | [출처 보존 EV-REPO-008](../../evidence/EV-REPO-008/metadata.md), [SIEM 도구 EV-REPO-009](../../evidence/EV-REPO-009/metadata.md), [RAG 원본 byte SHA EV-REPO-010](../../evidence/EV-REPO-010/metadata.md), [기본 Mock·명시 provider/model 보정 EV-REPO-012](../../evidence/EV-REPO-012/metadata.md)의 로컬 회귀 | 실제 최소권한 SIEM 조회·모델·지식 승인/유효기간/ACL·AI runtime 인수. EV-REPO-012의23개 합성 회귀도 실제 모델·서버·추론 증거로 승격하지 않음 |
| 문서·전체 게이트 | [정식 원장](../../evidence/runtime-gates.json)의9개 최소조건 PASS/46공개artifact와5개 BLOCKED. [EV-REPO-011](../../evidence/EV-REPO-011/metadata.md)로 근거·공개 remap·역사 COMPLETE 정정을 연결 | 새4GUI·웹/인증 coverage·조사/튜닝/commit·소스 충돌·실제 AI·최종 인수 |

이전 Sensor 자동 시작 FAIL과 부팅55초 시점 readiness BLOCKED를 보존한다. 이후 성공으로 그 원문을 덮어쓰지 않는다. 기존 단일 정찰 조사는 이미 있으므로 이를 바탕으로 커버리지를 확장한다.

## 실행 순서

| 순서·우선순위 | 수행할 작업 | 검토할 산출물 | 종료 조건 |
|---|---|---|---|
| 1. 확보한 한정 검증과 프로필 범위 고정 — P0 | EV-SURI-008과EV-SNORT-005/006의 전체/부분 결과·raw/HTTP 버퍼 차이·입력 출처를 참조한다. 동일17사례의 검사와 PCAP HTTP 인수는 반복하지 않는다. 대응하지 않는3종과 미시험 조건을 공개하고 필요한 범위 확장만 별도 시험한다. | native 원문·같은 PCAP 비교표·6개 경보/패킷 join·범위 설명 | 현재17사례의 secondary 비교만 PASS. 분할·같은 SEQ 재전송·본문 SQL3사례는 해당 일반화를 주장할 때 추가하며, 현 한정 PASS를 전체 catalogue 또는 일반 탐지 성능으로 확대하지 않음 |
| 2. 실제 배포·원문 정합 — P0 | 승인 YAML 두 rule path와 정상 수명주기·측정 정합은 완료했다. 다음은 DESIGN-ISSUE-005의 최초 원시 문자열→실제 event.original 수집·매핑·저장·재조회 경계를 확인한다. | 보존 EVE/Manager 원문·각 SHA·정확 숫자 표현 차이, source/offset/PCAP 참조, 실제 매핑·회귀 근거 | Manager의 같은 사건 식별 PASS와 원문 UTF-8 FAIL을 분리한다. 원문 요건을 JSON 재직렬화나 hash-only 대안으로 완화하지 않는다. 설정 변경이 필요하면 검토·검증·원복을 먼저 구체화한다 |
| 3. 같은 PCAP Snort·남은 제한 검증·GUI — P0/P1 | 실제 HEAD2회의 전체PCAP·EVE·같은SIEM 문서를 보존했다. 이 PCAP으로 고정 Snort의 승인 HTTP 프로필을 검증하고, 안전 조건이 충족된 SSH 연결/인증과 새5문서의 실제 GUI를 별도 수행한다. | 같은 실측 PCAP·native 결과·정확 SID/rev·scope, 호스트 원문·동일 index/doc ID·화면 | 합성 raw 검색 단일변수 진단을 일반 HTTP 성능으로 승격하지 않는다. SSH 연결수를 인증 실패로 세지 않는다. Phase20→21 및 다른 선행 gate는 유지하며 공식 캠페인으로 확대하지 않는다 |
| 4. SOC 조사·튜닝·재시험 — P0/P1 | 정찰·웹·인증 조사서3종을 실제 증거로 연결한다. 관측 행동에만 ATT&CK를 매핑하고 판정·근거·반증·대응을 기록한다. 관측된 오탐의 원인을 수정하고 정상/양성을 다시 비교한다. | 사건별 PCAP/EVE/룰/호스트 로그/SIEM 링크, 조사·판정, 전후 표·rev 변경·재시험·목적별 commit | 패턴 시도와 SQL 실행/침해 성공을 구분. 정상 오분류 감소와 필요한 탐지 유지를 함께 확인. FP0이면 개선 수치를 만들지 않음. 필요한 GUI/선행 gate와 실제 commit이 충족되기 전 전체 ANALYSIS/TUNE/E2E 인수 보류 |
| 5. 보안 인텔리전스·AI 안전경계와 실제 평가 — Core 선행조건 후 | 공통 trace와 원본 참조, 사실/가설/미확인, 지식 승인/hash/유효기간/ACL을 연결한다. 최소권한 SIEM·입출력 DLP·도구 인가/예산·서버 측 사용자/승인·replay 방어를 검증한다. ELK/Wazuh 적용 범위와 모델/runtime 권위 충돌을 먼저 해소하고 고정 모델로 AI for Security·Security for AI를 평가한다. | 좁은 결정안·필요한 DESIGN-ISSUE/ADR, intelligence record, 버전 manifest, 정상/거부 시험, 독립 정답·개발/평가/보류셋 및 양성/음성 분모 | 미검토 지식·미승인 도구/승인 우회·통제 실패 시 모델 호출이 차단됨. 실제3사건의 인용·반증·대응 품질과 간접 주입/시험 secret·PII/오염·만료/호출량 제한을 함께 보고. stub·합성 시험을 실제 추론으로 인정하지 않음 |
| 6. 최종 E2E·운영 복구·포트폴리오 — P1 | 검토된 지식/룰 환류를 재시험하고 고정 보류셋·AI 장애 중 Core 생존성·롤백·재현 시연을 확인한다. 모든 필수 gate·증거 해시·문서·secret·변경 이력을 점검한다. | 전체 gate 표, 평가/조사/튜닝 보고서, ONLINE 복원·관리 경계·서비스/타이머·소유 자원 정리, 런북·재현 시연 | 모든 필수 조건이 실제 증거로 PASS일 때만 IMPLEMENTATION COMPLETE. 부족한 gate는 FAIL/BLOCKED로 유지하고 단일 사례나 단위 시험으로 대체하지 않음 |

**실행 경계:** AGENTS의 Phase11(탐지)·14(offline)·19(연동) 검증은 Phase20(화면)·21(공식 공격 시나리오)보다 앞선다. 따라서 실제 안전·구성·가시성·원복 조건을 충족한 제한 정상/무해 표식·연동 회귀는 GUI 대기와 병행할 수 있다. Phase20→21 순서, 새 문서의 GUI 수락과 전체 SIEM/조사/튜닝/E2E gate는 그대로 유지한다. 제한 회귀를 공식 공격 캠페인이나 전체 인수로 확대하지 않는다.

원본 대조·Victim 안전 조건·복구 예산 검토와5단계의 소스 계약/합성 단위 검증은 독립적으로 병행한다. 배포·서비스 재시작·PCAP 실측·모드 전환은 순서대로 한 실행 주체가 수행한다. ELK/Wazuh 저장소·포트 적용 범위와 모델/runtime 선택 권위는 좁은 결정 대상으로 다루며, 실제 비신뢰 자료의 모델 처리와 AI 평가는 해당 안전경계·버전·자원 인수 뒤에 수행한다.

### 다음 한 차수의 실행 단위

| 순서 | 작업과 적용 범위 | 통과 조건 / 중단 조건 |
|---|---|---|
| A | 완료한 원본/자원·영수증 검토와 private 원복 사본을 보존한다. builder 출력 접두사는 R02에서 한 곳만 소문자로 교정했다. 다음 유지보수 변경 직전에는 자원·source·VM identity를 새로 확인한다. | 보존 source·단일 실행·종료 수집 경계가 유지돼야 한다. 사전 준비의 로컬 모의 PASS를 실제 native 결과로 대체하지 않는다. 이미 완료한 합성17사례와 HTTP 카빙 시험은 반복하지 않는다. |
| B | PASS — EV-SURI-009의 실제2파일 stage와 원복 사본은 완료한 이력이다. 이후 EV-E2E-005에서 운영 YAML에 두 경로를 반영했다. | 이전 O_EXCL 영수증과 source를 보존한다. 같은 stage를 재실행하거나 기존 파일·RUN을 덮어쓰지 않는다. |
| C | PASS — 고정 Suricata8.0.6의 새 private 격리 native-V/T를 수행했다. 실제 운영7경로 RO/RUN RW·한도·단일 GO·terminal 수집과 정리 후 운영 상태를 확인했다. | 실제5file/52,601로드·실패0·생략0, native2개 exit0이다. 이 PASS는 구성 검사에 한정한다. raw mountinfo SHA 차이의 원인은 NOT VERIFIED다. 현재 source가 유지되면 같은 구성 검사를 반복하지 않는다. |
| D | PASS — finalized/unarmed VALIDATION12에서 정상stop/start각1회, 실제 새 PID/start·UID110·ens38/52,601와 config-only manifest·상태2값·full guard를 확인했다. 원문14개382,748B도 독립 대조했다. | 측정·로드·실제 웹 한 SID에 한정한다. 전체 개별 규칙 인수·기존 canary의 새 재송출·추가 reboot 재현성까지 일반화하지 않는다. |
| E | PASS — 정상/SQL 표식 HEAD각1회, 양쪽 원본PCAP·HTTP stream·정상 대상EVE0/SQL1과 같은사건의 한정Wazuh 문서 관측을 확보했다. | 전체SIEM·원문불변·GUI·auth·튜닝은 별도다. UTF-8FAIL은 보존한다. 인증 실패는 안전 판정 전 BLOCKED이며 재송출로 결과를 바꾸지 않는다. |

다음은 일반 Snort 구성·추가 웹 사례, 원문보존 매핑 정합, 실제 GUI·조사·튜닝이다. 기존 Wazuh 조회는 제한된 연동 회귀이며 원문보존과 전체 선행 gate를 통과한 공식 Phase21 캠페인으로 확대하지 않는다. GUI 인증은 실제 사용자 로그인 후 확인하고 자동 로그인으로 대체하지 않는다.

AI 요청 경로의 inline guardrail은 공식 구현계획41–42절·LLD44절의 승인 기능이며 passive network IDS를 inline IPS로 바꾸는 행위와 다르다. native Python·DLP·인가·RAG 승인/ACL·기존 Wazuh 읽기 전용 adapter의 독립 구현을 이 용어 때문에 중단하지 않는다. 제품 Elasticsearch8.19.20과 ECS8.11 schema도 구분한다. 현재 [Ollama client drift](../09-troubleshooting/VERSION-DRIFT-005-OLLAMA-CLIENT-MODEL-AUTHORITY.md) 관측은 모델·서버·추론 인수가 아니며, 별도 ELK/data-stream·전체 RAG·AI 평가 요구를 작은 실험으로 대체하지 않는다.

### AI 연동 전 우선 점검할 기존 코드

- [KnowledgeStore](../../analyzer/ai/rag/knowledge_store.py)의 전체 원본 byte SHA는 수정됐고 로컬26시험이 통과했다. 지정 Markdown의 자동 편입에는 검토자·승인 hash·유효기간·접근권한 manifest가 아직 없으므로 이를 먼저 연결한다. 기존 문서를 소급 승인하거나 미정 유효기간을 임의로 정하지 않는다.
- [SiemQueryTool](../../analyzer/ai/tools/siem_tool.py)의 HTTPS localhost·CA/leaf 검증·정확한 문서 ID/원래 시각·누락 필드 보존은 수정됐고 합성 응답 기반114시험이 통과했다. 다음은 실제 읽기 전용 계정의 권한·현재 인증서 pin·실제 응답 schema·동일 문서 조회 인수다. 일반 admin 계정을 상시 AI 도구에 재사용하지 않는다.
- [Orchestrator](../../analyzer/ai/orchestrator.py)는 사건 source IP로 TI 도구를 자동 호출하며, 현재 도구는 로컬 ThreatIntelEngine을 사용한다. 외부 전송이 발생했다고 주장하지 않는다. 외부 어댑터 연동 전 Lab 사설 IP·민감 원문이 전송되지 않도록 indicator·도구 인가·호출 예산을 점검한다. 조회 불가/미수행을 정상·악성 판정으로 바꾸지 않는다.

코드 수정의 로컬 회귀와 실제 AI 연결 인수를 구분한다. 원본·지식 출처가 검증돼도 AI 판단의 정확성·신뢰·권한을 자동으로 인정하지 않는다. Dashboard 브라우저 확인과 조사·판정·사건보고서 인수 역시 검색 API 성공과 별도다.

### 바로 다음 실행 단위

1. **검증한 source 시각·필수 IP·Snort ID 매핑을 보존하고 저장 경계를 검토한다.** [REPO017](../../evidence/EV-REPO-017/metadata.md)의 시각/IP140개와 [REPO018](../../evidence/EV-REPO-018/metadata.md)의 ID92+관련140=232개는 각 실행 범위로 구분한다. 남은 protocol/모델 기본값과 실제 ECS writer·저장/재조회를 검토한다. [DESIGN-ISSUE-007](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)의 시간 권위는 결정 전 BLOCKED이며, 원문 UTF-8 FAIL과 승인 ADR-015의 hash keyword 결정을 혼동하지 않는다.
2. **배포된 기본 경로와27flow 회귀를 보존한다.** [기본 경로 배포](SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md)에서 canonical config/defaults/rules3개와 고정 binary/DAQ를 사용한 override 없는 -T659·same4PCAP/278record·27flow/11경보를 확인했다. source/reference/private경로 시험과 실제 기본 경로 재검증을 구분하고, 원본/복구 사본·부재 원복 절차·정상 token0 및 고정 버전을 유지한다. 타 프로토콜·전체 catalogue·장기 성능·전체 의미 동등성은 미인수이며 필요 범위만 별도로 검증한다.
3. **실제 GUI와 동일 문서를 연결한다.** 기존4건과 새SQL1건의 API 문서·시각·필드를 실제 화면과 대조한다. API 성공을 새 브라우저 렌더링으로 보고하지 않는다. Phase20·21 순서와 원문/전체SIEM gate는 유지한다.
4. **인증 안전 조건을 충족한 범위만 실행한다.** 이미 확보한 Victim NSS/PAM·선택 잠금/ban·Manager AR 관측을 전부 다시 수집하지 않는다. 관련 변경이 있으면 그 조건만 새로 확인한다. SSH 연결1/5를 인증 실패로 해석하지 않고, 실패1/성공1은 사전 기대값·잠금 안전성·관리 세션 구분이 충족될 때만 진행한다.
5. **실제 조사·판정·튜닝으로 이어간다.** 정찰·웹·인증 원문과 PCAP·규칙·같은 SIEM 사건을 연결한다. 무해한 SQL 표식과 저장 T1190을 실제 침해 성공으로 해석하지 않는다. 관측한 정상/양성에서 오분류 원인·rev·재시험을 측정하며 해당 분모·전체경보0을 만들지 않는다.
6. **복구와 보안 인텔리전스의 남은 인수를 유지한다.** 독립 복구 매체·자원, 최소권한 SIEM·RAG 승인/hash/유효기간/ACL·DLP·도구 인가·실제 고정 모델 평가와 Core 생존성을 승인 계획대로 진행한다. 허니팟·Gingerbread는 P0/P1 뒤 후속 계획으로 유지한다.

완료한 stage/native-T·라이프사이클·두 HTTP 송출·PCAP/원문/API 조회는 새로운 변경·실패 원인이 없으면 반복하지 않는다. 후속 작업은 이 실제 원본을 사용하며, 필요하지 않은 네트워크 변경이나 무조건 재시작을 하지 않는다.

**완료한 독립 HTTP 검증:** [EV-REPO-014](../../evidence/EV-REPO-014/metadata.md)는 실제 in-process 원본6개 다운로드·동일23query/파생14/no-match9·422/400 거부·별칭 양성/음성을 대조했다. 제품 소스·6개 보존 원본의 SHA는 전후 일치했고 모델 호출0, 검증된 내부 pair는 닫혔다. 전체 TLS/인증/UI·실제 SIEM·PCAPNG·시간 구간 카빙·모델 인수는 별도다. 변경되지 않은 이 계층의 재시험을 반복하지 않는다.

**이전 실패 보존:** 최초 ASGI audit BLOCKED와20:05 UTC R03의 `RETURNED_PAIR_IDENTITY_DIFFERS`/HTTP0·모델0·pair 검증0을 보존한다. R03에는 accepted 생성 callback이 기록되지 않았고 그 이벤트를 필수로 가정한 계약이 실제 stdlib 반환 경로와 맞지 않았다. 이후 R04는 고정 accept 호출의 실제 객체/FD·양 peer를 검증해 소유 등록·정리하도록 교정했다. 일반 localhost 허용이나 audit 제거는 없으며 Python audit를 OS/ctypes sandbox로 부르지 않는다. R03 원본 SHA `b14c97b2255ec8303fc4a6bc6d3256a4b295bcf597c4d9094da63ceb2698a1fd`와 R04 원본 SHA `1623c9bbd8fd14c71ea92778674f815b368b27c35093e2fb9192ba056390e1b8`을 구분한다.

주소·방화벽·가시성·자원·native 검사·원복의 선행조건이 실패하면 종속 배포/트래픽을 중단하고 해당 계층의 단일 원인 수정과 재시험을 먼저 한다. 기대값을 실제 결과에 맞춰 사후 변경하지 않는다.

## 저장소와 복구 제약

[저장소 운영 지침](WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)의 full-restore 작업 C:29GiB 입장 조건을 유지한다. [EV-HOST-019](../../evidence/EV-HOST-019/metadata.md)의 용량·RAM은 그 수집 시점 표본이며 다음 작업 전에 재측정한다. 전체 복원 기준을 모든 소규모 작업의 일괄 실패 조건으로 사용하지 않는다.

- 다음 변경 직전에 C:/I: 여유·Docker VHD 크기·VM 디스크 성장과 작업별 최대 추가량을 다시 측정한다. 기존 guard를 낮춰 새 전체 백업/복원 작업을 통과시키지 않는다.
- 검증된 기존 사본을 유지하며 원본 로그 전체나 VM 디스크를 반복 복사하지 않는다. 필요한 작은 증거와 선택 설정 사본의 용량을 별도로 제한한다.
- C:/I:는 같은 물리 디스크다. 독립 복구를 위해 별도 물리 디스크에 검증된 cold 사본·manifest·복원 절차를 확보하는 방안을 구체화한다. 필요 용량은 최신 원본 크기+복원 작업 공간+VM/VHD 성장 여유로 계산한다.
- 정리 후보는 소유자·절대 경로·크기·참조 여부·보존 사본을 먼저 목록화한다. 복구 사본·VM·snapshot을 임의 삭제하는 정리를 계획에 포함하지 않는다.

## 확장 백로그

허니팟·Gingerbread는 기존 재계획21절의 후속 항목으로 유지한다. 필수 P0/P1 인수 후 Victim의 격리된 무해 미끼부터 평가하고, 원본/shadow 전환이나 새 topology가 필요하면 별도 DESIGN-ISSUE/ADR로 다룬다. 탐지한 IP만으로 악성 AI·행위자를 확정하거나 외부 공개·자동 차단을 수행하지 않는다.

## 최근 원본 참조

아래 `runtime/` 자료는 비공개 실행 원본이다. Git에 대량 원문을 추가하는 지시가 아니며, 후속 증거 발행 시 필요한 비식별 부분과 해시를 선별한다.

| 원본 | SHA-256 |
|---|---|
| `runtime/ops-validation-2026-11-24/sensor-postca-chain-result-01.json` | `18ae0c0d10a2d5903974c621243be33682902e4a810713c68142543eef555ac1` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/formal-syn-negative-correlation-01.json` | `46f69b9f1310380870318864455089ba24fbf7532984fac6ef5423b99659ac7a` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/formal-syn-positive-correlation-01.json` | `5e5f932471c6c2ce9d582f54bedc31b388398ccb4b775277ef783bff495e730e` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/formal-diagnostic-correlation-01.json` | `b26de70f25ef6fa29cacef7c2d743d1cca0ca6ca1cb3d79b46f60226821f4178` |
| `runtime/ops-validation-2026-11-24/formal-native-snort-exact-report-01.json` | `cab78753c7c3d3eaefdb034acf9eaf557c259b0a0cdb3f05a8918942c4664b0f` |
| `runtime/ops-validation-2026-11-24/formal-native-snort-pcap-eve-join-01.json` | `d8d833f13e6813ab3c42f940cdb85375bbf54398ddce0d8f3f977d24ec4196a7` |
| `runtime/recon-validation-2026-11-24/ops-siem-closure-20261124-01/summary.json` | `2f4d5bfb0e05581cdb510ed719275484dd31652fb3a617d318bb4c00db087bd8` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/web-auth-victim-safety-01.json` | `076785cb70a1c10333103d46f1b79a055523d0cc2498ad7cd6db6ba8726209b0` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/web-auth-victim-safety-supplement-01.json` | `337176e900499332baf88c78bfab340fc595581aadace4430878d5a47930fccf` |
| `runtime/web-auth-validation-2026-11-25/manager-active-response-readonly-01/actual-loaded-ar-01.json` | `427d5001e690d0aa9c4f0b1e8b8c0e7221f27a3eda8b47a913fc1ea907f2e2d4` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/suri-rule-stage-storage-01.json` | `665b625460ab2ee93c0932b9db4a43edac854d4a3abcc8c59ae399dad8b2ec18` |
| `runtime/ops-validation-2026-11-24/root-20261124-01/suri-rule-stage-preflight-02.json` | `6fcfe5e86651174157889b6fbc077c5b7d26cc10f87e2b3f578de6bc2f99ed39` |
| `runtime/web-auth-validation-2026-11-25/next-plan-update-06/owned-relay-closure.json` | `6723623da8cf03707a3158c446d6ad00be03f0db8c5f1873ee46d626dade4f49` |

## 이전 Phase Result — 엔진·PCAP 한정 검증

Phase: Snort 문법 교정·단일 변수 진단과 PCAP HTTP 실제 검증

Status: PASS — 아래 실제 한정 결과와 운영 보존/정리 범위. 문법 교정만 한 offline02의 전체 행동 결과는 FAIL로 보존한다. 프로젝트는 IMPLEMENTATION IN PROGRESS다.

### Completed

- 전체10개 Snort native 구성 검사와 같은17사례의 실제 읽기를 수행했다. 문법 교정 후0경보 FAIL을 확인하고, 같은 규칙/데이터/기대값에 raw 검색 설정 하나만 추가한 별도 진단에서 기대6경보를 확인했다.
- 두 실행의 native 원문·실제 보호/자원·별도의 운영 postflight·소유 unit 정리를 보존했다. 입력/설치본/VFS/한도 전체 before-after 동등은 raw 진단에 한정한다. offline02의 production_after=null·inputs_after/hardcap_after 부재를 채우지 않았고, 이전 parser9오류와0경보 실패도 다시 쓰지 않았다.
- PCAP 요청 검증 수정의 실제 HTTP 경로를 확인했고 Root/독립 검토·원본 record 바이트 재조합으로 대조했다. R03 가드 실패와 R04 성공을 구분했다.
- 다음 필수 작업을 Victim 안전 수집·최소 Suricata 배포/두 측정값 정합화·제한 실측으로 갱신했다. 승인 구조·버전은 유지한다.

### Runtime Values

Snort offline02 jobPID17579는20:12 UTC 종료/FAIL, raw 진단 jobPID19218·실제 readback child19244는20:24 UTC 종료/PASS다. 두 실행 모두 native5개 exit0,10개 로드·170개 수신/분석·HTTP flows/requests/responses/HEAD 각17이다. 실제 선택 경보는0→6이며17사례의 기대 수는 변하지 않았다.6개 service는 모두 실제 unknown이고 HTTP counter로 채우지 않았다. 입력은 SYNTHETIC이며 native 실행만 RUNTIME이다.

20:30 UTC의 별도 정리 후 조회에서도 기존 primary SuricataPID1312/start1872·source/full web ONLINE generation11·선택 SC/PID/cache457항목129,153,512B의 관측 동등성을 확인했다. 소유 두 unit은 not-found, 원본 삭제0·운영 service action0이다. 과거 RUN01–03 cache 영향 NOT VERIFIED는 유지한다. 신규 primary rule 배포·live web/auth 송출은 아직 수행하지 않았다.

HTTP R04는20:19 UTC 실제 in-process 시험이며 원본6개와23query/14derived/9no-match·요청 경계9개를 확인했다. 검증된 내부 pair1개·모델 호출0이고 자체 process exit0이다. 실제 socket audit4개와 wrapper 관측2개를 구분한다.53요청은 runner에서 계산한 횟수다. stderr의 dependency deprecation 경고도 보존했고 업그레이드를 수행하지 않았다.

### Tests

EV-SNORT-005 raw4개9,513B와 EV-SNORT-006 raw4개14,022B를 offset0/EOF/base64/whole SHA로 대조했다. 후자의6행과 원본 packet24/44/74/84/94/104·5tuple·초시각·payload·rev를 독립 재계산했고 source/input/설치본/VFS/한도 전후와 별도 운영 snapshot·cleanup을 확인했다. HTTP의 파생14개는 원본 global header+선택 record/timestamp 바이트로 재조합해 실제 다운로드 SHA와 대조했다. 같은 검사를 서로 다른 수락 범위로 확대하거나 단순 합산하지 않는다.

공개 bytes/manifest·링크·민감정보 최종 기록과 계획 직전 사본은 private `runtime/web-auth-validation-2026-11-25/next-plan-update-05/`에 보존한다. 제품/VM의 새 일반화 시험을 문서 검토로 대신하지 않는다.

### Evidence

[EV-SNORT-005](../../evidence/EV-SNORT-005/metadata.md), [EV-SNORT-006](../../evidence/EV-SNORT-006/metadata.md), [EV-REPO-014](../../evidence/EV-REPO-014/metadata.md)와 이전 [EV-SURI-008](../../evidence/EV-SURI-008/metadata.md)/[EV-REPO-013](../../evidence/EV-REPO-013/metadata.md). private `snort-raw-diagnostic-03/root-actual-closure-01.json` SHA `4f3625d96523f1ff01e4af4a0f2caf9710115d918dce3921f3d6d6cc1142169c`와 `asgi-audit-r04-root-record-01/root-result-readback-review.json` SHA `0f18a245cc342072814c78cf6ed6c779eeb8b0b0b56bbacc74e13ac1cd3a8221`을 연결한다.

### Issues

Snort의 분할/재전송/본문·ICMP 정책 경계와 canonical 일반 프로필, 신규 primary 룰 배포·Victim 안전 조건·실제 웹/인증, 새4건 GUI, 조사/튜닝·목적별 commit, 모델/ELK 권위 충돌·실제 AI 평가와 독립 복구 매체가 남았다. 실패/미확인을 완료로 바꾸지 않는다. 전체 Release는 BLOCKED다.

### Changes

새 세 증거·byte 보존 설정·현재 계획을 갱신했다. Snort 문법 최소 패치는 이미 별도 source/preimage에 보존했으며 이번 raw 설정은 private 진단 프로필에만 있다. canonical snort.lua의 자동승격이나 운영 Suricata/config·주소·VM topology·고정 버전 변경은 없다. 다음 배포의 실제 변경은 원복·안전 계약 검토 후 별도 수행한다.

### Git

Branch: `main`. 기반 HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`.

Commit: stage/commit/push 없음. 기존 미커밋 변경을 보존한다.

### Gate

Snort 전체10개 native 문법: PASS. offline02 행동0vs6: FAIL. raw 진단의 같은17사례/6경보·관측한 운영 보존/정리: PASS. 실제 PCAP in-process HTTP 범위: PASS. 일반 Snort 프로필·신규 primary 배포/live web/auth·전체 SIEM/ANALYSIS/TUNE/E2E/PORTFOLIO/Final Release: BLOCKED. 기존 canonical 원장9개 최소조건 PASS/5개 BLOCKED는 그대로다.

### Next Phase

현재 Victim HTTP/인증 안전 조건을 추가 수집하고, Suricata5file/52601 최소 배포·정상 stop/start·sameboot 두 측정값 정합화·원복을 구체화한다. source 준비나 측정 정합만으로 실제 배포·패킷 가시성·탐지를 인수하지 않으며, 제한 실측과 동일 SIEM·GUI·조사·튜닝으로 이어간다.

## 이전 Phase Result — stage·native-T 관측 시점

Phase: 실제 새2룰 stage와 Suricata 격리 native 구성 검사

Status: PASS

### Completed

- 배타적 새2룰 배치·원본/후보 private 사본과 실제 FD/영수증을 확인했다. 운영 YAML은 원래대로다.
- fresh preflight→단일 소유 unit/READY/GO→고정 native-V/T→원문 수집→terminal/정리 후 운영 대조를 완료했다.
- 정상 stop/start·정확2field 정합화·새 가시성과 제한 실측을 다음 단위로 갱신했다. 앞선 계획 검토와 소유 SSH relay 정리 이력은 보존했다.

### Runtime Values

실제 jobPID21818/invocation `f1476d34697541eb967379ff2a3f0940`,21:33:59–21:35:08 UTC에 native2개 exit0,5files/52,601로드·실패0·생략0이다.66표본의 최소 가용 RAM1,809,272,832B·최대 표본 cgroup memory.peak580,243,456B이며 owned OOM0이다.21:38:41 UTC 정리 후 source7·primary1312/start1872·fullweb ONLINE11·stage descriptor와 선택 SC/PID/cache가 보존됐다. 소유 unit은 not-found다. 실제7RO/RUNRW/namespace는 전후 같으나 raw mountinfo SHA는 달라 원인 NOT VERIFIED로 남긴다. 인증 실패1회 안전성도 NOT VERIFIED다.

### Tests

실제 native2개/원문4개4,586B와 stage3개 descriptor·private 사본을 검증했다. native stdout의 경고2종과52,606 signatures processed를 보존하고52,601 loaded와 구분했다. 실제 PCAP/인증 송출은0이다. 참조·공개 bytes/hash·링크·민감정보 최종 검사와 직전 문서 사본은 private `runtime/web-auth-validation-2026-11-25/next-plan-update-07/`에 보존한다.

### Evidence

[EV-SURI-009](../../evidence/EV-SURI-009/metadata.md)와 private `suricata-deployment-01/predeploy-native-T-01/root-actual-closure-01.json` SHA `1f3dbea4e1518c133b43be9abead356fdd7e5e9cf4f59d41a762f37558d64984`를 연결한다. 기존 EV-SURI-008/EV-SNORT-005/006/EV-REPO-014와 과거 실패는 그대로다.

### Issues

운영 YAML 적용·정상 재시작·측정값 정합화·실측은 미수행이다. native stdout 경고2종과 raw mountinfo SHA 차이 원인 NOT VERIFIED를 보존한다. 인증 안전성·새 GUI·조사/튜닝·실제 AI·독립 복구 매체와 최종 Release는 미인수다.

### Changes

guest에는 새2개 미로드 규칙·private 원복/검사 파일과 한정 transient unit을 생성했고 종료 후 unit을 정리했다. 운영 YAML·primary service·VM/주소·버전·게이트 원장은 바꾸지 않았다. 공개 새 증거·byte 보존 설정·이 후속 계획을 갱신했다.

### Git

Branch: `main`. HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`. Commit: stage/commit/push 없음. 기존 변경 보존.

### Gate

새2파일 미로드 stage·격리 native 구성 검사와 관측한 운영 보존/정리: PASS. 실제 primary 새 규칙 load·배포/실측·전체 SIEM/ANALYSIS/TUNE/E2E/PORTFOLIO/Final Release: BLOCKED. 정식 원장9개 최소조건 PASS/5개 BLOCKED와 과거 FAIL은 유지한다.

### Next Phase

위 D의 fresh source/원복/자원·unit 정책·VALIDATION과 단일 정상 stop/start·정확2field 측정 정합화를 구현·검증한다. state 갱신 전 config-only critical manifest 대조를 끝내고, 갱신 후 state는 소유 post-write 영수증으로 따로 검증한다. SC/PID/EVE/cache의 정상 수명주기 변화는 native-T의 무변경 조건과 구분해 raw 전후를 보존한다. 새 PCAP/EVE 이전에는 배포 PASS로 확대하지 않는다.

## Phase Result

Phase: 재개 후 실제 Suricata 전환·웹2사례·한정 Wazuh 조회·ONLINE 복원

Status: BLOCKED

### Completed

- 최종 실행 소스·실제 명령/계획·fresh G/S 보호 조건과 복구 사본을 대조했다. 정상stop/start각1회로 새2파일을 참조하고 실제 두 측정값만 정합화했다.
- 정상·SQL 표식 HEAD각1회, 원본4PCAP총3,576B의 EOF/checksum·같은 ingress·양방향 stream을 검증했다. 정상 대상 SID0/SQL1을 확인했다.
- 같은 SQL 사건의 Manager1건과 Indexer/Dashboard API의 동일 문서1건을 대조했다. EVE→Manager는 flow ID 표현 차이 외의 모든 바이트와 정확한 정수값이 같다. 원문 UTF-8 일치 FAIL은 유지한다.
- ONLINE13·네 VM HTTPS200/TLS0·fresh full guards·소유 timer 미실행/정리와 relay PID·두 loopback listener 부재를 확인했다.

### Runtime Values

Suricata8.0.6/PID25207/start_ticks3030481/UID110, ens38 무L3,5files/52,601/실패0/생략0. 원본 PID1312는 정상 종료했다. 실제 YAML SHA는 c5ec320c6f2a5a7fb4b55e192afa370e3a098642b373ee6a6cd8d36d1b443bad다. Wazuh Agent001/rule100102/level10/alert1795562413.2404187, index wazuh-alerts-4.x-2026.11.24/doc UmLcD6IBdv-_rbnYJSdL을 두API에서 확인했다. T1190은 저장 분류이며 실제 악용 판정이 아니다.

### Tests

실제 수명주기·두 HTTP·4PCAP·새 EVE 구간·Manager 원문·2HTTPS API를 대조했다. 각 EVE 구간의 타 SID2034636=1은 같은 flow의 FP로 판정하지 않았다. EVE 첨부ACK와 별도요청stream·정확Decimal표현 진단을 구분했다. 외국 원문이 미반출인 전체 EVE/Manager 범위를 독립 재해시한 것은 아니다. 실패한 최초 관측기와 Manager byte비교 보고서를 보존했다.

### Evidence

[EV-E2E-005](../../evidence/EV-E2E-005/metadata.md), [DESIGN-ISSUE-005](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md), [TRB-018](../09-troubleshooting/TRB-018-WEB-EVE-OBSERVATION-BOUNDARIES.md). 이전 sealed 증거는 변경하지 않았다.

### Issues

원문 UTF-8 동일성 FAIL, event.original의 실제 매핑·저장 인수 BLOCKED. 새 실제 PCAP의 Snort HTTP 프로필·전체web/auth·새GUI·조사/튜닝·실제AI·독립복구·최종Release는 미인수다. 전체 서비스 배포·프로젝트 완료로 표현하지 않는다.

### Changes

승인 YAML rule-files2경로·정상 Suricata stop/start·실제 PID/start 측정2값과 승인 VALIDATION12→ONLINE13 전환을 수행했다. VM/NIC/주소·passive 구조·고정버전·원장·secret정책은 유지했다. 새 선별 증거·후속 계획·원문 설계 이슈와 byte 보존·4개 작은 PCAP allowlist를 갱신했다.

### Git

Branch: main. HEAD: 3db8b8af434e824f664f72f4a31957a8afa9f00d. Commit: stage/commit/push 없음. 기존 변경 보존.

### Gate

수명주기/측정 정합·한정2HTTP PCAP/EVE·같은사건 및 Manager→두API·ONLINE 복원: 각 관측 범위 PASS. 원문UTF-8 일치: FAIL. event.original/전체SIEM/ANALYSIS/TUNE/E2E/PORTFOLIO/Final Release: BLOCKED. 정식 원장9개 최소조건 PASS/5개 BLOCKED는 유지한다.

### Next Phase

위 실행 단위1–3의 원문 수집·매핑 경계, 같은 실측 PCAP의 Snort HTTP 검증, 실제 GUI를 확인한다. 이후 안전 조건을 통과한 인증과 조사·튜닝을 수행한다. IMPLEMENTATION IN PROGRESS.
