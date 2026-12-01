# EV-SNORT-007 — 실제 웹 PCAP 두 건의 native Snort 비교

Evidence ID: EV-SNORT-007  
Requirement: AGENTS13/17/18/24/28; 같은 원본 PCAP·고정 Secondary IDS·객관적 실패/성공 구분.  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [LLD](../../docs/03-design/08_LOW_LEVEL_DESIGN.md). VMware/passive Primary Suricata 구조 유지.  
Implementation Phase: Phase14, 선택 웹 normal/SQL 사례의 offline validation.  
Test: 각 profile native6명령 exit0, 10규칙 구성 검사, 원본 각10record 읽기·EOF/checksum·동일 flow/부분 바이트 대조.  
Scenario: 역사 실측 Lab HEAD 두 흐름, 새 공격·캡처·전송0.  
Timestamp: baseline native2026-11-25T02:47:09–02:47:11Z, URI native02:51Z. 원 traffic은2026-11-24 UTC이며 처리 시각과 구분한다.  
Component: Snort3.12.2.0/libDAQ3.0.27, `/opt/soc-lab/snort-3.12.2.0`; Primary IDS·SIEM 운영 변경0.  
Expected: 선택 SQL signature의 normal0 / SQL1.  
Actual: 기존 r3 normal0/SQL0 FAIL, URI r4 normal0/SQL1 PASS.  
Result: PASS — r4의 두 원본·선택 signature·flow/부분 헤더 대조만. 기존 r3 FAIL 보존; 전체 구성·catalogue·SIEM/E2E/Release BLOCKED.  
PCAP: [normal](../EV-E2E-005/normal-sensor.pcap) 1,188B SHA `cdbc22080cdd370cb64d53817022a3afccd035e20473dbd5debaea7052ee515e`; [SQL](../EV-E2E-005/sql-sensor.pcap) 1,203B SHA `0b7c285d244bba0a0f47a2174d274f31f9d3ecbfe0a7425d7986c632d3b270b5`.  
Rule: [변경 전 r3](source/9100-local-baseline-r3.rules), [검증된 r4](source/candidate-9100-local-r4.rules).  
Incident: 새 사건 생성 없음; 승인 Lab의 무해 패턴 시험. SQL 실행·침해 성공을 주장하지 않는다.  
ATT&CK: 이 offline 비교에 새 매핑 없음.  
Git Commit: main/기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음.

## Phase Result

Phase: 실제 웹 두 원본의 고정 Snort 비교와 SQL URI 규칙 수정  
Status: PASS — 상단 Result 범위만

### Completed / Runtime Values / Tests

| Profile | 구성·원본 처리 | 선택 결과 | 판정 |
|---|---|---|---|
| 기존 r3, proper HTTP, raw=false | native6개 exit0, 10규칙, normal10/SQL10 | 0/0; SQL 기대1 | FAIL |
| URI r4, proper HTTP, raw=false | native6개 exit0, 10규칙, 같은 normal10/SQL10 | 0/1 | PASS |

[baseline 구성 검사](baseline/native-T.stdout)와 [URI 구성 검사](uri/native-T.stdout)는 각 보존 [private Lua](uri/snort-http.lua)의 실측이다. 현재 저장소 `snort/config/snort.lua` 전체를 검증한 결과가 아니다. URI 규칙은 HTTP 전체 헤더·TCP6 제한·http_uri와 기존 두 content를 사용한다. 작업 직전 사본 대비 SQL13행과 rev3→4만 변경했고 다른9개 규칙은 같다. [반영 영수증](repository-rule-promotion-01.json)과 [정적12규칙 검사](snort-static-policy-01.json)를 별도 보존한다. HEAD 대비 기존 미커밋 변경까지 이번 수정으로 세지 않는다.

[실제 결합 검사](actual-web-join-02.json)는 고유 원본2개/2,391B/20record를 재검사했다. 두 profile의 반복 처리를40개 고유 패킷으로 세지 않았다. [466B SQL 경보 원문](uri/sql-alert.ndjson)은 SHA `16bf07afb398d4178429f8dc0d1319e90dfe9bfeb1bf3a04b85bf9a8f34c7eca`이며 현재 parser는 gid1/SID9100010/rev4, source시각 `2026-11-24T23:20:13.446346+00:00`, 오류0과 원문 전체를 유지한다. parser 자체 출처 분류는 UNKNOWN이며, 외부 실측 provenance를 원문에 주입하지 않았다. offset0·파일 identity는 이번 호스트 reader의 실제 관측값이다.

경보의 `pkt_num=5`를 PCAP5로 취급하지 않는다. PCAP5는 반대 방향 ACK·다른 시각이다. native source시각은 PCAP3·4에 같고, 요청은4에 있다. b64_data의75B는 요청 offset79의 헤더 일부로 일치하며 전체 frame·TCP payload·탐지 URI 자체는 아니다. `service=unknown`도 그대로 보존한다. [고정 소스 문맥](source/native-web-event-source-context.json)은 logger/reassembly 의미의 근거이며 실제 실행된 재조립 branch·정확한 trigger ordinal을 인증하지 않는다. 같은 flow의 Suricata9010001r3는 원래 PCAP8 ACK·다른 시각에 붙어 있으므로 동일 packet·동일 timestamp·탐지 지연을 주장하지 않는다.

### Evidence / Changes

[native 출력 index](native-output-index.json)는 guest 상대 경로와 공개 파일의 길이·SHA를 매핑한다. 빈 정상 경보 파일도 실제0B다. [원천 index](source-index.json)와 각 parent-selected JSON은 private 원본 transport의 SHA 및 실제 선택 필드를 연결한다. 재직렬화한 selected JSON을 전체 원본 bytes라 부르지 않는다. 부모의 source7개·cache457항목/129,153,512B·socket/PID/exe·설치본·ONLINE13/finalized/unarmed 전후 가드와 두 작업의 정리를 확인했다. [baseline 정리](baseline/parent-cleanup-selected.json)·[URI 정리](uri/parent-cleanup-selected.json)는 소유 unit not-found/MainPID0을 보존한다. 실제 kernel 한도·RO mount proof는 각 원문 result.json에 있다. YAML 복구 사본의 해시는 각 stage에 기록하며 비공개 guest RUN에 원본을 보존한다.

### Issues / Git / Gate / Next Phase

초기 [run01](history/run01/result.json)·[run02](history/run02/result.json)는 native0/READY 이전 BLOCKED다. 한 번의 unbuffered proc read가 완전한 EOF를 보장하지 못했다. run02의 보존 mountinfo3,958B는 prefix이므로 RO 설정 미적용을 입증하지 않는다. bounded EOF 반복 읽기와 [독립6개 probe](history/pseudo-probe-03.stdout)를 거친 별도 run03부터 실제 native를 실행했다. [로컬 join01의 snaplen 가정 오류](history/join-attempt-01.json)도 BLOCKED로 남기고, 실제65535 header를 확인한 join02만 인수했다. 이전 실패·원본·보존 artifact는 수정하지 않았다.

[실행 기록](../../docs/04-deployment/SNORT_ACTUAL_WEB_PCAP_EXECUTION_2026-11-25.md)에 전체 Phase Result를 연결한다. [ID 매핑232개](../EV-REPO-018/metadata.md)는 별도 로컬 시험이며 이 두 사례와 합산하지 않는다. 일반 HTTP/분할/재전송·다른 웹 signature·FP 감소·주소/포트 경계의 일반 실측·TLS 해독·전체 엔진 동등성·실제 Git commit은 미인수다. 새 GUI/SIEM 조회도 수행하지 않았다. 기존 EVE→Manager 원문 UTF-8 FAIL, 시간 권위 충돌과 전체 SIEM/E2E/Release BLOCKED, 정식 원장9개 최소조건 PASS/5개 BLOCKED를 유지한다. 다음은 현재 일반 Snort 구성·미인수 사례와 원문 저장 경계를 검증한다. **IMPLEMENTATION IN PROGRESS**.
