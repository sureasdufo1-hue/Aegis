# EV-SNORT-008 — 일반 Snort 구성과 추가 웹 사례

Evidence ID: EV-SNORT-008  
Requirement: AGENTS13/17/18/21/24/28; FR-CORE-IDS-004/005. 고정 offline 엔진·무결성·정상/표식 비교.  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [LLD](../../docs/03-design/08_LOW_LEVEL_DESIGN.md). VMware/passive Suricata Primary, Snort Secondary 유지.  
Implementation Phase: Phase14의 일반 구성 및 유한 웹 corpus 검증.  
Test: 최종 native8명령 exit0, 12text+647builtin=659 load, 4입력/278record, 27flow 기대값·wire SID/rev·원문·시각 대조.  
Scenario: 역사 실제 HEAD2흐름 + 기존 합성17 + 새 합성8. 새 송출·캡처·실제 JNDI/SQL 실행0.  
Timestamp: 최종 native2026-11-25T03:43:38–03:43:40Z. 실제 패킷 시각2026-11-24와 합성2020 시각을 처리 시각과 분리.  
Component: Snort3.12.2.0/libDAQ3.0.27; Suricata8.0.6/Wazuh4.14.7 운영 구성·서비스·주소 변경0.  
Expected: 27flow, 선택 경보11(SQL4/XSS2/LFI2/JNDI3), 지정 음성0.  
Actual: 27/27, 선택11, builtin/기타 경보0. 정상 token 반례 c11의 SQL 오탐1→0.  
Result: PASS — 이 구성·네 원본 입력·27flow 범위만. 전체 프로토콜/시나리오/SIEM/E2E/Release BLOCKED.  
PCAP: 실제2개는 [normal](../EV-E2E-005/normal-sensor.pcap)·[SQL](../EV-E2E-005/sql-sensor.pcap); 합성은 [기존17](synthetic17.pcap)·[추가8](synthetic-boundary8.pcap).  
Rule: [검증된12규칙](source/rules-general-web-02.rules); [기존10규칙](source/preimage-snort__rules__9100-local.rules).  
Incident / ATT&CK: 새 사건·실제 침해·기법 달성 판정 없음.  
Git Commit: main, 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. 새 stage/commit/push 없음.

## Phase Result

Phase: General Snort configuration / finite additional web validation  
Status: PASS — 상단 Result 한정

### Completed / Runtime Values / Tests

| 실행 | 실제 결과 | 판정 |
|---|---|---|
| 원 일반 구성 | `-T`22오류, exit1, PCAP 읽기0 | FAIL |
| 일반 후보01 / 통계 파일 | `-T`657load·정상10record 처리 후 CSV0666을 보호 검사가 거부 | BLOCKED |
| 일반 후보02 / 기존 웹 규칙 | native8개 exit0·278record, 20/27flow, 기대11에 경보6(오탐1 포함) | FAIL |
| 같은 일반 후보02 / 수정12규칙 | native8개 exit0·278record, 27/27flow, 기대11=실제11 | PASS |

첫 구성의 지원하지 않는 logger `type`, 미정의 IPS 변수, FTP 의존성과 wizard 오류를 실제 stderr에 보존했다. 수정 구성은 고정 defaults·실제 IPS 변수·classifications/references·FTP data·명시 binder/wizard·source `seconds`를 연결하고 builtin=true와 raw TCP=false를 유지한다. 통계는 모든 module counter를 유지하면서 console로 출력해 보호된 native stdout을 사용한다. CSV 실패의 실제 `0666` 메타데이터는 [정리 영수증](history/csv-blocked/parent-cleanup-selected.json)에 있다. 파일 보호 조건을 완화하지 않았다.

[최종 -T](final/native-T.stdout)는 저장소와 같은 [구성 bytes](source/snort-general-candidate-02.lua)다. CLI에서 **규칙 위치만** private RUN으로 바꿨다. 승인 기본 경로 `/usr/local/etc/snort/rules`에 설치했다고 주장하지 않는다. HTTP 외 DNS/FTP/SSH/TLS의 실제 traffic 동작·TLS 복호화는 시험하지 않았다.

[기존 규칙 비교](validation-03-current-rules-r03.json)는 SQL5(정상 c11 오탐 포함)·본문 JNDI1, 나머지 표식6개 미탐으로 7flow FAIL이었다. [최종 비교](validation-04-candidate-r03.json)는 SQL4/XSS2/LFI2와 JNDI header/URI/body 각1이다. 정상 c11의 단어 경계 PCRE와 XSS/LFI의 URI buffer를 수정했다. Snort HTTP buffer별 검사를 위해 기존 JNDI9100013rev3는 header, 신규9100014rev1은 URI, 9100015rev1은 body를 담당한다. [규칙 변경 근거](rules-general-web-02-source-intent.json)에 중복 SID 검사와 family/wire 매핑을 명시한다. 다른6개 규칙은 작업 직전 사본과 동일하다.

27flow 기대값은 실행 전에 동결했다. 같은11개 의미상의 표식을 JNDI family로 묶되, 최종 프로필에는 위치별 **정확한 wire SID/rev/count**도 별도 동결·검사했다. 오탐을 맞는 경보로 바꾸거나 기대값을 결과에 맞추지 않았다. 새 합성8은 SQL/XSS 분할·SQL/정상 재전송·본문/헤더 SQL 음성·URI/본문 JNDI를 포함한다. [독립 corpus 검사](boundary-independent-review.json)에서 EOF·IPv4/TCP checksum·padding·재조립 요청·중복 SEQ·ACK·marker 위치를 대조했다. 합성 HTTP200 응답은 실제 서비스 증거가 아니다.

### Evidence / Changes

고유 입력은 실제2개/20record와 합성2파일/258record, 총4파일/27,130B/278record다. 반복 처리량을 고유 패킷 수로 세지 않는다. [native index](native-output-index.json)와 [원천 index](source-index.json)는 실제 bytes·길이·SHA 및 private 원본 transport SHA를 연결한다. parent-selected JSON은 실제 필드의 재직렬화이며 전체 원본 transport bytes가 아니다. case-plan은 동결 host 입력에서 복원하고 실제 stage 길이/SHA와 일치함을 확인했다.

[실제 경보11개의 현재 parser 검사](actual-parser-acceptance-01.json)는 source ID/rev·UTC 시각·전체 원문 commitment/offset·오류0을 확인했다. parser의 출처 UNKNOWN을 임의로 바꾸지 않았으며 실제/합성 기원은 외부 evidence에서 명시한다. `pkt_num`을 원 PCAP ordinal로 치환하지 않고, source epoch를 해당 flow의 실제 PCAP 시간창과 대조한다. 동일 Suricata packet·동일 탐지 시각·탐지 지연을 주장하지 않는다.

검증된 구성·규칙 bytes를 저장소에 반영했다. 기존 source 시험의3FAIL/10PASS를 보존하고, 변경 후 [13개 시험/9 subtest](history/final01.xml)를 통과했다. subtest를 별도22개 시험으로 합산하지 않는다. 시험 전후 source hashes도 동일하다. [반영 영수증](source-promotion-01.json)을 연결하며 운영 배포와 구분한다.

### Issues / Git / Gate / Next Phase

합성 생성기01은 Ethernet padding 가정 오류로 출력 전에 중단됐다. 원본을 바꾸지 않고 별도02에서 수정한 뒤 독립 검사를 통과했다. 로컬 verifier01도 Windows PATH/FD의 ctime 의미 차이로 행 처리 전에 FAIL이었다. 수정03은 PATH 전후·FD 전후의 **각 전체 메타데이터**와 세 번의 동일 FD 전체 해시를 유지하고, Windows에서만 cross-API ctime 동등성을 요구하지 않는다. 실제 두 ctime을 숨기지 않으며 Linux의 전체 비교는 유지한다. 과거 실패 원문은 history에 남겼고 native 실험을 재실행해 대체하지 않았다.

부모의7개 운영 source·SuricataPID25207·cache/socket·고정 설치본·ONLINE13/finalized/unarmed·무L3 monitor와 실제 kernel caps/RO proof를 전후 확인했다. 모든 소유 unit은 terminal 상태에서 정리했고 최종 [unit not-found/MainPID0](final/parent-cleanup-selected.json)을 확인했다. 운영 서비스 변경·원본 삭제0이다.

[실행 기록](../../docs/04-deployment/SNORT_GENERAL_WEB_EXECUTION_2026-11-25.md)에 전체 Phase Result를 연결한다. 유한 corpus에서 정상 오탐 개선과 기존 양성 유지·추가 coverage를 확인한 것이며 일반 성능·인터넷 공격·전체 엔진 동등성·새 GUI/SIEM·실제 commit 인수가 아니다. 기존 EVE→Manager 원문 UTF-8 FAIL·시간 권위 충돌과 전체 SIEM/E2E/Release BLOCKED 및 정식 원장9개 최소조건 PASS/5개 BLOCKED를 유지한다. **IMPLEMENTATION IN PROGRESS**.
