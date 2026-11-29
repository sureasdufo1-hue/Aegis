# EV-SURI-017 — 운영 auth r3 반영과 무해한 실측 빈도 경보

Evidence ID: EV-SURI-017  
Requirement: 승인 Primary IDS의 규칙 정합화, 실제 패킷·EVE·Wazuh 표시 연결  
Design: ADR-013, DESIGN-ISSUE-009/013, 승인 VMware·패시브 AF_PACKET·고정 버전  
Implementation Phase: Phase10–12/19의 한정 운영 반영  
Test: 기존 전체 후보 native 구성 검사, 단회 SIGUSR2, 실제 SYN4/5·POST9/10  
Scenario: AUTH-LIVE-BENIGN-20261129-01  
Timestamp: 2026-11-29T00:47:32Z–01:13:11Z; 구성·반영·트래픽·조회 시각은 summary에서 분리  
Component: Suricata8.0.6 / 기존 Agent001·Wazuh4.14.7·표준8878 콘솔  
Expected: 원본 보존·동일 primary 재로드·5/30초 SYN 및10/60초 POST의 중립 빈도 경보  
Actual: 운영374B/r2→검토1161B/r3, 동일 PID1605,52602/failed0/skipped0, 실제 대상0/1·0/1과 Wazuh100103/8 두 metadata  
Result: PASS — 아래 범위만; 최초 적용 영수증 BLOCKED와 기존 FAIL은 보존  
PCAP: private sensor/victim 각각22,217B·164records, SHA와 비교 결과는 summary  
Rule: Suricata9020001 rev3,9020010 rev3 / Wazuh100103 level8  
Incident: 로컬 미검토 조사2건; 원천 NOT_VERIFIED·침해 UNRESOLVED 유지  
ATT&CK: 이 무해한 빈도 시험에 인증 공격 매핑을 부여하지 않음  
Git Commit: 구현 문맥 d66a409eceda45d0ebc8dc97f7ecebf04aec65d1; 이 증거 발행 commit은 Git 이력 참조

## 실제 확인 범위

- 기존 source와 동일한 전체5파일/52,602규칙의 native `-T` exit0을 사용했다. 로그·cache·profiling 출력만 root/root 별도 sandbox로 격리한 검사이며, UID110의 운영 구성 검사라고 표현하지 않는다.
- Gateway5개·Sensor7개 서비스 PID/시작 측정 leaf만 원본 사본과 실제 kernel/unit 관측에 결속해 정합화했다. 기존 전체 guard6개·ONLINE23/finalized/unarmed를 확인했으며 서비스·주소·라우팅·방화벽·controller는 변경하지 않았다. Sensor v01의 쓰기 전 중단도 보존했다.
- 운영 auth 한 파일만 root:110/0644로 교체하고 PID1605의 pidfd에 SIGUSR2를 한 번 전달했다. 재로드 시각은01:09:19.187997Z로 진전했고 같은 boot/PID/시작 identity·AF_PACKET/workers/ens38·나머지8개 원천 입력을 유지했다. 메모리·디스크 실측과 재로드 cache overwrite 경고도 숨기지 않았다.
- 실제 공격망20.20→피해망30.20에서 자격증명 없이 SSH 배너5회와 무해한 `/login` POST10회를 보냈다. 대상 SID는 SYN4회 후0·5회째1, POST9회 후0·10회째1이었다. 다른 정찰·ET 경보도 있었으며 대상0을 전체 경보0으로 주장하지 않는다. POST 응답10개는 모두501이고 인증 성공·실패나 서버 SQL 실행을 시험하지 않았다.
- 같은 EVE의 SID/rev·tuple·시각을 가진 Wazuh100103/8 두 문서를 표준 콘솔의 실제 현재 metadata 조회에서 확인했다. 원천 미검토 목록에서 조사2건으로 접수했으며 승인 경보 집계·원 침해 판정·AI/조치 승인은 바꾸지 않았다.

## PCAP 무결성과 동일성 한계

원2PCAP의 전체164개 record 구조·길이·IPv4/TCP header를 기존 reader로 확인했다.15개 flow 외 미지 flow0, 중복 SYN0, payload 재조립 gap/overlap/conflict0이다. EVE의 원 packet bytes는 Sensor frame37(SYN)·158(POST body)과 직접 일치한다. HTTP 요청 header는 같은 flow의 frame156이며 경보 packet 하나를 요청 전체로 간주하지 않는다.

**두 원본 PCAP의 bytes·전체 packet 순서는 동일하지 않다.** TCP checksum 두 bytes만 제외하면 전체164개 packet multiset과30개 방향별 flow 순서가 일치한다.79개 Victim 송신 packet의 checksum 필드 차이와 인접8쌍의 순서 차이가 있다. 송신 offload와 부합하지만 이번에 offload 설정을 조회하지 않았으므로 원인 확정으로 표시하지 않는다. 두 캡처의 시계 차이 약0.38초를 전파 지연으로 계산하지 않는다. 원본은 정규화·재기록하지 않았다.

## 중단 이력과 범위

적용 helper는 교체·신호·재로드·후행 guard까지 확인한 뒤, 읽기 전용 로그 수집에 root 쓰기 경계 검사를 사용하여 `/var/log`의0775에서 BLOCKED가 됐다. `live-auth-source-reload-02.json`의 attempted/completed flag와 원 결과를 보존했다. 신호·파일 교체를 재시도하지 않고 별도 읽기 조회로 현재 source·same primary·guard·socket 결과와 bounded log의 `rule reload complete`를 확보했다. 최종 한정 결과는 두 영수증 및 실제 EVE/PCAP을 함께 근거로 한다.

소유 tcpdump unit2개는 not-found/MainPID0으로 종료했고 소유 SSH 세션을 닫았다. Suricata/Agent/Manager stop/start·VM/망/버전·모델 변경은0이다. 실제 로그인 실패/브루트포스·침해·전체 인증 상관·Snort auth 비교·장기 부하·전체 튜닝/E2E/Release를 인수하지 않는다. 기존 전체14 합성 PCAP 및 이전 FAIL은 다시 실행하거나 성공으로 덮어쓰지 않았다. 정식 원장은10 PASS/4 BLOCKED 그대로다.

## Evidence

[summary.json](summary.json)은 native 출력 발췌·실측 checkpoint·원천 SHA·선택 EVE/콘솔 metadata·PCAP 구조/동일성 분석·private 원 영수증의 SHA를 포함한다. 전체 원문·PCAP·STATE 사본·출력은 제한 ACL의 `runtime/auth-live-reload-2026-11-29/`에 보존한다.
