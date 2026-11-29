# EV-SNORT-011 — auth r3의 Snort 대응과 동일 보존 입력 경계

Evidence ID: EV-SNORT-011  
Requirement: AGENTS13/17/18/19/21/28; FR-CORE-IDS-004/005의 Secondary offline 비교 범위  
Design: ADR-013; Suricata8.0.6 Primary·Snort3.12.2.0/libDAQ3.0.27 Secondary 유지  
Implementation Phase: Phase14, 기존 auth r3의 한정 counterpart 구현/배포/비교  
Test: source14tests/9subtests; actual native version/`-T`2개/readback4개 exit0  
Scenario: AUTH-LIVE-BENIGN-20261129-01의 보존 Sensor prefix만 사용, 새 송출/캡처0  
Timestamp: native2026-11-29T03:59:37.654349+00:00–03:59:38.792035+00:00; 원 traffic 시각과 분리  
Component: 기존 soc-sensor, canonical Snort14text+647builtin=661  
Expected: 원12규칙/기존 filter 보존·SYN4/5와 POST9/10의 대상0/1  
Actual: 두 counterpart 각각0/1, gid1/rev1·기타0·원본/체크섬 설정 불변·전후 fullguard6 PASS  
Result: **PASS — 해당 고정 입력·canonical source·offline 경계만**  
PCAP: EV-SURI-017의22,217B/164records를 그대로 보존, 아래 네 입력은 원 record prefix  
Rule: Suricata9020001r3↔Snort1:9100040:1,9020010r3↔1:9100041:1  
Incident: 기존 두 auth-volume 조사만 참고 가능. NOT_VERIFIED/accepted=false/UNRESOLVED 유지  
ATT&CK: 실제 인증 실패·무차별 대입을 확인하지 않았으므로 새 매핑 없음  
Git Commit: **commit containing this evidence**. 실제 SHA는 이 증거/source를 포함한 Git 이력으로 확인하며 native 실행 시각과 구분한다. 문서 작성자의 별도 stage/commit/push는 없다.

## 인수 범위

[summary.json](summary.json)은 네 입력 SHA/bytes/record·동결 기대값/실제값·정확 SID/rev·native 명령/환경/시각·stdout/stderr commitment·배포와 보호 상태를 연결한다. SHA는 **`b454ce93ea90895e3c3a499392ceee0f579b3f15a4fe8f53c9a33fae015864d8`**다. native 출력 전체는 private에 있고 [정제 경보](selected-alert-metadata.json)는 허용 필드의 별도 projection이다.

| 입력 | 원 record 범위 | SSH9100040 | HTTP9100041 | 전체 |
|---|---|---:|---:|---:|
|ssh4|1–36|0|0|0|
|ssh5|1–44|1|0|1|
|post9|1–152|1|0|1|
|post10|1–164|1|1|2|

동일 원본164개를 여러 prefix로 읽었으므로 readback396records를 새 고유 패킷396개로 세지 않는다. POST 음성 입력의 SSH1건을 숨기지 않으며 `other_alerts=0`은 두 counterpart 밖의 경보 수다. raw 패킷 시각·체크섬·전송 순서는 변형하지 않았다. 입력은 역사 실측 bytes에서 파생됐으며 새 운영 시험4회나 합성 PCAP이 아니다.

[source/9100-local.rules](source/9100-local.rules)·[source/snort.lua](source/snort.lua)는 실제 배포 bytes다. 원12규칙은 EV-SNORT-009 source의 exact prefix로 유지되고 기존 ICMP filter는 같다. 작업 전 Lua3975B/SHA `fe462391de116b99f74bc7a9426e1cef4a2113d56e19228602bba1880a95cbd8`는 EV-SNORT-009의 승인·검증된 source와 정확히 같다. 예전 Git HEAD의 중복 ips include/default 변수 누락 구성에 filter만 붙이는 대신, 재현 가능한 전달을 위해 그 승인 기준선과 새 두 filter를 포함한 전체4156B Lua를 함께 전달한다. 기존 사본/EV-SNORT-009는 덮어쓰지 않는다. 보호된 host 사본·guest backup 뒤 candidate `-T`→canonical 배포/`-T`→4PCAP 순서로 확인했다. 설치/다운로드·버전 변경·live `-i`·운영 서비스 변경·방화벽/VM/모델 변경은0이다.

첫 실행은 binary pin 전사 오타로 명령/배포0, 두 번째는 기존 library path 누락으로 `-V` exit127·배포0에서 중단됐다. 두 BLOCKED helper/원 출력은 그대로이고 별도03에서 기존 prefix 환경을 사용했다. 이것을 source 탐지 실패나 새 버전 도입으로 해석하지 않는다.

연결은 **SAME_RULE_REVISION_OFFLINE_REFERENCE**다. Snort HTTP 경보는 stream_tcp 재조립 buffer이므로 같은 Suricata wire packet이나 native pkt_num=원 PCAP ordinal을 주장하지 않는다. 빈도 탐지는 실제 인증 실패·침해·동일 자산 신원 증거가 아니다. 전체 retransmission/time-boundary·encrypted HTTP·엔진 동등성·rollback·튜닝/E2E/Release는 미인수다.

[실행/원복](../../docs/04-deployment/AUTH_SNORT_COUNTERPART_EXECUTION_2026-11-29.md)·[정확한 매핑](../../docs/06-detection/AUTH_VOLUME_SNORT_COMPARISON_2026-11-29.md)을 함께 읽는다. private 원PCAP·원 native·실패·복구 사본은 `runtime/auth-live-reload-2026-11-29/`에 보존한다. SSH는 종료 오류0이다. 이전 FAIL·정식10 PASS/4 BLOCKED는 유지한다. 전체 프로젝트 **IMPLEMENTATION IN PROGRESS**.
