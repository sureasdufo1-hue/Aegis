# 인증 포트 빈도 신호의 Suricata r3–Snort 대응

2026-11-29 KST. Primary Suricata8.0.6·Secondary Snort3.12.2.0/libDAQ3.0.27의 역할은 같다. [EV-SNORT-011](../../evidence/EV-SNORT-011/metadata.md)은 [원 auth r3 실측](../../evidence/EV-SURI-017/metadata.md)의 Sensor PCAP를 새 트래픽 없이 처리한 유한 비교다.

## 매칭과 빈도 정책

| 원 Suricata | Snort 대응 | 매칭 대상 | 빈도 정책 |
|---|---|---|---|
|9020001 rev3|1:9100040:1|EXTERNAL_NET→HOME_NET TCP22, to_server, SYN flags|by_src·both·5개/30초|
|9020010 rev3|1:9100041:1|EXTERNAL_NET→HOME_NET HTTP80/443/3000, established/to_server, method에POST·URI에/login 포함|by_src·both·10개/60초|

두 규칙은 `misc-activity`·중립 ANOMALY 문구이며 SSH 인증 실패·패스워드 추측·계정 탈취·침해 또는 ATT&CK를 선언하지 않는다. HTTP의 case-sensitive substring 조건을 원 r3와 유지했다. exact method/URI·nocase·새 범위를 추가하지 않았다.443을 header에 포함한 것이 TLS 복호화나 암호화 HTTP 가시성을 증명하지 않는다.

Snort에서는 rule의 `detection_filter` 대신 Lua의 `event_filter={type='both',track='by_src',count=...,seconds=...}`를 사용한다. 고정 소스의 detection filter는 `count > threshold`이므로 count5는6번째부터이며 이후 추가 경보를 낼 수 있다. both는 지정 횟수에서 한 번 기록하고 창 안의 후속 기록을 억제한다. [기존 정찰 매핑](RECON_SYN_THRESHOLD_COMPARISON_2026-11-24.md)과 같은 방식을 사용했다. 실제 이 입력의 결과는 아래 native 비교로 별도 확인했다.

## 동일 원본에서 만든 네 입력

원본은 EV-SURI-017의 Sensor22,217B/164records, SHA `6ffa69254bdd2ea0ecde053f78dbbf7c0b73bb436bf9ef2cdda446c609e52bad`다. 네 파일은 원 global header와 처음 N개의 **완전한 record bytes**만 복사한 prefix다. 패킷·체크섬·시각을 정규화하지 않았으며 새 캡처나 합성 트래픽이 아니다. 네 입력을 네 번의 독립 실측 송출로 세지 않는다.

| 입력 | 원 record1–N | SSH9100040 | HTTP9100041 | 전체 경보 |
|---|---:|---:|---:|---:|
|ssh4|36|0|0|0|
|ssh5|44|1|0|1|
|post9|152|1|0|1|
|post10|164|1|1|2|

모든 경보는 gid1/rev1이며 두 대응 SID 밖의 경보는0이다. POST 입력에는 앞선 SSH5흐름도 포함돼 HTTP 대상0을 전체 경보0으로 부르지 않는다.36+44+152+164는 반복 readback396records이고 고유 원본은164records다. 원 Suricata r3의4/5·9/10 대상0/1과 같은 유한 경계를 확인했으며 재전송·모든 시간 경계·전체 엔진 동등성을 인수하지 않았다.

Snort SSH 출력은 `pkt_gen=raw`, HTTP 출력은148B의 `stream_tcp` buffer다. native `pkt_num`을 PCAP ordinal로 자동 치환하거나 HTTP buffer를 같은 Suricata 경보 packet/요청 전체 wire frame이라고 주장하지 않는다. 조사에 연결하는 종류는 **SAME_RULE_REVISION_OFFLINE_REFERENCE**다.

## 소스와 판정 경계

`snort/rules/9100-local.rules`의 원12규칙 bytes를 정확한 prefix로 유지하고9100040/41 rev1만 추가했다. `snort/config/snort.lua`의 기존 ICMP9100002 both25/5와 inspector·binder·`detect_raw_tcp=false`·체크섬 정책은 유지하고 두 event filter만 추가했다. 복구 사본 뒤 candidate `-T`·canonical 배포/`-T`·네 PCAP 처리 순서로 확인했다.

원 승인 무해 시험의 활동 맥락과 빈도 신호를 호스트 인증 실패·악성 행위·침해로 바꾸지 않는다. 기존 접수 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED·AI 검토/운영 조치 권한은 그대로다. 이번 비교는 기존 웹/진단 튜닝을 다시 실행한 것이 아니며 전체 ANALYSIS/TUNE/E2E/Release의 새 PASS가 아니다.

[실행·복구 기록](../04-deployment/AUTH_SNORT_COUNTERPART_EXECUTION_2026-11-29.md), [네 입력 metadata/명령·결과](../../evidence/EV-SNORT-011/summary.json), [정제 경보 metadata](../../evidence/EV-SNORT-011/selected-alert-metadata.json)를 함께 읽는다. 원 PCAP·전체 native 출력과 실패 영수증은 기존 접근 제한 runtime에 보존한다.
