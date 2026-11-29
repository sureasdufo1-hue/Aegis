# 운영 auth 규칙 r3 반영과 실제 빈도 관측

2026-11-29 KST. [사전 검토](AUTH_RULE_LIVE_RELOAD_REVIEW_2026-11-29.md)에 따라 기존 VMware/패시브 Sensor/Suricata8.0.6·Wazuh4.14.7·모델/고정 버전을 유지했다. [EV-SURI-017](../../evidence/EV-SURI-017/metadata.md)의 한정 실측 결과다.

## 변경과 실제 결과

기존 운영 `/etc/suricata/rules/9020-auth-validation.rules`374B/SHA43a38dee…을 검토된 저장소 후보1161B/SHA4d98f57c…로 한 번 교체했다. 같은 PID1605에 단회 SIGUSR2를 보냈고01:09:19.187997Z의 reload·52,602 loaded/0 failed/0 skipped·`rule reload complete`를 확인했다. 원본374B·전체 cohort·STATE 사본과 소유권을 보존했고 다른8개 원천 입력은 같다.

이전 원래 guard의 차이는 Gateway5개·Sensor7개의 서비스 PID/시작 측정 leaf뿐이었다. 실제 unit/kernel identity와 원본 SHA를 대조한 뒤 그12개만 정합화해 원래 guard6개를 복구했다. mode/generation/phase·주소/라우팅/NFT/controller·서비스를 바꾸지 않았고, 측정 차이의 원인을 재부팅으로 단정하지 않았다. Sensor v01의 쓰기 전 BLOCKED는 보존했다.

단회 적용의 결과 영수증은 후속 로그 읽기에서 `/var/log`0775를 쓰기 경계로 검사한 탓에 BLOCKED로 남았다. 파일/신호는 이미 적용됐으므로 재시도하지 않았다. 별도 읽기 전용 후행 관측으로 같은 primary/socket·1161B source·전체 guard·재로드 완료 로그를 확인했다. 원 BLOCKED 기록을 수정하거나 삭제하지 않았다.

| 실제 입력 | 임계 전 | 임계 도달 | 후속 확인 |
|---|---|---|---|
| 자격증명 없는 SSH 배너 연결 |4회/대상0|5회째9020001 rev3 1건|같은 tuple/시각의 Wazuh100103/8·현재 콘솔 metadata|
| 무해한 `/login` POST |9회/대상0|10회째9020010 rev3 1건|같은 tuple/시각의 Wazuh100103/8·현재 콘솔 metadata|

이 요청들은 실제 Lab에서 생성한 무해한 시험이다. 로그인 시도/인증 실패·침해를 발생시켰다고 표시하지 않는다. HTTP10개 응답은501이다. 다른 정찰/ET 경보도 존재하며 대상 음성을 전체 경보0으로 확대하지 않는다.

같은 시험을 Sensorens38/Victimens33에서 각각164records·22,217B로 보존했다. TCP checksum 차이79개·인접 순서8쌍을 기록했으며 **원본 동일 SHA/bytes라고 주장하지 않는다.** checksum 필드만 제외한 전체 packet multiset과 방향별 flow 순서가 같다. EVE packet은 실제 Sensor frame37/158에 결속하고 HTTP header156과 body158을 구분한다. 원본 SHA·구조·재조립·시각 한계는 증거 문서를 따른다.

현재 두 관측은 표준8878의 기존 접수 경로로 조사 업무를 만들었다. SSH `cca10089-ae1e-4bf5-952e-7e2be0123455`, HTTP `c984b89b-184b-4603-942c-02fe5b14586f`는 모두 원천 NOT_VERIFIED·침해 UNRESOLVED·조치0이다. 접수를 실측 승인이나 사람/운영 승인으로 취급하지 않는다. 기존 journal19개 행은 그대로 두고 새2개 행만 추가했다.

## Phase Result

Phase: auth r3 운영 반영·실제 두 빈도 경보 연결  
Status: PASS — source/reload·해당 무해한 두 경계·선택 Wazuh/콘솔 metadata만.

### Completed

원본 사본·전체 native 구성 검사·측정12개 정합화·단회 교체/재로드·paired PCAP/EVE·기존 콘솔/조사2건 연결을 확인했다. CLI/서비스 변경 차단 범위를 넘어서 새 lifecycle framework를 만들지 않았다.

### Runtime Values

같은 primary PID1605/boot·AF_PACKET/workers/ens38·52,602/0/0, Gateway/Sensor ONLINE23/fullguard6개. 구성 검사는 별도 root/root sandbox다. 재로드 전후 MemAvailable2,212,096→2,027,568KiB, guest 디스크3,250,569,216→3,224,354,816B였다. 캐시 overwrite 경고는 보존하며 오류0/장기 건강으로 일반화하지 않는다.

### Tests

전체5파일 `-T` exit0·실제 SYN4/5 및 POST9/10·기존 PCAP reader의 전체 record/flow 대조·EVE packet 결속·동일 SID/rev/tuple/시각 Wazuh100103 metadata 조회. 이미 확보한 전체14 offline 시험은 재실행하지 않았다.

### Evidence

EV-SURI-017. 원 영수증·원본 사본·PCAP은 제한 private 경로, 공개 summary는 선택 metadata·hash·native 발췌다.

### Issues

원 적용 영수증의 후속 로그 수집 BLOCKED·이전 FAIL을 유지한다. `suricatasc` 패키지 무결성/소유권·cold-start·전체 auth 상관·AI 품질/지연·튜닝/E2E/Release는 별도 미인수다. 이번에는 실제 인증 공격이나 새 Snort auth 비교를 수행하지 않았다.

### Changes

운영 auth1파일·현재 서비스 측정12개·조사2건·이 실행/증거 문서. 서비스 stop/start·CLI·방화벽·VM·버전·모델 변경0. 소유 capture2unit과 SSH는 정리했다.

### Git

Branch: main. 구현 문맥 d66a409eceda45d0ebc8dc97f7ecebf04aec65d1. 발행 commit은 실제 Git 이력 참조. Push 없음.

### Gate

Gate: 정식14개 원장. Result: 기존10 PASS/4 BLOCKED 유지. 이 한정 결과로 전체 ANALYSIS/TUNE/E2E/PORTFOLIO를 승격하지 않는다.

### Next Phase

같은 두 관측의 명시적 조사 타임라인·별도 분석가 결론을 기존 업무·보고서에 연결한다. 원문 저장 인수나 반복 native 구성 시험을 다시 선행하지 않는다.
