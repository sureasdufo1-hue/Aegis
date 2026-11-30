# 웹 규칙 rev4 운영 반영과 신규 경보 연결

Status: PASS — SID9010001 한 규칙의 운영 반영과 아래 통제된 두 요청의 추적 범위만. 전체 프로젝트·튜닝·침해 판정의 PASS가 아니다.

## 실제 변경

기반 d3aa358의 중복 `http.uri` 제거와 rev3→4를 Sensor의 `/etc/suricata/rules/9010-web-validation.rules` 한 행에 원자적으로 반영했다. 다른 운영 규칙 5개와 YAML·실행 바이너리·VMware 구조·고정 버전은 유지했다. 대상 파일은 2998→2988bytes, SHA256은 `b5382a3dbf8df0523cd1b739103e310beb4cdc4c317d35409628b3d3cd07b049`→`e4a646f2c26dfdd2a37c63b95180d733cceb054ac1584e724473528fd1f0224a`다. root/그룹110/0644를 유지했다. UA9000010/11 변경은 이번에 배포하지 않았다.

Guest의 root 전용 복구 디렉터리 `/var/tmp/soc-web-r4-deploy-20261201-01`·`-02`와 호스트 private 사본에 원 설정·규칙을 보존하고 SHA를 대조했다. 원복 helper는 준비했지만 실행하지 않았으므로 원복 시험 PASS를 주장하지 않는다.

첫 격리 설정 검사는 관리 규칙 경로 접근 문제로 native exit1이었다. 운영 권한을 느슨하게 만들지 않고, 활성 6개 파일 45,360,505bytes의 정확한 사본과 후보 설정으로 다시 검사해 native exit0을 확인했다. 소유 임시 단위는 종료 후 not-found/MainPID0이었다. 기존 SYN 방향 경고와 읽기 전용 검사 환경의 Hyperscan cache 쓰기 경고는 남아 있으며 전체 설정이 경고 0이라는 뜻은 아니다.

실제 서비스의 ExecReload는 `/bin/kill -USR2 $MAINPID`였다. PID·시작 tick·바이너리 확인 후 pidfd로 SIGUSR2를 한 번 전달했다. `suricatasc`는 실행하지 않았으며 기존 무결성 문제를 해결한 것으로 표시하지 않는다. 서비스 재시작 없이 PID1605/active를 유지했다. 첫 105초 관측은 PENDING으로 보존했고 재신호를 보내지 않았다. 이후 로그의 18:46:42→18:49:09 UTC reload 완료와 EVE의 rules_loaded52609/failed0/skipped0을 확인했다. 약147초는 로그 시각 차이이며 성능 보장값이 아니다. native cache 덮어쓰기 경고도 보존했다.

## 새 실제 요청과 패킷

2026-11-30 18:50:39 UTC에 승인된 Attacker10.77.20.20→Victim10.77.30.20:80으로 HEAD 두 건을 보냈다. 두 요청 모두 HTTP200/body0이며 User-Agent는 `SOC-Lab-RuleDeployment/1.0`이다. 양성 요청 문자열은 인위적으로 만든 무해 시험 표식이며 SQL 실행·Nikto 실행·침해 증거가 아니다.

|요청|출발 port|대상 SID9010001 결과|
|---|---|---|
|`/index.html?lab=deploy-r4-normal-20261201-01`|48815|0건|
|`/index.html?lab=deploy-r4-marker-20261201-01&q=UNION+SELECT`|44743|1건, rev4|

Victim ens33와 Sensor ens38에서 각각 실제 PCAP2415bytes/20records를 확보했다. tcpdump 두 프로세스 모두 exit0/20captured/20received/drops0이고 전체 EOF·snaplen2048 내 inc_len=orig_len을 확인했다. 요청 방향 10개 프레임은 바이트 단위로 일치했다. 전체 PCAP SHA는 다르며 응답까지 동일하다고 주장하거나 원본을 재작성하지 않았다. Sensor monitor NIC에는 L3 IP가 없다.

|원본|SHA256|
|---|---|
|Sensor|`1d64d4d91d5d25c6b8a0905cd386135cd80f31d1e84ad7bd301e859233990327`|
|Victim|`40994d2df98cb884751cb02497312005e01691a542c5d9c733b38d427cae3f81`|

## EVE→Manager→ELK→실제 화면→업무 보고서

Manager 경보 `1796064641.455996`은 Agent001, Wazuh100102/level10이다. EVE와 timestamp·주소/port·SID·rev가 일치했다. LF 포함 Manager 기록3424bytes의 SHA는 `ae5a4d3b7e045a522cc7453e7b6d64e08e55cfe586aaa65776ed85b959063af3`다. EVE와 Manager 전체 원문의 바이트 동일성은 주장하지 않는다.

기존 표준 ELK 실행기로 동일 컨테이너·볼륨·8.19.20을 제한 기동했다. ONLINE 수신 문서 ID는 `d4d9f5be552b6916a7a449a0e239a6caa53614790aa270c3b7ee9c7579ab395b`, backing index는 `.ds-logs-wazuh.alert-default-2026.11.29-000001`이다. Manager 기록시각18:50:41.115Z와 ELK 수신18:55:40.456018973Z를 구분한다. 기존600초 온라인 한도 내 수신이며 역사 시각을 새로 붙이지 않았다.

실제 TLS reader와 로그인된 Kibana Discover에서 수신18:55:35~45Z/Agent001/100102 필터의 문서1건, 같은 ID·원 레코드 SHA를 확인했다. ELK 사본에는 SID/rev·원 Manager ID·네트워크 발생시각·port가 없으며 이 값을 채워 넣지 않았다. rev4 결속은 별도 EVE·Manager 자료와 원 레코드 해시 대조에서 온다.

실제 콘솔에서 업무 `c7f008c2-616a-43cb-9ff2-3ab3d498c557`을 등록하고, 통제된 배포 확인만 종료한 revision2/CLOSED를 저장한 뒤 업무 부록을 브라우저로 내려받았다. 기존 journal73개는 동일한 prefix로 보존되고 새 기록2개만 추가됐다. 작성자는 LOCAL_SELF_REPORTED, 출처 NOT_VERIFIED·원 판정 UNRESOLVED·accepted alert=false이며 AI 검토·조치 승인을 생성하지 않았다. 업무 종료는 원 사건의 침해 판정 완료를 뜻하지 않는다.

## 종료와 남은 범위

기한19:03:27Z 전에 표준 실행기의 `--stop-file`을 요청했다. ENDED19:00:52.686360Z/reason STOP_REQUESTED, runner exit0, 세 서비스 observed_stopped=true를 확인했다. ES 컨테이너 exit143은 정상 종료 신호 결과이며 runner exit0과 구분한다. 기존 컨테이너 ID·이미지·볼륨·mount·network·port 계약3개는 전후 동일하고 Wazuh3개는 계속 실행 중이다. 이전 Ctrl+C 종료 FAIL은 보존한다.

유한 reader 콘솔도 stop-file로 exit0 종료하고 기본 콘솔127.0.0.1:8878을 복구했다. 기본 ELK/indexer reader와 모델 호출은 비활성이며 ELK 조회는503/UNAVAILABLE을 반환한다. 정지 상태를0건 또는 현재 정상 수집으로 표시하지 않는다. 현재 Kibana는 제한 실행 종료로 정지 상태다.

## Phase Result

Phase: 웹 규칙9010001r4 운영 반영·선택 신규 요청 추적
Status: PASS — 명시한 배포·두 요청·동일 해시 문서·업무 보고서·정상 종료 범위
Completed: 단일 규칙 반영, PID 유지, 정상0/표식1, 실제 Discover1건, 업무 부록 보존
Runtime Values: Suricata8.0.6/PID1605, ELK8.19.20, Wazuh4.14.7
Tests: full candidate native-T exit0, 실제 PCAP2개, EVE/Manager 필드 대조, ES/GUI 해시 대조, stop-file native exit0
Evidence: EV-SURI-020 및 private hash manifest
Issues: 기존 설정/reload 경고·suricatasc 무결성 문제·전체 튜닝/E2E·침해/AI 판정 미완료
Changes: guest 규칙 한 행, 실행 문서와 증거; 새 검증 프레임워크 없음
Git: 기반 d3aa358; 이 문서를 포함한 실제 커밋 참조
Gate: 전체 게이트 승격 없음, 기존 FAIL 유지
Next Phase: 중립 UA 규칙9000010/11의 운영 반영 필요성과 기존 상관분석 경계의 실측 연결을 한 묶음으로 진행한다. Track A 기만은 v3.0으로 유지한다.
