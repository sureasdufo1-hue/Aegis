# 중립 UA 관측 규칙 운영 배포와 실제 조사 연결

Status: PASS — 두 규칙 추가·선택한 통제 요청5건·원문 해시 연결·대표 업무 보고서·소유 세션 종료 범위. 전체 튜닝/E2E·침해 인수는 아니다.

## 운영 반영

현재 활성6개 규칙 파일을 읽었을 때9000010/11은 모두 없었고9010001r4는 앞선 배포대로 존재했다. 저장소 `suricata/rules/9000-network-recon.rules`의 중립 UA9000010/11r3 두 행만 활성 `/etc/suricata/rules/9000-recon-validation.rules`에 추가했다. 저장소 파일 전체를 운영 파일에 덮어쓰지 않았다. 대상730→1360bytes, SHA256 `fe028d8069a46bb9a591fd29bfbe3a357a91fd22bf588805258ba7096c7f99c7`→`d0630dccfba1a8203ce3a310c7f4446c80f6864a189677d9eb4a9fa97cd6ddea`다. UID0/GID110/0644 유지, 다른5개 규칙 파일·YAML·웹rev4는 유지했다.

Guest `/var/tmp/soc-ua-live-deploy-20261201-01`과 호스트 private 사본에 원 규칙·설정을 보존하고 SHA를 확인했다. 활성6파일의 정확한 사본을 사용하는 기존 전체 후보 검사 경로로 Suricata8.0.6 native-T exit0을 확인했다. 임시 검사 단위 종료는 MainPID0/LoadState=not-found였다. 기존9000005 SYN 방향과 읽기 전용 검사 환경의 Hyperscan cache 경고는 그대로 남았다.

같은 프로세스의 PID·시작tick·실행파일·설정·전체 규칙 해시를 확인한 뒤 원자적 append와 pidfd SIGUSR2 한 번을 수행했다. 서비스 재시작과 suricatasc 실행은0이다. PID1605/active 유지, reload 로그19:07:48→19:09:00 UTC, 이후 EVE last_reload19:08:58.599151+0000/rules_loaded52611/failed0/skipped0을 확인했다. 이전 stats52609도 원본에 남겨 새 결과와 구분한다. cache overwrite 경고는 해결한 것으로 표시하지 않는다. 원복은 실행하지 않았다.

## 신규 실제 트래픽

2026-11-30 19:09:39 UTC에 Attacker10.77.20.20→Victim10.77.30.20:80 HEAD5건을 전송했다. 모두HTTP200/body0이다. UA 문자열 Nikto/ffuf와 UNION SELECT는 직접 구성한 무해 시험 표식이다. 실제 Nikto·ffuf 도구를 실행하거나 SQL을 실행한 증거가 아니다.

|사례|출발port|선택 SID/rev|
|---|---|---|
|일반 UA·일반 URI|56935|없음|
|Nikto UA·일반 URI|59957|9000010r3 1건|
|Nikto UA·SQL URI 표식|47149|9000010r3·9010001r4 각1건|
|ffuf UA·일반 URI|54849|9000011r3 1건|
|ffuf UA·SQL URI 표식|59685|9000011r3·9010001r4 각1건|

이는 선택한 세 SID의 건수다. 같은 전체 트래픽에 발생한 다른 관리 규칙 경보를 삭제하거나0건으로 주장하지 않는다.

Sensor ens38와 Victim ens33에서 원본 PCAP 각6038bytes/50records를 얻었다. tcpdump는 둘 다 exit0/50captured/50received/drops0이다. 전체 EOF·snaplen 내 inc_len=orig_len, 요청 방향25프레임의 바이트 일치를 확인했다. Sensor monitor NIC L3는 없다. 응답까지 동일하다는 주장이나 PCAP 재작성은 없다.

|원본|SHA256|
|---|---|
|Sensor|`24d7b2efb9134f4b8c5ec0af69627d28deadc46d9efb94895875f7695d62e571`|
|Victim|`2d5e69b9e3c9380b401b99df2bf09ae5759b50e4abdccdb161b4cc282d49bac6`|

## 상관분석과 수신 연결

새 EVE에서 선택한6경보를 원래 시각·주소·GID1·SID·rev로 기존 parser와 별도의 기존 CorrelationEngine 인스턴스에 입력했다. UA4경보는 Generic Security Activity/ATT&CK 없음, SQL2경보는 기존 초기접근 분류였다. 후보0·원 경보6개 창 보존·입력 불변을 확인했다. 전체 운영 스트림이 자동으로 이 엔진에 연결됐거나 모든 상관경보가0건이라는 주장은 아니다. parser 출처UNKNOWN을 임의로 RUNTIME으로 바꾸지 않았다.

Manager에서도 같은 timestamp·주소/port·SID/rev로6건을 찾았다. UA4건은100100/level3/mitre없음, SQL2건은100102/level10이다. 같은6개의 LF 포함 Manager 원문 SHA와 유일하게 일치하는 ES 문서6개를 기존 TLS reader로 확인했다. 문서 ID·원문 SHA·원 레코드 bytes는 `elk-chain-summary.json`에 보존한다. ONLINE 수신이며 Manager 기록시각과 ELK 수신시각을 구분한다.

실제 Kibana Discover에서 Agent001/100100/수신19:10:20~35Z를 조회하면9문서였다. 이9건 전부를 UA로 세지 않았다. 기존 KQL에 요청 방향 source.ip10.77.20.20을 추가하면 UA 원문 해시에 일치하는4문서를 표시했다. UI에서 SID/rev를 새로 채워 넣지 않았고 별도 Manager/EVE 대조에서만 규칙 신원을 확인했다.

대표 문서 `7d71fb9b68e73a45891b3a97d430da4366c955bd2a5e37642bc57085b8b945b0`/원문SHA `ac26a9693e26e1b5ce71eb3c6fb14d27353814aafbee2a1aa8c7b165287e5019`를 실제 콘솔로 업무 `0ea51157-b89e-4c09-911f-ac48973575b0`에 등록했다. 통제된 배포 확인만 revision2/CLOSED로 기록하고 업무 부록을 브라우저로 내려받았다. 원천 NOT_VERIFIED·원 판정 UNRESOLVED·accepted=false·작성자LOCAL_SELF_REPORTED를 유지한다. 기존73개 journal prefix가 동일하고 이전 웹 배포 업무는CLOSED인 채 새 업무2기록만 추가돼 총77기록이다. 원 사건·AI·조치 승인은 바꾸지 않았다.

## 실행 종료

ELK는 기존3컨테이너·볼륨·8.19.20으로 별도10분 관측 창을 열고 기존 자원 guard를 유지했다. 기한19:18:26Z 전에 stop-file로 종료해19:13:43.303346Z ENDED/STOP_REQUESTED, runner exit0, 3종 observed_stopped=true를 확인했다. 컨테이너ID·이미지·mount·볼륨·network·port 계약은3개 모두 동일하다. Wazuh3종은 계속 실행 중이다.

유한 reader 콘솔도 exit0으로 종료하고 기본127.0.0.1:8878 콘솔을 복구했다. reader/model은 기본 비활성, ELK 조회는503/UNAVAILABLE이다. 제한 실행이 끝난 Kibana를 현재 실행 중이라고 표시하지 않는다. 기존 FAIL과 suricatasc 무결성 문제는 유지한다.

## Phase Result

Phase: UA 중립 규칙 운영 추가·선택 실측 상관 경계·조사 연결
Status: PASS — 위 명시 범위
Completed: UA9000010/11r3 운영 반영·새 HEAD5건·6경보 보존·6동일해시 ES문서·Discover UA4문서·대표 업무 보고서
Runtime Values: VMware 유지·Suricata8.0.6/PID1605·Wazuh4.14.7·ELK8.19.20
Tests: 전체 후보 native-T exit0·단회reload·paired PCAP·실제 EVE의 기존 상관엔진 입력·Manager/ES/화면·소유 stop-file 종료
Evidence: EV-SURI-021
Issues: 전체 상관 스트림 연결·튜닝/E2E·침해/AI 판정은 미인수, 기존 SYN/cache 경고·suricatasc 문제 보존
Changes: 운영 파일1개에 규칙2행 추가, 새 인프라·모델·영구 검증 도구 없음
Git: 기반b2d8969, 이 문서를 포함한 실제 커밋 참조
Gate: 전체 승격 없음, 이전 FAIL 유지
Next Phase: 실제 조사에 필요한 웹·UA 관측의 관련성 및 근거 한계를 기존 인텔리전스·브리핑 흐름에서 다룬다. Track A 기만은 v3.0 유지.
