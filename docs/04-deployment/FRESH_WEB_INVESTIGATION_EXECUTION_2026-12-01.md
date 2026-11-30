# 새 Lab 웹 관측의 실제 조사 연결

Status: BLOCKED — 상관 후보 양성/해당 접수는 후보0으로 미인수. 단일 웹의 실제 패킷→EVE→Wazuh 수신→조사·인텔리전스·보고서는 아래 범위PASS다. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

## 실행 범위

2026-12-01 KST/UTC11-30, 고정 SSH 호스트 키와 주소를 확인한 기존 VMware4VM만 사용했다. Sensor Suricata8.0.6/PID1605/active, 실제 AF_PACKET ens38·L3주소 없음, Victim ens33/10.77.30.20·80리스너와 Attacker10.77.20.20을 관측했다. 기존 root transport의 SHA를 확인해 재사용했고 모든 SSH lifetime의 close 오류는0이다. 모델·ELK 기동·규칙·VM/방화벽·버전 변경은0이다.

애플리케이션 시험은 실제 HTTP HEAD1회다. /index.html의 쿼리에 corr-20261201-01/UNION+SELECT를, User-Agent에 SOC-Lab-SYNTHETIC-TEST Nikto 표식을 넣었다. 이는 허가된 인공 패턴 입력이며 SQL 문 실행·Nikto 프로그램 실행·인터넷 공격이 아니다. 10.77.20.20:48555→10.77.30.20:80, UTC17:31:20.007807~17:31:20.012374, HTTP200/body0을 관측했다. SSH 관리 연결을 애플리케이션 시험 요청 수에 섞지 않는다.

## 수집 실패와 패킷 근거

첫 캡처 시도는 운영 규칙을 /etc/suricata/rules/9000-network-recon.rules로 가정해 Sensor helper가 시작 전에 실패했다. 준비 확인을 통과하지 못해 HTTP 요청0이며 Victim tcpdump는24B/0패킷·exit0으로 종료됐다. 이 BLOCKED·stderr·빈 원 PCAP과 lifetime을 보존했다. Suricata YAML의 실제 rule-files를 읽어 경로·파일 hash·대상 규칙을 확인하는 두 번째 수집으로 정정했다. 트래픽을 성공할 때까지 반복하지 않았으며 두 번째 수집에서만 HTTP1회를 보냈다.

Victim/Sensor tcpdump의 listening을 각각 확인한 뒤 요청을 보냈고 두 캡처는10패킷/1234B·exit0·EOF완전·caplen=wirelen이다. Sensor SHA5a7ff98399e0f62cd481182d5faff7d75611806f5c46b1f3644b771d3385e0d9, Victim SHA4de9fc4caee5f29620ab8338bca00e381bb39b49f7486a143d400cf37d0ba9a8. 원 PCAP을 수정하지 않았다.

전체 프레임 byte equality는FAIL로 남겼다.10개 중 응답5개는 TCP 체크섬2바이트(offset50/51)만 달랐고 요청5개는 완전히 같았다. Sensor의 IP/TCP 체크섬은10개 모두 유효했다. Victim ethtool에서 TX checksum/generic·TSO가on임을 관측해 송신 offload와 일치하는 차이로 해석한다. offload 설정은 변경하지 않았으며 전체 byte 일치를 PASS로 바꾸지 않는다. 인공 표식을 담은 요청 프레임은 양쪽에서 동일하고 Sensor PCAP 시각이 EVE 원천 발생 시각과 정확히 일치한다. 이 요청의 패시브 가시성 범위만 인정한다.

## 탐지와 실제 수신

같은 요청의 source EVE alert9010001r3와 http 기록을 flow2007586270086232·tuple·표식으로 확인했다. 원 alert 행 SHA59d5db499ed4a051c97f3a4d899b8c06be6c482d5dc9fdc2583bb195aaede632. 서비스 PID1605를 유지했고 소유 캡처 ready 파일은 제거됐다.

현재 reader는 실제 Indexer의 Manager1796059881.346333/document2g-CLaIB88Lf9FBi9AKt/100102 level10을 반환했다. 원 EVE와 공개 projection의 src/dst/port/SID/rev/signature/발생시각을 대조했다. 최초 비교는 공개 DTO에 없는 flow_id까지 읽어 KeyError로 실패했다. 같은 원 응답에서 제공 필드만 대조했고 flow_id의 SIEM 공개 대조·Manager raw byte equality는 미검증으로 남겼다. 직접 raw 저장/재조회 인수를 다시 수행하지 않았다.

UI의 정확한15분 창에는3개가 있었지만 그중17:27의stream 경보를17:31의이 HEAD가 만든 경보로 합치지 않는다. Python banner 수신도 별도 정보성 기록이다. 현재 상관 후보는0이다. 실제 활성 rule-files의9000-recon-validation.rules에는9000010이 없었다. canonical UA 규칙이 있다는 이유로 로드·스캐너·정찰 단계를 가정하거나 규칙을 추가해 후보를 강제로 만들지 않았다. 이 신규 상관 양성/20f12b8의 후보별 접수 UI는 미인수다.

## 조사·보고서

실제 CUA 화면에서 선택 웹 관측 obs-aaa4d039f8c7574ed20fff42d4b6625660e593781aaadd6dbadb040b2c94de4e를 접수했다. 업무da1d3daa-a874-4446-a591-e420bf703244, 개정1→2/WAITING. 인공 입력과 실제 관측·유효 표식 탐지·SQL/침해 미확인, 상관0·모델0·Snort/ELK 새 전달 미검증을 별도 사유로 저장했다. 원 context SHA2e1cd934dea8ce161b33377e256614bc932f04e2223162539d2454abf9584438과 원천NOT_VERIFIED/침해UNRESOLVED를 유지한다. 이는 독립 원천 승인/자동 admission이 아니다.

인텔리전스 화면의 등록 soc-victim 주소 후보와 과거3사례, 미확인을 확인했다. 과거 BENIGN·현재 자산 신원/제품/CVE 영향·과거 AI 검토를 새 관측의 확정 사실로 옮기지 않았다. 새 모델 호출은0이다. 실제 버튼으로9528B 보고서를 내려받았고 SHAedd0d6a4a942c9f022decb18fe3345d825b8740d4d130315c8e3f100a8d7c2df를 확인했다.

기존67 journal 레코드는 동일하고 이 새 업무2개정만 추가돼69개다. 조치/승인 요청/원 판정 변경은0이다. 원 FAIL·리더 기한·정식 게이트·승인 구조/고정 버전을 유지한다. 같은-run 상관·Snort·ELK·AI·전체 E2E/릴리스를 이 한 웹 사례로 대체하지 않는다. 이번에 신규 소프트웨어 시험 체계·상시 수집 도구를 추가하지 않았고 private one-shot 수집/원 영수증만 보존한다.

Evidence: [EV-INTEL-044](../../evidence/EV-INTEL-044/metadata.md). Git main / 기반4980bca / 실행 기록 커밋 참조.
