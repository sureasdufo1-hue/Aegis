# 새 웹 관측의 동일 PCAP Snort 기본 경로 비교

Status: PASS — EV-INTEL-044의 원 Sensor PCAP 한 개에 대한 Snort 기본 구성·오프라인 비교·기존 조사/보고서 연결. 전체 상관/E2E/릴리스는 미인수다.

## 원본과 실행

입력은 실제 제어된 Lab HEAD1회에서 보존한10패킷/1234B의 Sensor PCAP이다. SHA5a7ff98399e0f62cd481182d5faff7d75611806f5c46b1f3644b771d3385e0d9를 host/guest에서 확인하고 EOF·caplen=wirelen10개를 검사했다. 원본을 정규화하거나 체크섬을 수정하지 않았다. 이번에 새 HTTP 요청·live 캡처·Snort live 인터페이스·모델·ELK 실행은 없다.

기존 기본 /usr/local/etc/snort/snort.lua·snort_defaults.lua·rules/9100-local.rules를 읽고 고유 root0700 recovery 디렉터리에 서로 다른 inode의600 사본을 확보했다. 원 bytes를 host에도 수신해 SHA/전체 bytes를 확인했다. config·rules는 repository source와 일치하며 원 세 파일의 inode/size/mtime/hash는 전후 동일하다. Snort 소스·구성·규칙·설치 권한은 수정하지 않았다.

첫 시도는 최소권한 UID65534로 바이너리를 실행하려다 설치 경로의 접근 권한에 막혔다. Snort exec 전 PermissionError·빈stdout·BLOCKED 영수증과 복구 사본을 보존했다. root가 실제 필요하다는 기존 기본 운영 절차에 맞춰 실행 문맥만 정정했다. UID65534 접근을 열거나 설정을 임시 대체하지 않았다.

두 번째는 고유 transient systemd 단위3개에서 UID0/capabilities0·NoNewPrivileges·읽기 전용 시스템·private network·소유 work만쓰기·CPU30초/Memory1GiB/swap0/FSIZE8MiB/CORE0를 요청했다. 각 child wrapper가 실제 UID/CapEff0/NoNewPrivs1·prefix/config의RO·부모와 다른net namespace를 확인한 뒤 Snort를 exec했다. 요청한 모든 systemd limit을 별도 property snapshot으로 독립 인수했다고 확대하지 않는다. 세 명령 종료 후 실제 LoadState=not-found/MainPID0을 관측했다.

기본 /opt/soc-lab/snort-3.12.2.0/bin/snort·--daq pcap·동일 prefix/lib/daq·canonical config를 사용했다. native -V는Snort3.12.2.0/libDAQ3.0.27을, -T는661개(사용자14+builtin647)/경고0을 보고했다. 이어 같은 설정의 -r/alert_json은원본10개 analyzed·target1·기타0, 세 명령exit0이다. --lua/include-path/live-i/checksum-bypass는 사용하지 않았다. Suricata MainPID1605/active와 부모 network namespace는 동일했다.

## 대조 의미

Snort1:9100010:5 한 경보의 10.77.20.20:48555→10.77.30.20:80 및 패킷 시각11/30-17:31:19.879007이 같은 PCAP·Suricata9010001r3의 시각/tuple과 맞는다. 이는 동일 인공 UNION SELECT 표식의 엔진별 규칙 반응 비교이며 실제 SQL 실행·무단 접근·Nikto 실행·침해·차단의 판정이 아니다. action=allow는 passive offline logger의 값이며 방화벽 허용/차단 결과가 아니다.

Snort logger의 pkt_gen=stream_tcp/pkt_num5/b64_data122B는 재조립 inspection header 기록이다. 입력 원 HTTP 프레임255B나 단순 PCAP5번째 패킷 전체와 동일시하지 않는다. analyzed10과 재조립4를 포함한 내부packets14도 구분한다. 이 logger payload로 원 URI 전체를 카빙했다고 주장하지 않는다. 원 URI·표식은 EV-INTEL-044의 보존 원 PCAP에서 확인한 것이다.

## 업무와 보고서

실제 CUA에서 업무da1d3daa-a874-4446-a591-e420bf703244에 결과/실패·현재 한계를 추가해 개정3/WAITING으로 보존했다. 원 observation/context·NOT_VERIFIED·침해UNRESOLVED·조치/승인0을 유지했다. 기존69개 journal 레코드는 동일하고 새 개정1개만 추가됐다. 기존9528B 보고서 SHAedd0d6a4…는 같고, 새 실제 버튼 다운로드는10794B/SHA6132c510fc201e72330e37ae28a325d885e94de0a0c6ecdbfbad58d2b151c819다.

최초 보고서 문자 비교는 Markdown 구두점 escape를 고려하지 않아 FAIL이었다. 같은 파일에서 기존 _md로 비교해 확인했고 새 실행/다운로드로 실패를 지우지 않았다. 원 Snort 첫 시도·앞선 PCAP 차이/실패·원 보고서는 보존한다.

현재 상관 후보 양성은BLOCKED, 새 ELK 전달·모델 생성·전체 Snort catalogue/공격 성공·전체 E2E/Release는 미인수다. 이번 단일 비교로 정식 게이트를 승격하지 않는다. 승인 VMware·모델·고정 버전과 기존 기록을 유지한다. 새 검증 프레임워크·상시 서비스는 추가하지 않았다.

Evidence: [EV-SNORT-013](../../evidence/EV-SNORT-013/metadata.md). Git main / 기반24406dd / 실행 기록 커밋 참조.
