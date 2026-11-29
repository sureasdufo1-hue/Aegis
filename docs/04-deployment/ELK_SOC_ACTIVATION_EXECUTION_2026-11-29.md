# ELK SOC 첫 실측 배포 — 2026-11-29

**IMPLEMENTATION IN PROGRESS.** [ADR024 A](../02-architecture/ADR-024-ELK-SOC-ACTIVATION.md)와 [ADR025 A](../02-architecture/ADR-025-ELK-HOST-PUBLISHING.md)를 적용했다. 실제 Manager 경보 5개의 ELK 저장·제한 reader 조회는 확인했다. Kibana 화면·Discover·기존 조사 업무의 실제 연결과 지속 운영은 아직 인수하지 않았다. 현재 ELK 3종은 승인된 초기 관측 종료로 정지 상태다.

## 적용한 범위

- Elasticsearch·Kibana·Logstash 모두 승인된 **8.19.20 + RepoDigest**를 사용했다. Suricata 8.0.6, Snort 3.12.2.0/libDAQ 3.0.27, Wazuh 4.14.7, VMware·모델·guest망은 변경하지 않았다.
- 전용 Docker bridge `soc-elk81920-published-net`의 실제 비충돌 subnet은 `192.168.240.0/24`였다. Windows 게시 대상은 `127.0.0.1:9201`과 `127.0.0.1:5602` HTTPS다. 일반 bridge의 기본 NAT 출구를 완전한 egress 차단으로 표현하지 않는다. GeoIP 자동 다운로드는 비활성이다.
- 기존 Wazuh Manager 로그 볼륨을 읽기 전용으로 연결했다. 신규 ES에는 허용된 메타데이터·완성 레코드 SHA/길이·결속 ID만 저장했다. 원문·full_log·payload·자유문은 복사하지 않았다. 새 볼륨과 기존 Wazuh/구 ELK 데이터는 보존했다.
- Trial은 실제 활성 상태를 확인했으며 만료는 **2026-12-29T12:09:35.170Z**다. 유료 구매·자동 갱신·영구 FLS 가용성을 승인하거나 입증한 것은 아니다.

## 실측 결과와 판정 범위

| 항목 | 결과 | 객관적 확인과 한계 |
|---|---|---|
| 3서비스 기동·host TLS | PASS | 고정 버전, ES green, Kibana available, Python strict CA/hostname 인증 경로 확인. 화면 인수는 별도 |
| 선택된 실제 경보 전달 | PASS | Manager 완성 LF 레코드 5개 ↔ ES 문서 5개의 SHA/길이·결속 ID·UTC 시각·Agent001·원 규칙/level 일치. 오류 stream 0개는 이 관측 시점의 값 |
| 선택 reader/권한 분리 | PASS | 정확 backing 조회200·미허용 기존 필드 FLS 비노출·다른 stream403. writer effective create_doc=true, index/delete/manage/write=false. 파괴적 권한 시험은 보내지 않음 |
| Kibana 객체 배포·재조회 | PASS | 전용 `soc-lab-live` space에 Data View1·Lens4·Discover search2·dashboard1, 총8개 객체/6패널. 필드/기간/출처 필터 재조회 |
| Kibana 실제 화면·수치·Discover 이동 | BLOCKED | 브라우저의 Lab CA 신뢰 경고. 자동 우회/신뢰 저장소 변경 없이 보존. 객체 존재를 화면 성공으로 대신하지 않음 |
| 기존 업무·보고서의 실제 접수 | BLOCKED | 캐시 기반 서버 어댑터·보고서 부록 구현. 표준8878은 같은 원 구성의 ELK 기본 off로 현재 코드를 반영했으나 ELK reader 활성 전환·실제 접수는 미실행 |
| 회전·재시작 중복·중단·장기 수집 | BLOCKED | 부분 framing/정규화와 실제 전달 근거만 확보. 지속 운영·무손실·exactly-once는 미인수 |

5개 문서는 정상적인 승인 Sensor SSH 로그인/세션 경보이며 악성 활동 증거가 아니다. 원천 profile과 source review는 **NOT_VERIFIED**, accepted alert 집계는 false, 침해 판정은 **UNRESOLVED**다. 실제 전송을 관측한 사실과 원천 적격성·침해·고유 탐지·PCAP·전체 E2E 승인은 구분한다. 이전 매핑 거부 5개는 후속 성공 5개와 원천 SHA가 다르며 성공 건수에 합산하지 않는다.

## 보존한 실패와 수정

1. 최초 ES 기동은 Windows projected secret 권한 때문에 실패했다. UID1000 전용 tmpfs에 제한 권한으로 복사하는 wrapper로 수정했다. CA issuer key는 mount하지 않았다.
2. 내부 `internal:true` bridge에서는 Windows host 게시가 실현되지 않았다. 내부 인증 성공을 host 성공으로 처리하지 않고 ADR025 A 승인 후 전용 일반 bridge를 적용했다. 최초 자동 선택 subnet 충돌은 연결 전 발견해 소유한 빈 bridge만 비충돌 값으로 재생성했다.
3. Python3.13 strict TLS가 기존 leaf/CA 확장 부재를 거부했다. 원 인증서를 사본으로 보존하고 AKI/SKI/KeyUsage를 포함해 재발급했다. 검증 비활성 우회는 없다.
4. 최초 Kibana import의 Lens migration metadata 오류와 Windows 파일 동일성 검사 실패를 보존했다. 해당 경계만 수정한 후 객체8개 재조회를 확인했다.
5. 실제 첫 경보 5개는 pipeline 간 전달/PQ에서 다시 생긴 `@version` 때문에 strict mapping400으로 저장되지 않았다. 생산자와 최종 ES sink 양쪽에서 제거했다. 소유 Logstash 정지 후 native 구성 검사와 같은 ID 재기동을 거쳐 **새로운** 실제 5개가 저장됐다. 처음5개를 복구/재전송했다고 표시하지 않는다.
6. 실행 중 PQ lock으로 실패한 구성 검사와 native helper FFI/framing 초기 실패도 별도로 보존했다. 최종 운영 구성 검사는 `Configuration OK`였다.

## 관측 종료·저장소·보존

관측 창은 `2026-11-29T12:05:06.366864Z` 시작, 승인 종료는 `12:50:06.366864Z`였다. 주기 관측기가 `12:50:15.771185Z`에 종료 조건을 확인했고 `12:50:25.584672Z`에 소유 Logstash→Kibana→ES 정상 정지 명령의 exit0을 기록했다. 마지막 컨테이너 상태는 LS0·Kibana0·ES143(SIGTERM)이다. 이 주기/종료 지연을 정확히45분 이내 정지로 표현하지 않는다.

마지막 표본: ES data **4,774,063B**, host free RAM **15,380,779,008B**, C free **78,355,308,544B**, I free **37,810,204,672B**. 이는 해당 시점 값이며 장기 성장률/용량 보장이 아니다. 1GiB 증가 한도·자원 중단 조건에는 도달하지 않았다. 기존 Wazuh3종은 계속 실행 중이고 새3서비스의 자동 재시작은 비활성이다.

기존 approvals/dual approvals/표준 private 구성/업무 journal/정식 gate 원장은 전후 hash로 별도 대조한다. 이 실행에서는 운영 업무를 새로 저장하지 않았다. 새 ES/Kibana/Logstash 볼륨·offset·실패·원문·복구 사본은 삭제하지 않았다. 정식 **10 PASS / 4 BLOCKED**를 ELK 결과로 바꾸지 않는다.

표준8878의 옛 소유 PID13072/시작11:00:09Z/명령을 재확인하고 정지한 뒤 원 private 구성 그대로 현재 코드를 실행했다. 새 소유 PID19036/exec session48430은 모델 미요청·ELK reader 기본 off다. 실제 `/`200, `/api/elk/{health,events,stats}`503/UNAVAILABLE, event total=null과 no-store를 확인했다. 만료된 별도 ELK 구성으로 우회 활성화하지 않았다. 첫 헤더 관측기의 대소문자 dict 변환으로 기록된 null은 별도 정정 영수증에 남겼다.

## 소스·시험과 실행 경로

실행 소스는 [approved profile](../../infrastructure/elk/approved-profile/README.md), optional host reader는 `dashboard/host_elk.py`, 표준 진입점은 `scripts/run_soc_console.py`다. 옛 `start_elk.ps1`은 활성화를 거부한다. 옛8.17.3 Compose를 새 실행에 합치지 않는다.

소스/합성 검사와 native 결과는 분리한다. Windows 초기163개 결과의2 FAIL/21 SKIP를 보존했으며 수정 영향 묶음은119 PASS/21 SKIP였다. native bundled JRuby의 projection23개는23 PASS/0 SKIP였다. 서버 캐시 기반 조사 어댑터는 최초53 PASS/1 FAIL 후 실패한 fixture 기대값1개를 수정해 해당1개가 PASS였고, Kibana 최종 계약35개는35 PASS였다. 같은 test ID의 재실행 건수는 합산하지 않는다. 시험 통과가 운영 화면/원천 승인/전체 Release를 대신하지 않는다.

후행 callback 경계1개는1 PASS였다. 관련 Python 파일 Ruff의 신규 지적은 정리했으며 `app.py`의 작업 전9개 기존 지적은 동일하게 남았다(새 지적0). 전체 Ruff 성공이라고 표시하지 않는다. 문서/주석·import 정렬을 이유로 서비스나 폭넓은 시험을 반복하지 않았다.

표준 `console.html`/`console.js`의 **수집 로그 → ELK 선택 수신 자료**에 명시 조회·출처 선택·원 Wazuh level·캐시ID 조사 접수를 연결했다. `investigation-work.js`는 ELK scope에만 올바른 수집 화면 복귀/시각 설명을 적용한다. 신규 UI15개는 최초14 PASS/fixture1 FAIL 후 해당 fixture 수정1 PASS였고 두 JS 구문 검사는 통과했다. 브라우저에서 실제 조회 버튼을 눌러 미구성 상태의 **“현재 수치·접수 가능 여부는 미확인”**, 접수 버튼0개를 확인했다. 이는 실제 기본 off 화면만의 확인이며 ELK 양성 화면/업무 접수 성공은 아니다. 이전5행을 UI fixture로 주입하지 않았다.

민감한 runtime 영수증은 Git 제외 `runtime/elk-soc-2026-11-29/`에 보존하고, 공개 근거는 [EV-ELK-001](../../evidence/EV-ELK-001/metadata.md)에 선택 메타데이터·hash만 남긴다. 자격·개인키·원문은 공개 근거에 포함하지 않는다.

## 다음 실행 묶음

현재 창을 연장하거나 자동으로 재기동하지 않는다. 다음 실측은 **동일 볼륨/고정 이미지의 최대30분·ES data1GiB 한도** 한 묶음을 권고한다. 새 Trial 활성화·모델·VM 변경은 없다. 준비된 UI를 표준8878에 반영하고, 사용자가 Lab CA 경고를 직접 처리해 읽기 전용 `soc_elk_analyst`로 로그인한 뒤 같은 기간의 패널·Discover·선택 이벤트 조사 접수/보고서를 확인한다. 보존5개는 역사 자료로 조회하고 새 경보와 별도 표시한다. 원천 승인·회전/중복·지속 운영은 확보한 근거만 판정한다.

ADR024의 **“첫 native 인수는 최대45분”** 및 ADR025의 **“관측 종료 … 연장하지 않는다”**에 따라 다음 native 창은 별도 승인이 필요하다. 구현과 원본 보존에는 추가 승인을 요구하지 않는다.

## Phase Result

Phase: ELK SOC 첫 native 배포 및 선택 메타데이터 전달  
Status: **BLOCKED** — 전체 관제 대시보드 인수 기준

- Completed: 고정3서비스·선택5개 전달/대조·제한 reader/FLS·Kibana8객체·시간창 종료/볼륨 보존.
- Runtime Values: 위 exact 버전·bridge/subnet·Trial·시각·자원 표본 참조.
- Tests: 소스/합성과 native 결과를 위 범위로 분리.
- Evidence: EV-ELK-001 및 제외된 private 영수증.
- Issues: 브라우저 CA 신뢰, 실제 업무/보고서 접수, 지속/중단/중복 인수 미완료.
- Changes: ADR024/025 승인 범위만 반영; 기존 VMware·고정 모델/IDS/Wazuh·정식 gate 보존.
- Git: Branch `main`, 구현 당시 기준 HEAD `fca86d07ffec3c0abfe70b59e5dcfc98230b541b`; 이번 변경은 미커밋. 기존 다수 작업 파일과 분리 검토 필요.
- Gate: 전체 ELK 대시보드 **BLOCKED**; 정식 SOC 원장은 변경하지 않음.
- Next Phase: 화면 연결 구현 완료 후 별도 승인된 bounded native 창에서 실제 화면/조사 흐름 확인.
