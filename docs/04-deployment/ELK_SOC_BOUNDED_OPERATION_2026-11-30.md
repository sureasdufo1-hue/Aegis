# ELK 동일 구성의 유한 운영 세션 — 2026-11-30

**IMPLEMENTATION IN PROGRESS.** operation01에서 같은 ELK 3종의 기동, 새 정상 인증 자료 5건의 제한 조회, 활성 수집기 화면과 Kibana 자동 갱신의 한정 양성을 확인했다. 파일 영수증을 작성자가 읽은 사실과 root의 실제 CUA 관측을 구분한다. **8시간 전체 운영·장기 무손실·최종 정지/복귀·전체 목표는 미인수**다. 이전 준비 초안은 변경 전에 create-only 사본으로 보존했다.

## 권한과 시간의 구분

사용자는 [프로젝트 완성까지 같은 baseline에서 계속 진행할 권한](ELK_SOC_FOLLOWUP_AUTHORIZATION_2026-11-29.md)을 제공했다. **8시간은 사용자가 직접 선택한 시간이 아니다.** 활성 목표 아래 root 에이전트가 선택한 유한 Lab 작업 세션이다. 영수증도 `ROOT_AGENT_SELECTED_FINITE_8H_UNDER_EXISTING_CONTINUATION_AUTHORITY`, `user_explicitly_selected_eight_hours=false`로 구분한다.

이전 window03은 종료 기한을 유지한 채 UTC **2026-11-29T22:50:51.766369**에 소유 3종 stop 명령 exit0을 기록했고 원 표준 구성을 복귀했다([EV-ELK-007](../../evidence/EV-ELK-007/metadata.md)). 실제 ES 종료 코드는143이었다. 이번 세션은 그 30분 창의 소급 연장·과거 실패 재판정이 아니다.

새 작업 창의 기록된 기준은 UTC **2026-11-29T23:03:12.265344~2026-11-30T07:03:12.265344**(KST **11월30일08:03:12~16:03:12**)다. 종료 예정은 관측 완료를 뜻하지 않는다. 별도 guard launch 영수증은 PID14172와 선택 guard SHA를 기록한다. 후행 startup 영수증에서는 guard 프로세스 경로·같은 ID를 확인했고 마지막 표본 간격은 약10.13~10.31초였다. 이는10초 sleep과 명령·스케줄링 비용을 포함한 관측이며 실시간 상한 보장이 아니다. 최종 정지·원 구성 복귀는 아직 NOT VERIFIED다.

## 유지한 구성과 중단 경계

[ADR-024](../02-architecture/ADR-024-ELK-SOC-ACTIVATION.md)·[ADR-025](../02-architecture/ADR-025-ELK-HOST-PUBLISHING.md)의 동일 ELK 8.19.20 3종, exact container ID·image digest·보존 볼륨·TLS·전용 계정·승인 bridge를 유지한다. 외부 연결은 기존 loopback HTTPS9201/5602이며 새 ingest 포트가 없다. VMware·3개 논리 망·패시브 Sensor·Suricata/Snort/Wazuh·승인 모델 pin은 바꾸지 않는다.

- 메모리 limit은 ES6GiB / Kibana2GiB / Logstash3GiB, 합계11GiB다. host 가용 메모리와 합산해 새 용량으로 표현하지 않는다.
- ES 데이터의 관측 상한은 **총1GiB**다. guard가 실제 디렉터리 크기를 관측하며 강제 volume quota나 무손실을 보장하지 않는다.
- 가용 RAM<5GiB·C 여유<30GiB·I 여유<15GiB·ES 상한 초과·종료 기한 도달 시 이번 exact 소유3종만 정지한다. guard 크기 관측 실패도 정상0으로 바꾸지 않는다.
- 인증·원문 노출·범위 위반 시 새 작업을 중단한다. 자동 restart/pull·무제한 실행·유료 구매·Trial 재활성화/자동 갱신·관리망 노출 확대는 없다.
- 원 Wazuh 로그는 기존 볼륨에 보존하고 ES에는 허용된 metadata와 원 레코드 hash만 전달한다. `event.original`/full_log/payload·자격·개인정보·full UnifiedSecurityEvent 또는 원문 manifest 인수로 승격하지 않는다.

## 실제 준비에서 확인한 사실

`preparation-01.private.json`의 관측 완료 시각은 UTC **23:01:49.741661**다. 새 서비스 기동·이벤트 조회·SSH·모델·업무 POST·원 source 쓰기는 이 준비 영수증에서 모두0이다. 기동 전 자원 관측은 UTC23:01:25.902757이며 RAM21,528,109,056B / C77,678,526,464B / I37,810,204,672B 여유로 admission을 충족했다. 이는 그 시점의 관측이며 8시간 전체 자원 보장이 아니다.

같은 소유3개 컨테이너는 사본 전후 stopped였다(ES143 / Kibana0 / Logstash0). Wazuh Manager·Indexer·Dashboard4.14.7은 Running으로 관측됐지만, 이 상태만으로 통합 수집 건강을 PASS로 판정하지 않는다. 같은 Compose의 quiet 구성 검사는 exit0이었다.

| readonly cold 사본 | 바이트 | SHA-256 |
|---|---:|---|
| ES 데이터 | 5,222,400 | `1c661a64d54032daa95dae11b662137a01e985638bac49f26fbab1471137495d` |
| Kibana 데이터 | 10,240 | `9faaafdd8472baf7cb081afaf2b8f672d96824898845067aff1094f2bfdf8552` |
| Logstash 데이터 | 67,123,200 | `68bf81fc82c7dfca226139ecf2d76981f47a3347332300eb20d0df76deaaeac3` |

3개 helper는 exit0, 원 볼륨은 readonly, 복원 실행은false다. tar 바이트 확보와 native 복원 성공을 구분한다. 기존 표준 구성·업무 원장은 준비 사본을 참조하며 이번 문서 작업에서 반복 조회·수정하지 않았다.

ES start 명령은 UTC23:03:16.401069에 exit0·automatic_restart=false였다. 이 명령 결과와 별도로 후행 영수증에서 TLS ES green, Kibana HTTP200/available, 기존 active Trial·원 만료와 자격 변경0을 확인했다. readiness 확인용 배포 관리자와 제한 콘솔 reader의 역할을 혼합하지 않는다. Logstash는 native `-t` exit0/Configuration OK 후 같은 ID로 기동했다. UTC23:08:03.457106 startup 영수증은 **같은 exact ID·고정 digest의 3종 Running**을 기록하며, 계속 수집·8시간 완료와 stop 동작 인수는false다.

root가 표준8878을 이번 유한 operation 구성으로 전환했고 session60544·모델 미요청 상태를 확인했다고 보고했다. 작성자는 콘솔·서비스를 재기동하거나 API를 추가 호출하지 않았다. 실제 새 자료 전달은 아래 별도 영수증으로 확인한다.

## 새 정상 입력과 화면 확인의 범위

새 고정 single-Sensor worker가 실제 한 번 실행됐다. 기존 host key 파일 hash·실제 Sensor key pin과 `RejectPolicy`를 확인하고, 사용자 제공 자격은 숨김 입력과 메모리에서만 사용했다. 고정 목적지는 Sensor10.77.10.20:22, 명령은 UTC `date` 하나였다. 결과 영수증은 연결/명령 각1회·자동 재시도0·인증true·exit0·stderr0·로컬 연결 종료true·서비스/모델/공격 변경0·자격 값 저장false다. Sensor 응답 시각은 **2026-11-29T23:09:46Z**, 종료 영수증 시각은 **23:09:46.612748Z**다.

이 정상 입력은 [EV-ELK-004](../../evidence/EV-ELK-004/metadata.md)의 UTC15:12 자료를 새 결과로 사용한 것이 아니다. 새 원천 hash 집합과 기존 EV004 선택 자료의 중복은0이다. 정상 인증을 공격·침해로 해석하지 않는다.

UTC23:09:25.504324 baseline 영수증에서는 보존 기간5건 조회 후 독립 runtime HTTP200/AVAILABLE을 읽고도 기존 업무 source binding이 **CURRENT**로 유지됐다. 이벤트 접수 캐시와 독립 관측 경로가 섞이지 않는 한정 사실이며 원천 검토 승인이 아니다. 새 입력 전 현재 구간은 CONNECTED/0건이었다.

이후 **UTC23:09:29.260330~23:12:58.841805, event.ingested, NOT_VERIFIED**의 제한 조회에서 새5건을 확보했다. 모두 원 level3이며 **5502 두 건 / 5501 두 건 / 5715 한 건**이다. 같은 제한 계정의 전체기간 `_count` HTTP200에서 기존10→15가 관측됐다. 선택5의 Manager 기록 시각은23:09:45.260~23:09:57.361Z, ES 수신 시각은23:09:47.327162237~23:09:59.347991047Z다. Manager 기록 시각을 패킷 시각이나 모든 행의 인과 증거로 바꾸지 않는다.

선택 5715의 문서 ID는 `22a928b68a2eb635a6a9c6bf3a8b411f9ab1a6c9456f850af65aece3ecd201c8`, 원 레코드 hash는 `a82cdb0f6df3ce3f2d1edfdb2600399de6c63446a5e528519712ec0037336b49`다. 이 자료는 제한 reader/ES 문서의 한정 전달 결과다. 새 Manager 원문 대조·PCAP·원천 적격성·침해 인수로 확대하지 않는다. **새5건의 조사 업무 등록은 아직0건**이며 EV006의 기존 업무/보고서는 별도 보존 자료다.

## 실제 화면: 비활성·활성·자동 갱신 분리

root가 실제 CUA에서 기본 OFF 안내→명시 클릭→`NOT_CONFIGURED`·숫자 없음을 먼저 확인했다. 이후 operation 구성의 활성 수집기 버튼을 명시 클릭해 UTC **23:10:12.761848Z**의 AVAILABLE·3종 Running을 확인했다. 화면의 ingress/sink in/out은5, memory queue는 미계측, persisted 대기는0/bytes10,269, 경보 output의 documents.successes는5였다. 전체 오류는 미계측이며0으로 추정하지 않았다. 각 수치는 해당 수집기 실행 누계/관측값으로 고유 사건·무손실 보장이 아니다.

후행 객관 API 영수증도 읽었다. root의 독립 `GET /api/elk/collector-runtime`은 UTC **23:14:42.945170Z** HTTP200/AVAILABLE, 같은3종 Running·pipeline2개 각각 in/out5·경보 documents.successes5를 반환했다. 오류 output의 documents 값은null, memory queue 값은null/NOT_MEASURED, persisted는대기0/10,269B였다. 전체 오류는NOT_COLLECTED다. 이전 복합 health403/503을 정상으로 다시 판정한 것이 아니라, 이벤트 reader·접수 캐시와 분리된 현재 경로의 한정 양성이다.

Kibana에서는 기존 제한 계정 세션으로 **최근15분(now-15m~now)·60초 자동 갱신**을 선택했다. root가 실제 Last15minutes/1m 표시와 최초 count0·NoResults를 확인한 뒤, 수동 Refresh 없이 새 수신에 따라 **0→5**로 표시되는 것을 관측했다. 표준 콘솔의 같은 최근15분 선택도5건이었다. 과거00:12 구간5건과 새 최근 구간5건을 혼합하지 않는다. 이번 화면 관측은 root의 CUA 보고이며 **screenshot 파일은0개**다.

core 경로60개와 UI90개의 합성 검사는 별도 집합이며 합산하지 않는다. 그 검사를 이번 실제 화면·새 수신 관측의 대체 증거로 사용하지 않는다. 작성자는 시험이나 화면 조작을 실행하지 않았다.

## 보존과 다음 판정

원천 `NOT_VERIFIED` / accepted=false / incident `UNRESOLVED`를 유지한다. pipeline out·bulk 성공·running/green·최근 문서 시각을 전체 오류0·ES 고유 문서 저장·인덱싱 지연·현재 수집 정상으로 바꾸지 않는다. [EV-ELK-005](../../evidence/EV-ELK-005/metadata.md)·[006](../../evidence/EV-ELK-006/metadata.md)·[007](../../evidence/EV-ELK-007/metadata.md)와 초기 bulk400·화면/기한 실패는 수정하지 않는다.

이번 PASS는 같은 구성의 기동·새 정상5건 수신·선택기간 화면/자동 갱신·독립 collector의 한정 양성이다. 새 모델·공격·원문 저장 재조회 인수·새 검증 도구는 추가하지 않았다. **8시간 전체 연속 수집·전체 무손실·중단 후 복구·최종 정지/표준 기본 off 복귀는 NOT VERIFIED**다. 종료 또는 중단 시 exact 소유3종만 정지하고 로그·볼륨·offset·PQ·오류/사본·기존 업무/보고서를 보존한다.

## Phase Result

Phase: 동일 구성의 유한 operation01 준비·운영 확인  
Status: **PASS** — 기동·새 정상5건 수신·선택 UI/자동 갱신 한정; 8시간 전체 운영은 미인수

### Completed
- readonly cold3 사본·host admission·동일3종 stopped·Wazuh4.14.7 Running·Compose 구성 검사 확인.
- 새 유한 작업 창/guard launch, TLS green·Kibana available·LS native 구성 검사와 같은3종 기동 확인.
- 새 정상 Sensor date1회와 새5건/이전 hash 중복0, collector 활성 화면·최근15분 자동 갱신0→5 확인.

### Runtime Values
- 고정 ELK8.19.20 / 메모리 limit 합계11GiB / ES 총1GiB 관측 상한.
- 새 창 UTC23:03:12.265344~다음날07:03:12.265344; 사용자 직접8시간 선택false.
- source NOT_VERIFIED / accepted=false / UNRESOLVED; 새 규칙·모델·공격·새 업무 등록0.

### Tests
- 준비 Compose 구성 검사·LS native `-t` exit0. core60·UI90 합성 검사는 분리하며 이번 native 양성으로 대체하지 않음.
- 작성자는 기존 실행 영수증을 읽었다. 실제 SSH/API/CUA는 root의 새 실행이며 작성자가 반복하지 않음.
- 문서 작성자의 추가 API·브라우저·서비스·SSH·모델·시험 실행0.

### Evidence
- [EV-ELK-008](../../evidence/EV-ELK-008/metadata.md)·선택 artifact manifest.
- 준비 영수증7,549B/SHA `5d6f68cef92d09c5a5c140a2efdef7dc6047f8d139aa58179f324ff6505fc595`.
- 새5건 영수증17,253B/SHA `b7ecd774ccd42841559ee7d5b4e5f31fae3903965cbcca90005442dd69d04344`.
- 독립 collector API 영수증4,991B/SHA `ca1ebba54d067ab33a182cb292618ccc47495defb808c95acb655292c2882014`.
- 기존 종료/원복은 EV007, 기존 등록/보고서는 EV006을 참조하며 반복 인수하지 않음.

### Issues
- 수집 지속성·최종 정지/복귀는 NOT VERIFIED, 새 자료 업무 등록은 미실행 범위를 유지.
- 사본 복원 성공·장기 무손실·Primary IDS/공격 탐지·전체 E2E/Release를 주장하지 않음.

### Changes
- 원 준비 초안을 create-only 사본으로 보존하고 신규 실행/근거·hash manifest만 갱신. 원 source·원장·원 증거·서비스 설정 변경0.

### Git
Branch: 기존 작업 브랜치 유지  
Commit: 전달 commit의 Git 이력 참조  
SHA: 작성 시점 확정값 추정 없음

### Gate
Gate: 공식 전체 게이트  
Result: **10 PASS / 4 BLOCKED 유지**; 전체 **IMPLEMENTATION IN PROGRESS**

### Next Phase
이미 확보한 새 수신·화면 증거는 유지하고 남은 유한 운영과 종료/복귀 결과를 별도 관측한다. 미확보 항목을 PASS로 올리거나 새 모델·공격을 실행하지 않는다.
