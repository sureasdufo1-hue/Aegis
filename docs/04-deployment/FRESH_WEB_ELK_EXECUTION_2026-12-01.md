# 새 웹 로그의 ELK·Kibana·조사 연결

Status: PASS — 아래 새 요청 1건의 수집·화면·조사·보고서 연결만. 실행기 최초 조기 종료는 FAIL이며 후속 정지는 별도 확인했다. 전체 E2E·릴리스는 미인수다.

## 이번 구현·운영

기존 승인 ELK 8.19.20 컨테이너·볼륨·source8/private15 pin과 heap2GiB를 유지해 표준 실행기로 재기동했다. 모델 요청·VMware/탐지 규칙·계정/권한·네트워크 변경은 없다. 기존 동일 입력의 native Logstash 구성 영수증을 재사용했으며 새 구성 검사를 수행한 것으로 표현하지 않는다.

ES 동일 StartedAt의 healthy 장벽61.513초 후 strict TLS 인증 준비, Kibana, Logstash 순으로 기동했다. 시작은 UTC17:51:23, 세 준비 관측은17:52:57까지 기록됐다. 최대30분 deadline18:21:09.746591Z를 연장하지 않았다. 기존 180초 모델 상주/성능 시험은 재수행하지 않았다.

## 실제 새 요청과 연결

UTC2026-11-30 17:54:55.475882~17:54:55.481593, 10.77.20.20:34573→10.77.30.20:80의 HEAD1회가200/본문0B로 응답했다. 표식 `elk-20261201-01`과 인공 UNION SELECT/Nikto UA를 사용한 무해 시험이다. 실제 Nikto 실행·SQL 실행·침해를 뜻하지 않는다. 이전 EV-INTEL-044/EV-SNORT-013의 PCAP 요청과 별개이며 그 PCAP/Snort 결과를 승계하지 않는다.

| Manager 규칙 / IDS SID | Manager 경보 ID | LF 포함 원문 SHA-256 | 바이트 |
|---|---|---|---|
|100100 /2034636|1796061295.383050|9bd5c898adadb039b321cfb205254b6d46eccb16c5bfcc869d8a3051f60cf660|3646|
|100102 /9010001|1796061295.386363|d8c9b2eff0608d1910807ad00727caf89c4b28b23d8fea45c249e4fd5d87d084|3434|
|100130 /해당 없음|1796061296.390538|019a2b5d3ae60d30f2092f786250ad6034c432afabeb46b7fd4263c7ae552c71|780|

Manager 제한 읽기와 ES metadata3개의 SHA·크기가 일치했다. 최초 LF 제외 비교0건은 보존하고, 실제 projector의 complete-record-including-LF 계약으로 대조했다. 원문 저장·재조회 인수나 전체 원천 인증을 새 목표로 만들지 않는다. ES source의 NOT_VERIFIED/accepted=false/UNRESOLVED 선언은 유지한다. 포트 문자열은 기존 정수 계약상 metadata에 미제공되며 원천 자료와 구분한다.

## 실제 화면과 조사

ELK 선택 기간17:54:54~17:54:58Z, Agent001/규칙100102 조회가1행을 반환했다. ES 문서 ID `20a66906ef423c4e95b4a6dd8566da5060b263847ef79dea701d791377569717`, 수신17:54:56.938056495Z다. 같은 필터를 전달한 기존 Kibana6패널에서 새 문서1건과 동일 ID를 확인했다. 기존 로그인 세션을 사용했으며 인증 설정을 변경하지 않았다.

실제 UI로 업무 `2a7d0075-74f6-4b36-90b0-840f3b1e8993`를 접수하고 개정2/WAITING으로 저장했다. 관측ID `obs-5d2902bdebab2960d6dfc0d0ab967d46dbc66a4a426278b7f2ecdf515d9254f5`, 원천 맥락SHA `e9e6bda62233cd45eecfd300f629fa3c13b7360057265392b96b8f5019330f82`다. 로컬 자체 기재 작성자·업무 상태와 원천/침해/AI/조치 승인을 구분했다. 업무 원장은70→72행이며 기존70행이 동일하다.

실제 브라우저 보고서 다운로드11364B/SHA `71d12005d90ee2e4e1ba10f0425fe93656dc22117f2c7a7ad12eabab9799a2b3`에 새 근거와 판정 한계가 포함됐다. ELK 정지·reader 비활성 복귀 뒤에도 UI에서 같은 업무개정2를 열었다. 현재 ELK 조회는503/UNAVAILABLE/count=null이며0건 정상으로 바꾸지 않는다.

## 조기 종료 한계와 수정

연결 확인 후30분 창을 조기 종료했다. Windows 파이프 Ctrl+C는 실행 프로세스exit1/ENDED누락을 남겼다. 이 최초 종료는 FAIL이며 deadline 자동 종료 성공으로 처리하지 않는다. 후속으로 기존 Session.stop을 호출해 exact3의 계약을 확인하고 LS→Kibana→ES를 정지했다. 실제 후속 종료 UTC17:59:29.019559Z에3개 observed_stopped=true, 독립 inspect에서도 ELK3정지/Wazuh3실행을 확인했다. ES exit143은 Docker SIGTERM 종료 상태이며 crash/OOM 판정을 새로 붙이지 않는다.

같은 문제를 줄이기 위해 기존 표준 실행기에 선택적인 `--stop-file`을 추가했다. 사전 존재/상대/부모 없는 경로는 거부하고, 시작 대기와 운영 관측에서 파일 생성을 확인해 STOP_REQUESTED와 기존 역순 종료 결과를 남긴다. 기한·자원·pin·TLS·동일ID 보호와 새 컨테이너/자동 재시작 금지는 유지한다. 새 종료 옵션의 native 운용은 NOT VERIFIED이며 이번 후속 정지는 기존 stop 함수의 별도 호출이다.

## Phase Result

Phase: 새 웹 수신→ELK→Kibana→조사→보고서
Status: PASS — 단일 요청 연결 범위
Completed: 새 경보/접근 로그3개 전달·선택 화면1행·실제 업무/다운로드·후속 정지
Runtime Values: ELK8.19.20/heap2GiB·원 exact3/볼륨·고정 VMware/모델 유지
Tests: native3문서 해시·UI/보고서·원장prefix·실제 정지; 종료 옵션 로컬 회귀는 증거 metadata 참조
Evidence: EV-ELK-029 / 제한 private 실행자료 manifest
Issues: 초기 조기 종료 FAIL·새 종료 옵션 native 미검증·전체 상관/E2E/릴리스 미인수
Changes: 기존 실행기의 파일 종료 옵션·운영 기록; 새 검증 도구 없음
Git: 기반ab70170, 최종 커밋은 실제 이력 참조
Gate: 공식10개 한정PASS/4BLOCKED 및 이전 FAIL 유지
Next Phase: 새 파일 종료 옵션의 다음 실제 실행에서 정상 종료 확인, 관측의 분석가 결론·개선 후보를 이어서 구현
