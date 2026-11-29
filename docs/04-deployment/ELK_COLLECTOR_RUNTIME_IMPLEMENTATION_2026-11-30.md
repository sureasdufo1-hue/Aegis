# ELK 수집기 실행 메타데이터 구현·한정 실측

**IMPLEMENTATION IN PROGRESS.** 기존 [ADR024](../02-architecture/ADR-024-ELK-SOC-ACTIVATION.md)·[ADR025](../02-architecture/ADR-025-ELK-HOST-PUBLISHING.md)와 승인된 window03 안에서 수집기 관측을 추가했다. 모듈 직접 읽기와 이전 복합 API의 `collector_runtime` 부분은 확인했다. 이후 이벤트 캐시와 분리한 현재 독립 API는 합성 회귀까지 확인했으며 native 양성은 미검증이다. 복합 health 정상·지속 수집·health UI 인수는 완료하지 않았다.

## 구현한 범위

- `dashboard/elk_runtime.py`는 명시한 Docker 실행 파일·고정3이름·정확 container ID·승인8.19.20 image digest와 유한 검토 기한만 사용한다. 기본은 비구성이며 프로세스·네트워크 호출이 없다.
- 활성 선택에서도 웹 입력으로 명령·대상·endpoint·파일 경로를 받지 않는다. 실제 관측은 고정 Docker inspect와 LS의 UID1000:0 `/usr/bin/curl`을 통한 loopback9600의 고정 node stats 경로뿐이다. 새 서비스·포트·권한·모델·공격은 없다.
- stdout은 실제 파이프에서128KiB+1 경계로 제한하며 고정 timeout을 사용한다. native 본문·예외·계정·queue 경로를 응답에 반사하지 않는다. 전후 container 상태가 다르면 관측을 거부한다.
- `dashboard/bootstrap.py`의 선택적 `elk_runtime={container_ids,review_expires_at}`는 구성만 조립한다. 기존 형식과 기본 off를 유지하며 잘못된 선택은 이 기능만 비활성화한다.
- 현재 경로는 같은 local/same-origin read guard의 **`GET /api/elk/collector-runtime`**이다. `get_elk_runtime()`만 호출하며 ES health·인증·이벤트 reader를 사용하지 않는다. AVAILABLE/PARTIAL은200, UNAVAILABLE/NOT_CONFIGURED는503이고 모두 no-store다. 기존 `/api/elk/health` 응답은 원 계약으로 되돌렸다. 원 사건·source context·업무·AI·판정·조치 경로는 변경하지 않았다.

## 지표의 의미와 한계

`AVAILABLE`은 선택한 프로세스·카운터 메타데이터를 읽었다는 뜻이다. `running`, green, queue0을 수집 정상 PASS로 바꾸지 않는다. 카운터는 해당 Logstash 실행의 누계이며 고유 문서·고유 경보 수가 아니다.

- memory queue의 formatter 기본0은 실제 depth 측정값으로 쓰지 않고 null/`NOT_MEASURED`로 표시한다. persisted queue만 실제 반환한 값을 사용한다.
- `pipeline.events.out`·bulk 성공은 개별 ES 문서 저장 성공과 다르다. 선택된 두 output의 `documents`·`bulk_requests`를 별도로 보존하며 누락값은 null이다.
- worker duration·queue push duration은 처리/대기 누계이며 ES 인덱싱 지연시간이 아니다. 전체 파싱/출력 오류 수는 `NOT_COLLECTED`다.
- non-retryable에는 중복409가, retryable에는 재시도가 포함될 수 있다. `dlq_routed`도 DLQ 보관 성공을 입증하지 않는다. 공식 근거는 Root가 확인한 [ES output11.22.17 소스](https://raw.githubusercontent.com/logstash-plugins/logstash-output-elasticsearch/v11.22.17/lib/logstash/plugin_mixins/elasticsearch/common.rb)이며 native 파일 SHA는 `319258ae9eb0180bfbb0896210f1314e1fb798d691acaa430cece1dfc6d1c53f`다.

## 검사와 직접 읽은 영수증

신규 collector·기존 bootstrap·health 응답 호환·host integration의 좁은 묶음은 **57 passed**였다. `collector-focused-01.xml`과 `.private.txt` 원본을 보존했다. 기존 FastAPI TestClient deprecation warning1개를 제품 변경이나 실패로 해석하지 않는다.

Ruff의 신규 시험 import 정렬1건은 공백만 정합화했고 최종 exit0을 확인했다. 초기 Ruff stdout 파일은 별도 보존하지 않았으므로 도구가 반환한 최초/최종 결과를 명시적으로 전사한 `collector-ruff-tool-observation.private.json`으로 구분한다. 이를 원 process 출력 bytes나 추가 재실행 결과라고 주장하지 않는다. 같은 초기 조건의 기능 검사를 반복하지 않았으며 후행 경로 변경 검사는 아래와 별도다.

후행 독립 경로 변경에 필요한 같은 영향 묶음은 **60 passed**였다(`collector-route-focused-02.xml`·`.private.txt`). 새 경로에서 ES health·이벤트 helper가 호출되면 실패하도록 했고4가지 상태·read guard를 확인했다. 57과60은 겹치는 집합이므로 합산하지 않는다. 이 변경에 대한 Ruff exit0 원 출력은 `collector-route-ruff-02.private.txt`에 별도로 보존했다. 그 뒤 추가 시험·native/API 호출은 하지 않았다.

작성자가 승인 기한 이전 guard PID와 같은3개 ID의 running을 확인한 뒤 class `.read()`를 **1회 직접 실행**했다. UTC **2026-11-29T22:46:52.502752~22:46:52.874544**였다. API/사건 조회·업무 POST·모델·서비스 변경은 없었다.

| 선택 관측 | 실제 반환과 해석 |
|---|---|
| container | 같은3개 ID·고정 image·running 관측, 건강 PASS 아님 |
| ingress/sink | 각각 in/out13, 저장 성공13을 의미하지 않음 |
| alert output | events.in0, documents.successes 미제공/null |
| digest-error output | documents.successes13, bulk successes2·HTTP200 응답2; 정상 경보13 아님 |
| memory queue | 계측값 null/NOT_MEASURED |
| persisted queue | events0, bytes22,101, max536,870,912 |

`elk-runtime-native-01.private.json`은5,773B·SHA `6d1d14531b8db20d6c561f6ed7b9d898212b22b56c4cd7e4da72454a83435430`다. 실제13개 digest-error의 원인 `ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS`는 Root의 별도 선택 조회 보고/영수증이며 collector가 원인 문자열이나 source 원문을 수집한 것이 아니다. 기존 backlog 시간 정책을 완화하지 않았다.

## Root가 수행한 이전 복합 API 연결

Root는 v2 private 구성의 순수 사전검사 후 기존 소유 TTY를 정상 종료하고 같은8878을 다시 실행했다. collector CONFIGURED·모델 미요청이라는 실행 보고를 받았고, 작성자는 보존된 API/preflight 영수증을 직접 읽었다. 작성자가 API나 브라우저를 재조작하지 않았다.

최초 API503의 body는 보존되지 않아 assertions까지 도달하지 못한 기록으로 남는다. 그 body나 원인을 소급해 만들어 내지 않는다. 후속 UTC **22:49:02.150959** 영수증은 HTTP503·상위 `UNAVAILABLE`·ES `UNKNOWN`인 동시에 `collector_runtime.AVAILABLE`·3개 component·두 pipeline/output을 보존했다. digest-error output13과 미제공 alert documents 값도 유지됐다.

Root의 별도 제한 reader `GET /_cluster/health`는 **403/security_exception**이었다(22:49:37.493733 UTC). 이는 이벤트 문서 읽기 성공과 다른 권한 경계다. 권한은 바꾸지 않았고 monitor 권한 확대·admin 사용·정상 health 우회를 제안하거나 적용하지 않았다. 복합 endpoint503을 전체 성공으로 바꾸지 않는다.

## 현재 독립 경로와 이전 단계의 보존

기존 ES health 실패 처리에는 공유 이벤트 접수 캐시를 지우는 동작이 있었다. 따라서 collector 화면이 복합 health를 사용하면 문서 조회 권한이 정상이어도 접수 캐시에 영향을 줄 수 있었다. 권한을 확대하는 대신 collector를 위 독립 경로로 분리했고 복합 결합은 제거했다. 현재 collector 경로의 합성/API mock 회귀는 통과했지만, 새 경로의 native 양성·health UI 실측은 **NOT VERIFIED**다. 앞의 native1회·복합503 영수증은 이전 단계의 사실로 유지하며 새 경로 성공으로 재분류하지 않는다.

## 기한 종료·원 구성 복귀

Root가 후행 정지·원복을 수행했고 작성자는 세 영수증을 읽었다. 종료 기한은22:50:30.180819 UTC 그대로였다. guard의22:50:51.766369 기록에서 소유3종의 stop **명령**이 각각 exit0이다. Root의 별도 Docker 관측 보고는 LS/Kibana Exited0, ES Exited143이었다. ES 실제 종료143을 앱 exit0으로 바꾸지 않는다.

종료 후 health는 HTTP503·ES UNKNOWN·collector UNAVAILABLE/components[]였다. Root가 v2 소유 TTY를 정상 종료하고8878 listener 부재를 확인한 뒤 원 구성으로 표준8878을 재기동했다는 보고를 받았다. 원 구성은1,847B·SHA `b9efe261d3194b978c98980539b9e878b00f6a4153e5fbf8b5f20eea8c77e41b`로 유지됐다.

복귀 후 기존 업무 GET은200·revision1/NEW였고 원 context SHA·원문 레코드 SHA·NOT_VERIFIED/UNRESOLVED/accepted=false를 유지했다. 캐시가 끝난 원천 결속은 UNAVAILABLE이며 이전 자료를 현재 값으로 대체하지 않았다. 이 시점 journal은134,515B·SHA `0fc24ca793151d885057d556cee8aff38e62f4c32f6405253db5095c3eae7907`이다. 이는 EV006에서 명시 접수한 한 업무를 포함하며 새로 생성·수정한 것이 아니다.

## Phase Result

Phase: ELK 수집기 실행 메타데이터의 기본 off 구현·한정 native/API 관측

Status: **BLOCKED** — 복합 health 정상·health UI·지속 운영 인수

- Completed: 소스4개 coherent 변경, 초기57·후행60 영향 검사(중복 합산 없음), 고정 모듈 직접1회와 이전 복합 API의 collector 부분 관측, 독립 경로 분리.
- Runtime Values:8.19.20, 같은3개 ID, 선택 node 카운터13, 원천/판정·조치 승인과 별도.
- Evidence: [EV-ELK-007](../../evidence/EV-ELK-007/metadata.md), hash-only manifest와 제외된 window03 영수증.
- Issues: 현재 독립 경로 native 양성·health UI, 전체 오류·인덱싱 지연·지속 수집 미인수. ES health403/복합503은 권한 변경 없이 보존한다. 종료·원 구성 복귀는 위 Root 실행 보고와 후행 영수증 범위로 확인했다.
- Changes: 새 source/원문/서비스/role·제품/모델 버전 변경0. 기존 EV005/006·FAIL은 수정하지 않았다.
- Git: `elk_runtime.py`, bootstrap/app 연결, 전용 시험4개 파일은 작성 시점 미커밋이다. 이 문서를 포함한 전달 commit은 Git 이력으로 확인한다.
- Gate: collector 모듈·이전 복합 API 부분 관측 PASS와 현재 경로 합성 검사만 인정. 현재 경로 native 양성은 미검증이며 정식10 PASS/4 BLOCKED·전체 프로젝트 상태는 변경하지 않는다.
- Next Phase: 같은 제한의 운영 지표/health UI를 연결한다. 기간·Trial·권한을 자동 확대하지 않는다.
