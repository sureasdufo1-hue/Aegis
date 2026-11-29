# ELK 후속 실측 — 기동·새 정상 인증 경보

**IMPLEMENTATION IN PROGRESS.** [사용자 후속 승인](ELK_SOC_FOLLOWUP_AUTHORIZATION_2026-11-29.md)에 따라 같은 구성·image digest·볼륨으로 진행했다. 새 정상 인증 경보5개의 Manager→ES 전달·원천 결속은 확인했다. Kibana 실제 렌더링/Discover 수치·조사 접수/보고서는 아직 미확인이다.

## 실제 실행과 복구 사본

ES·Kibana·Logstash는 모두 승인된8.19.20, 기존 exact container ID·전용 bridge·localhost HTTPS9201/5602를 유지했다. VMware·VM/VMnet·IDS/Wazuh/모델·관리망 정책을 변경하지 않았다. 모델/운영 조치·새 공격0이며 기존 볼륨·offset·원문·FAIL을 삭제하지 않았다.

첫 후속 창은 **11월29일22:36:29~23:06:29 KST**였다. 종료 관측 후23:06:42에 소유3종 stop 명령 exit0이 기록됐다. 사용자 대기 중 원 창이 종료돼 연결 거부가 확인됐고, 같은 범위의 계속 진행 지시에 따라 두 번째 창은 **11월30일00:00:00~00:30:00 KST**로 준비했다. 정확한 UTC 시각·종료 결과는 각 제외 영수증을 따른다. 새 창을 과거 창의 연장/과거 성공으로 표시하지 않는다.

첫 기동 전 소유3볼륨을 readonly source로 cold 복사했다. ES5,273,600B, Kibana10,240B, Logstash67,123,200B의 tar와 SHA를 보존했다. 두 번째 창에는 새 saved objects가 들어 있는 ES를 추가 cold 복사했다. 원 콘솔1847B·업무 journal131172B의 create-only 사본도 hash 대조했다. 이는 복구 사본 bytes 확보이며 native 복원 성공을 주장하지 않는다.

Compose 구성 검사와 Logstash native `-t`를 기동 전에 확인했다. 두 번째 ES의 첫 readiness 엄격 검사에서는 HTTP200 이후 green 조건이 아직 충족되지 않아 중단됐고 원 출력은 보존했다. 당시 실제 health 문자열은 별도 보존되지 않아 yellow/red로 추정하지 않는다. 같은 컨테이너를 재기동하지 않고 재관측해 green·기존 active Trial을 확인했다. Trial 만료는 **2026-12-29T12:09:35.170Z** 그대로이며 새 Trial/유료 구매·자동 갱신은 없다.

## 새 첫 화면 객체

새 overview3객체는 create-only import HTTP200·정확3개 생성이었다. 기존7객체는 변경하지 않았다. 최초 guide/layout strict 비교2개는 미수락으로 보존했다. 실제 응답의 JSON 키순서·panelRefName 네임스페이스·빈 enhancements를 의미별로 대조해8패널/18참조와 원천·출처·기간·필드·정렬·한도가 유지됨을 확인했다. 추가 import/overwrite는 하지 않았다.

이 PASS는 객체 생성/선택 readback 범위다. 실제 Metric/그래프 렌더링이나 Discover 수치가 성공했다는 뜻이 아니다. 화면 URL은 `https://localhost:5602/s/soc-lab-live/app/dashboards#/view/soc-wazuh-overview-not-verified-v1`이다.

## 새 정상 인증 경보5개

11월30일 **00:12:26.293835~00:12:27.644347 KST**(UTC11월29일15:12:26~27)에 기존 pin `soc-sensor`와 일치하는10.77.10.20으로 승인된 읽기 전용 SSH를1회 실행했다. 명령은 UTC `date` 하나, exit0·stderr 없음이었다. 추가 SSH/공격/서비스 변경은 없다.

기존 전체 문서5개를 먼저 관측했고, 새 수신 구간에서 제한 reader가 **새5개**를 반환했다. 같은 읽기 전용 UI 계정의 source stream/backing 조회는HTTP200·전체10개였다. 원 Wazuh 분류는5715 한 개,5501 두 개,5502 두 개, 원level은 모두3이다. 이를 공격/침해 심각도로 바꾸지 않는다.

Manager의 bounded readonly 경로에서 완성 LF 레코드5개를 찾아 source SHA/길이·derived ID/docID·Manager ID/UTC 기록 시각·Agent001/이름·원 규칙/level을 대조해 일치했다. 이전 성공5개와 source SHA 중복은0이다. Manager 기록 시각3개는 SSH 명령 관측 구간 안,2개는 이후였으나 이를 네트워크 발생시각·개별 인과·침해 증거로 확대하지 않는다.

원천 검토는 **NOT_VERIFIED**, accepted alert 집계는false, 침해 판정은 **UNRESOLVED**다. 실제 정상 host 경보의 전달을 확인한 사실과 원천 적격성·악성 판정·전체 E2E는 별개다. Raw/full_log/계정/body를 새 ES나 공개 근거로 복사하지 않았다.

## 현재 남은 동선

표준8878은 같은 원 구성의 별도 ELK reader를 현재 창 종료에 결속해 실행했고 모델은 미요청이다. 보존 구간의 기존5개와 새 구간의5개를 구분해 조회했다. reader cache의60초가 지나면 새로 명시 조회해야 접수할 수 있으며 기존 자료로 자동 대체하지 않는다.

현재 브라우저는 인증서 경고 없이 읽기 계정의 로그인 폼까지 진입했다. 암호를 노출하지 않는 자동 입력 경로에서는 브라우저 가상 클립보드와 로컬 클립보드가 분리돼 전달하지 못했고, 입력 제어를 사용자에게 넘겼다. 로그인 제출·실제 그래프/Discover·새 업무 저장·보고서 다운로드는 아직 수행하지 않았다. 정상 사용자 입력을 기다리는 동안 브라우저를 추가 조작하지 않는다.

첫 ES bulk400 거부5개, 초기 import 비교 미수락2개, 원 precheck 중단을 모두 보존했다. 새 Manager collector의 첫 사전 검사는 정수0을 bool False로 검사해 native 호출0으로 중단됐으며, 실제 계약을 정합화한 별도 교정 영수증에서 새5행을 확인했다. 이 준비 오류를 실제 경보 손상/복구나 기존 FAIL 승격으로 해석하지 않는다.

## Phase Result

Phase: ELK 후속 기동·새 정상 인증 메타데이터 전달

Status: **BLOCKED** — 실제 화면/조사/지속 운영 인수 기준

- Completed: 같은3종 기동·복구 사본·구성 검사·새3객체 생성/선택 readback·새5행 Manager↔ES 결속.
- Runtime Values: 고정8.19.20·기존 active Trial/만료·source NOT_VERIFIED·원level3·같은 exact backing.
- Tests: native `-t`, ES green/Kibana available, 원/새 구간 조회, bounded Manager5행 해시 대조. 브라우저 rendering PASS 아님.
- Evidence: EV-ELK-004, 제외된 `runtime/elk-followup-2026-11-29/`와 `window02/` 영수증.
- Issues: 암호 입력 반환 대기; 화면/Discover·실제 업무/보고서·계속 수집/중단 인수 미완료.
- Changes: 승인된 같은 구성의 기한 선택만 갱신; 역할 확대·source/원문/판정/조치 정책 변경 없음.
- Git: source494db00, 전달 근거28a8b1c 이후의 운영 영수증. 이번 실행 자체를 commit으로 대체하지 않음.
- Gate: 선택 새5행 전달 PASS / 전체 ELK 대시보드 BLOCKED / 정식10 PASS·4 BLOCKED 유지.
- Next Phase: 사용자가 입력 제어를 반환하면 로그인 제출→같은 기간 패널/Discover→선택 새 관측의 명시 조사 접수·보고서 확인.
