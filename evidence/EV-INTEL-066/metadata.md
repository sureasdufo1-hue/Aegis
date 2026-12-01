# EV-INTEL-066 — 채택 조사 질문의 실제 근거 대조와 답변 반영

- Requirement: 인증·웹 두 사례의 채택 조사 질문을 실제 근거로 확인하고 검토 답변을 체크리스트·보고서에 반영
- Design: GROUNDED_PLAN_REASON_2026-12-01 / 기존 조사 체크리스트 계약
- Implementation Phase: 기존 보존 업무의 조사 답 기록
- Timestamp: 2026-12-01 KST. 원천 조회 05:13 UTC, 저장 05:17 UTC 이후 브라우저 재조회
- Component: 기존 Wazuh Manager, Victim SSH, localhost:8878 조사 콘솔
- Expected: 질문별 확인 범위·결손·근거 참조를 구분하고 원천/침해/조치 승인과 분리
- Actual: 실제 Manager 원 레코드 2개, Victim 인증 로그·journal·현재 NIC를 대조하고 답변 4개를 저장. 실제 브라우저 조회와 보고서 다운로드 확인
- Result: **PASS — 근거 대조·검토 답변 저장·화면·보고서 반영 범위**. 웹의 사건 당시 자산 동일성은 **미확인**
- PCAP: 신규 수집·카빙 없음. Manager가 보존한 EVE packet 필드의 Ethernet 목적 MAC만 읽음
- Rule: 5710 / 100102, IDS SID9010001 rev4 (변경 없음)
- Incident / ATT&CK: 새로운 침해 판정·매핑 없음
- Git source baseline: de0ca68

## 질문별 결과

| 사례·업무 | 채택 질문 | 확인한 근거 | 저장 상태 |
|---|---|---|---|
| 인증 539998cf-4f88-4307-a6a7-3c9dc5957708 | 원 Manager 경보와 Agent 원천의 연결 | 접수 SHA와 Manager LF 포함 원 레코드 SHA 동일, Agent002·5710. 원 full_log와 Victim auth.log 정확히 1건, PID22895·동일 메시지 journal 1건 | EVIDENCE_RECORDED |
| 인증 동일 업무 | 원천·수신 시각 대조 | 원 auth.log·journal 시각, Manager 기록 시각, 보존 ELK 수신 시각을 분리 | EVIDENCE_RECORDED |
| 웹 3b8504e5-71f8-490c-a32b-c2c1599c8953 | 관측 당시 주소 할당과 자산 식별 | 현재 IP·MAC과 보존 EVE 목적 MAC, 같은 표식 HEAD의 Victim journal. 사건 당시 할당 유효기간/불변 자산 식별정보에 결속된 이력 미확보 | UNKNOWN |
| 웹 동일 업무 | O1·별도 T1의 원천·수신 시각 | 웹 EVE 시각과 Manager/ELK, 별도 인증 T1의 동일 SHA 원문과 auth.log/journal 대조 | EVIDENCE_RECORDED |

`EVIDENCE_RECORDED`는 기존 참조와 분석가 답을 기록했다는 뜻이다. 확인 완료·검증 성공·원천 승인으로 승격하지 않는다. 답변은 `Codex · LOCAL_SELF_REPORTED` 자체 검토 기록이며 모델이 작성하거나 검토한 답변이 아니다. O1/A1/T1의 기존 브리핑 근거 참조를 사용하고, 새 조회 근거는 답변 안에 EV-INTEL-066과 private 영수증 이름으로 별도 연결했다. 기존 보존 사본·모델 초안·미제공 필드를 덮어쓰지 않았다.

## 실제 원천 대조

Manager의 기존 alerts.json에서 다음 두 레코드를 읽었다. 접수 당시 source_record_sha256 및 보존 Manager 선별 자료와 정확히 일치한다.

| Manager ID | 규칙·Agent | LF 포함 원 레코드 SHA-256 |
|---|---|---|
| 1796084740.6264 | 5710 · 002 | 0f407bfa53802655acb6384a84f2111bc6eb7df27b4f807ba8ebe3ed3c24c7f5 |
| 1796084741.7218 | 100102 · 001 | 0003f6dfcc6fc606174f1a59df6ed5c7177e807ba33380e1816992db5da02f69 |

기존 고정 SSH 호스트키를 검증한 경로로 Victim을 읽었다. auth.log의 일치 메시지는 `Invalid user`이며 실제 비밀번호 실패·반복 공격·성공 로그인·침해 판정으로 확대하지 않았다. 동일 메시지 SHA는 `5b4e4252953db636e4de1eb3500788504f3a38ed9f934fd9d65739114aad4d57`이다.

웹은 Manager 원 full_log 안의 EVE를 읽었다. 목적10.77.30.20:80, 보존 Ethernet packet의 목적 MAC과 현재 Victim ens33의 MAC이 일치한다. 현재 조회 IP도10.77.30.20이다. 보존 요청의 HEAD/무해 표식과 같은 시간창의 Victim python3 journal을 확인했다. 이는 현재 인터페이스·보존 요청의 연결 근거이며, 완전한 사건 당시 주소 할당 이력이나 자산 동일성 인증으로 인수하지 않는다. SQL 실행·서비스/DB 침해도 이 결과로 판정하지 않는다.

## 시각 구분과 미확인

아래는 2026-12-01 UTC다. 실제 전송 지연으로 단정하지 않는다.

| 기록 | 시각 |
|---|---|
| 인증 auth.log | 00:25:40.897918 |
| 같은 인증 journal | 00:25:40.897546 |
| 인증 Manager | 00:25:40.149 |
| 인증 ELK 수신 | 00:25:40.935151162 |
| 웹 EVE | 00:25:39.953569 |
| 웹 Manager | 00:25:41.038 |
| 웹 ELK 수신 | 00:25:42.940081840 |

인증 Manager는 auth.log보다0.748918초 앞선다. 시계/기록 처리 원인은 **미확인**이다. 웹의 Manager−EVE 차이는1.084431초, ELK−EVE 차이는2.986512840초(답변 표기2.986513초)다. private source-review의 Python datetime 계산은 마이크로초까지만 표현해2.986512로 남아 있으며 원 문자열과 보고서의 반올림 값은 보존한다. 음수 시각 차이를 정상 전송 지연·정확한 사건 순서·인과관계로 바꾸지 않는다. T1은 별도 인증 관측이며 같은 공격 단계로 합치지 않는다.

## 저장·화면·보고서

- 인증 업무 개정3→4, 웹4→5. 채택 근거 묶음 SHA 및 source context는 그대로다.
- 조사 원장 복구 사본을 먼저 보존했다. 기존89개 record prefix는 동일하고 답 저장2개만 추가해91개다.
- AI 초안/검토 디렉터리의 기존38파일은 모두 동일 SHA다. 이전 FAIL·원문·검토 이력은 그대로다.
- 실제 브라우저에서 채택 질문 체크리스트를 열어 인증2개 ‘근거 기록’, 웹1개 ‘미확인’·1개 ‘근거 기록’과 저장된 답·참조 선택을 읽었다.
- 각 업무의 ‘업무 부록 내려받기’로 실제 다운로드했다. 두 다운로드 전체 바이트 SHA가 저장 후 API 보고서와 일치한다. API 보고서에는 저장한 답변 전체 문자열이 일치한다.

| 보고서 | SHA-256 |
|---|---|
| 인증 | 9c7f8c3125bed125522d140e2cbac11859e1ab25c4c0520ea1d336b4cc66f170 |
| 웹 | fbb75c87fa231dbca4083ee9d3e05ab269b1719616d9728874ac73d8352206cb |

원문·복구 사본·전체 보고서·영수증은 `runtime/accepted-question-answers-2026-12-01/` 및 로컬 Downloads에 보존하며 커밋하지 않는다. [artifact-hashes.json](artifact-hashes.json)은 private 영수증의 해시만 선별한다.

## 실패 시도와 보호 경계

Sensor EVE 직접 조회는 파일 크기128MiB 제한에서 본문 읽기 전에 중단했다. 실패 stderr/영수증을 보존했고, Sensor 직접 파일 재대조를 PASS로 판정하지 않는다. 웹 근거는 동일 SHA Manager에 보존된 EVE와 Victim 기록 범위다.

최초 답 저장은 절대 경로를 포함한 문구 때문에 기존 민감 텍스트 보호에 의해422로 거부됐다. 원장은 변경되지 않았음을 복구 사본 SHA와 대조한 뒤 절대 경로를 제거한 답으로 저장했다. 보호 규칙은 완화하지 않았다. 최초 요청과 실행 스크립트도 보존했다.

새 모델 호출·트래픽 생성·조치·원천 쓰기·서비스 재시작·버전/구조 변경0. 공식 완료 게이트를 변경하지 않는다. 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.
