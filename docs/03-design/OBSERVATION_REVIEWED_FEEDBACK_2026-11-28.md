# 검토된 보존 관측의 개선 후보 환류

착수: 2026-11-28 KST. 문서 완료: 2026-11-29 KST. 파일명의 날짜는 착수일이다. [보존 관측 인텔리전스](RETAINED_OBSERVATION_INTELLIGENCE_2026-11-28.md)와 [B 실제 실행](../04-deployment/OBSERVATION_INTELLIGENCE_EXECUTION_2026-11-28.md) 이후, 저장된 조사 답을 미적용 플레이북 개선 후보로 연결하는 묶음C 계약이다. 이 문서의 작성 시점에는 C의 실제 후보 생성·UI 연결·재시작 확인 PASS를 아직 확보하지 않았다. 실행 결과는 별도 후행 기록으로 남긴다.

승인 VMware 구조·3zone·패시브 Sensor·IDS/SIEM/모델 고정 버전·이전 FAIL·정식 gate를 유지한다. 원문 저장/재조회 인수를 다시 선행 작업으로 넣거나 새 모델·외부 공격·게스트 실행·자동 조치를 추가하지 않는다.

## 전달할 결과

```text
기존 보존 observation 업무
→ 같은 원천/입력/초안의 현재 LOCAL_SELF_REPORTED ACCEPT
→ 같은 질문 basis에 저장된 질문2개와 답
→ 명시적 PLAYBOOK_UPDATE 후보 생성
→ PROPOSAL_ONLY / applied=false의 불변 기록
→ 기존 업무 화면·보고서·후속 요약
```

후보 생성은 플레이북 운영 적용·탐지 튜닝·조치 승인·검증 PASS·지식 승격이 아니다. 관측의 origin=unverified, source_origin=NOT_VERIFIED, counts_as_accepted_alert=false, incident_verdict=UNRESOLVED를 유지한다. INFO metadata를 현재 신원이나 침해 증거로 승인하지 않는다.

## 현재 자료의 재사용

EV-INTEL-018의 실제 초안은 TCP 방향을 설명할 때 패킷 전송을 단정하는 표현을 포함했다. 로컬 검토의 corrected_summary는 접수 metadata에 기록된 방향이며 PCAP 직접 확인·현재 신원·침해 판정이 아니라는 범위로 한정했다. 원 draft와 별도 수정 의견을 각각 보존한다. 같은 모델을 다시 호출하거나 초안을 수정 의견으로 덮어쓰지 않는다.

O1 원천 metadata, A 등록 SOC 주소 후보, R 과거 사건, K 공개 KEV, D 검토 지식은 각자의 범위로만 사용한다. 자산 후보·과거 verdict·공개 목록을 현재 침해로 이전하지 않는다. 해당 B 사례의 CVE/KEV 미제공·일치 지식0·저장 답 UNKNOWN2개는 부족한 근거로 유지한다.

## 서버와 저장 계약

[관측 개선 모듈](../../dashboard/observation_improvements.py)은 기존 [CaseFeedbackStore](../../dashboard/case_feedback.py)의 create-only 파일 저장 방식을 재사용한다.

- `ObservationFeedbackStore(directory, allowed_observation_ids=...)`는 신뢰된 로컬 구성으로 선택한 기존 private 디렉터리와 명시적인 observation ID 범위만 받는다. HTTP가 경로·허용 ID를 등록하지 않는다. 기존 case 후보의 allowlist·schema·원장을 observation 허용 때문에 넓히지 않는다.
- `ObservationImprovementService(work_loader, intelligence_loader, briefing_loader, questions_loader, store=None)`는 기존 업무·인텔리전스·보존 초안/검토·질문 resolver를 사용한다. `get(work_id)`와 `create(work_id, expected_revision, basis_sha256, kind)`를 제공하며 새 모델이나 원천 수집기를 호출하지 않는다.
- 후보 기록의 scope는 REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE, kind는 PLAYBOOK_UPDATE다. 이번 관측 경로는 DETECTION_TUNING·규칙 내용·SID 매핑·운영 적용을 제공하지 않는다.
- lesson·proposed_change·expected_result와 플레이북 대상은 서버의 고정 계약으로 만든다. UI에서 자유 문장을 제출해 명령·적용 승인·임의 플레이북 경로를 삽입하지 못한다.
- 기록은 원자적 게시·배타 잠금·안전한 경로/FD·동일 입력 중복 방지의 기존 저장 경계를 재사용한다. 후보 JSON을 덮어써 새 판정으로 바꾸지 않으며 파일 오류·충돌을 자동 복구/재시도하지 않는다. 해시는 사람의 신원 인증이나 관리자 변조를 막는 서명이 아니다.

후보는 source/intelligence/draft/input/runtime proof SHA, review ID/entry SHA·검토자, work revision, question basis SHA, answers/reference SHA, 저장된 질문7필드 원문, 대상 플레이북 path/SHA를 결속한다. candidate ID와 created_at은 같은 원천·답의 중복 구분과 보존 기록이며 원천 실측 인수 증거가 아니다.

고정 대상은 [보충04](../../playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md), route ID는 `04-observation-reviewed-followup`이다. 기존 PLAYBOOK_ROUTES를 통해 allowlist로 읽고 같은 bytes의 SHA를 결속한다. 읽기 실패 시 플레이북 object는 유지하되 sha256=null로 표시하며 후보를 만들지 않는다. 기존 플레이북 원문을 교체하거나 사용자 입력 경로를 읽지 않는다.

[표준 host 설정](../04-deployment/STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 선택 `observation_feedback_directory`는 기본 null이다. 신뢰된 bootstrap의 `configure_observation_improvements(candidate_directory=...)`만 기존 private 폴더와 등록된 WorkStore observation ID 최대128개를 연결한다. 구성·기동은 모델·원천 조회·후보 생성을 수행하지 않는다. 전용 저장소 미설정/실패가 기존 Core·질문·보고서를 숨기는 조건이 되지 않으며 이전 case 후보 저장소와 혼합하지 않는다.

## 생성 조건과 현재성

후보 생성에는 다음 조건이 모두 필요하다.

1. 같은 observation 업무와 현재 보존 인텔리전스/source context가 일치한다.
2. 같은 native draft·input·runtime proof에 결속한 최신 로컬 검토가 ACCEPT다. 이 검토도 LOCAL_SELF_REPORTED이며 원천/운영 승인은 아니다.
3. 같은 ACCEPT와 질문 basis에 연결된 질문2개가 실제로 저장돼 있다. 각각 UNKNOWN 또는 EVIDENCE_RECORDED이고 답문이 있어야 한다. 미저장·NOT_STARTED·IN_PROGRESS 답을 완료된 조사처럼 후보에 넣지 않는다.
4. expected_revision과 현재 업무 revision, basis_sha256이 일치하고 work가 CLOSED가 아니다.
5. 고정 플레이북과 private store를 사용할 수 있다.

| basis_status | 의미와 동작 |
|---|---|
| AVAILABLE | 현재 결속된 basis와 store를 사용할 수 있음. CLOSED는 같은 basis를 읽되 writable=false |
| NOT_ACCEPTED | 현재 연결된 초안이 ACCEPT 상태가 아님. 후보 생성 불가 |
| STALE | 질문/답/검토/원천·인텔리전스 등 결속이 달라 현재 basis로 사용할 수 없음 |
| UNAVAILABLE | loader나 플레이북 읽기 등 필요한 자료를 확인할 수 없음 |
| NOT_CONFIGURED | valid basis는 있지만 전용 store가 구성되지 않음. basis hash를 보존하고 생성은 비활성 |

기록의 work revision·질문/답·검토·플레이북 등 어느 결속이 달라져도 이전 후보는 STALE로 남긴다. 현재성은 원본 후보를 수정하는 새 verdict가 아니라 현재 자료와의 비교 표시다. STALE/UNAVAILABLE 후보도 이전 기록으로 읽을 수 있고 기존 후보에 새 ACCEPT를 자동으로 붙이지 않는다.

B의 AI/intelligence hash는 업무 메모·revision·현재 TTL에 독립적이다. C의 후보 basis는 **어느 업무 개정과 저장 답에서 제안했는지**를 포함하므로 메모 등으로 work revision이 바뀌어도 이전 후보가 STALE일 수 있다. 이는 AI 초안이 자동으로 무효가 되거나 원천 binding이 CURRENT로 승격된다는 뜻이 아니다.

## HTTP와 UI

기존 loopback·동일 origin 읽기/쓰기 guard 아래에 다음 경로를 연결한다.

- `GET /api/console/investigation-work/{work_id}/improvements`: basis·고정 플레이북·후보 목록·현재성·쓰기 가능 여부를 조회한다. GET은 후보·업무·모델 결과를 생성하지 않는다.
- `POST /api/console/investigation-work/{work_id}/improvements`: exact body는 `expected_revision`, `basis_sha256`, `kind=PLAYBOOK_UPDATE`다. source facts·후보 문안·credentials·경로·승인 필드는 받지 않는다. 충돌/실패 후 자동 재제출하지 않는다.

관측 업무의 저장 질문 아래에 명시 조회·후보 생성·고정 플레이북·기존 보고서 연결을 둔다. 화면을 열거나 AI를 ACCEPT했다고 자동으로 후보를 만들지 않는다. 업무 본문·질문에 저장하지 않은 편집이 있으면 입력을 보존하고 생성부터 막는다. 공통 actor/reason 입력만 남아 있어도 이를 서버 후보 문안으로 보내지 않는다.

업무 목록의 선택적 followup_summary는 저장된 열린 업무의 질문 상태 카운트와 전용 store를1회 읽은 미적용 관측 후보의 후속 표시다. 기존 case 후보는 이 관측 후보 집계에 섞지 않는다. 요약을 만들기 위해 현재 AI 검토·원천 결속을 재확인하지 않으며 현재 ACCEPT나 검증 성공의 집계로 해석하지 않는다. 원천 경보·공격 수·침해 위험 점수·조치 수를 만들지 않고 요약 불가도 기존 업무 목록을 숨기는 조건이 되지 않는다. 요약 오류·stale 자료는 별도로 표시한다.

보고서는 같은 업무의 접수 metadata·원 AI draft·별도 수정 요약·저장 답에 후보와 고정 플레이북 근거를 부록으로 연결한다. 원 draft/review/질문/후보의 작성 주체와 범위를 구분하고 미적용 후보를 이미 운영 중인 개선으로 표현하지 않는다.

## 고정 권한과 확인 범위

모든 후보는 PROPOSAL_ONLY·applied=false·actions_created=0·approval_requests=[]·case_verdict_changed=false·knowledge_promoted=false·counts_as_accepted_alert=false·incident_verdict=UNRESOLVED다. 생성/다운로드/보고서는 같은 제한을 유지한다.

정상 정보성 HTTP와 승인 무해 표식의 향후 비교 기준은 보충04에 둔다. 이는 관측·분류·근거 scope·보존 질문·후보 변화의 비교 계획이며 이번 서비스 운영 적용·규칙 튜닝·재시험 결과가 아니다. 새 실측 없이 효과를 PASS로 만들지 않는다. C 구현 묶음이 완성된 뒤 필요한 API/UI·동일 basis 중복·변경 basis stale·보고서/보존 확인만 수행하고 결과를 별도 기록한다.
