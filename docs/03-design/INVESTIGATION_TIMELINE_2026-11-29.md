# 등록 업무의 관측 비교와 별도 분석가 의견

2026-11-29 KST. 기존 WorkStore·같은 journal·기존 loopback/동일 Origin 경계를 사용한다. 승인 VMware·모델·고정 버전·원천 판정·AI 입력/검토·후보·조치 승인·정식 gate를 변경하지 않는다. 이 문서는 구현 계약이며 실제 UI/운영 인수 결과는 별도다.

## 범위와 원천

현재 업무를 항상 조사 기준(anchor)으로 보여주고, **이미 등록한 다른 Work ID만 0–8개** 명시적으로 추가한다. 원천이 case/asset/observation인 기존 업무 모두 가능하며 합성·보존 실측·미확인 출처를 그대로 표시한다. 자기업무를 추가 선택하거나 같은 ID를 중복 선택할 수 없다. 동일 IP/계정 SHA·비슷한 시각·서명으로 같은 자산/공격을 자동 병합하지 않는다. 후보 목록이 비어 있어도 anchor만의 근거를 인용한 별도 의견은 기록할 수 있다.

후보 metadata는 WorkStore의 등록 당시 문맥만 읽는다. 새 source discovery·등록·SSH/API 수집·모델·판정/권한 변경은 없다. 원문·파일 경로·full_log·payload·계정 원문은 복제하지 않는다. 안전한 Agent/주소/포트/규칙/HTTP·인증 분류와 원천별 `user-sha256` 가명만 선별한다. Agent 등록 주소와 요청자 IP/목적지 IP를 각각 보존하고, decoder를 signature로 대체하지 않는다.

정렬은 timezone을 가진 **원천 발생 시각 → Manager 기록 시각 → 접수 관측 시각** 중 제공된 첫 항목을 사용한다. 역할을 `SOURCE_EVENT_TIME / MANAGER_RECORD_TIME / RECEIVED_OBSERVATION_TIME / NOT_PROVIDED`로 표시하며 원 문자열의 정밀도를 유지한다. 미제공은 뒤에 둔다. 시간대 offset을 고려해 정렬하지만 시계 동기화·사건 간 인과관계·탐지 지연 성능을 추정하지 않는다. 자산의 수집 시각이 없으면 업무 등록/수정 시각으로 채우지 않는다.

## HTTP 계약

`GET /api/console/investigation-work/{work_id}/timeline`은 조회만 수행한다. 응답은 다음 구조다.

```text
schema_version: 1
scope: REGISTERED_WORK_TIMELINE_COMPARISON_ONLY
work_id, work_revision, source_context_sha256, source_binding_status
anchor: item
candidates: item[]                  # 다른 등록 Work, 최대255개
timeline:
  status: NOT_RECORDED | AVAILABLE | RETAINED_WITH_CHANGES
  selection_sha256: null | SHA256
  selected: item[]                 # 저장 당시 선택, 최대8개
  analyst_assessment: null | assessment
  writable: boolean               # CLOSED면 false
limits: {max_selected: 8}
authority: 기존 LOCAL_SELF_REPORTED / 조치0 / 승인[] / 원판정변경false
limitations: 고정 범위 안내
```

item의 정확한 키는 `work_id, work_revision, entry_sha256, subject_type, subject_id, title, origin, source_origin, source_context_sha256, observed_at, observed_at_role, source_timestamp, manager_timestamp, received_at_utc, evidence_refs, evidence_refs_truncated, source_verdict, classification_verdict, metadata, note, source_binding_status, current_work_revision, selection_revision_status`다. 근거 ID는 앞16개만 표시하며 절단 여부를 따로 표시한다. 식별/문맥 해시와 선택 entry SHA는 전체 원 자료를 보존했다는 주장이 아니다.

후보의 `source_binding_status=NOT_RECHECKED`는 등록 문맥만 투영했다는 뜻이다. anchor와 저장된 선택 최대8개만 기존 resolver로 재확인한다. 콜백은 WorkStore 잠금 밖에서 실행한다. `CURRENT / STALE / UNAVAILABLE`은 현재 resolver와 등록 context 해시의 비교이며 원천 실측/신원/수집 건강 승인이 아니다. `selection_revision_status`는 `CURRENT / REVISION_CHANGED / UNAVAILABLE`이고 저장 당시 revision과 현재 등록 업무 revision의 차이를 보여준다.

metadata는 다음 allowlist 중 실제 안전한 값만 가진다: `source_scope, manager_alert_id, agent_id, agent_name, agent_ip, src_ip, dst_ip, src_port, dst_port, protocol, rule_id, sid, rev, native_level, signature, signature_withheld, auth_outcome, user_ref, http_method, http_status, decoder, observed_rules`. 명시된 `synthetic_marker_present`, `unknown_marker_present`도 bool/null 그대로 보존하되 그 표식으로 원천 출처를 자동 변환하지 않는다. signature가 민감정보 검사/길이 제한을 통과하지 못하면 문구를 반사하지 않고 withheld 표시만 남긴다. 원천 판정과 별도 분석가 의견을 다른 필드로 유지한다.

POST는 정확히 다음 키만 받는다.

```json
{
  "expected_revision": 1,
  "actor": "로컬 기록자",
  "reason": "선택한 보존 자료를 비교한 기록 사유",
  "selected": [
    {"work_id": "등록된 다른 UUIDv4", "expected_revision": 1, "note": "선택 자료의 비교 메모"}
  ],
  "analyst_assessment": {
    "verdict": "UNRESOLVED",
    "reason": "이 명시적 비교 범위에 대한 판단 근거와 한계",
    "evidence_work_ids": ["anchor 또는 선택한 등록 업무의 UUIDv4"]
  }
}
```

actor는1–80자, 기록 사유·분석 사유는1–2000자, note는 null 또는 최대1000자다. `evidence_work_ids`는 anchor/selected 집합 중 중복 없는1–9개이며 반드시 분석 사유를 제공한다. `verdict`는 `TRUE_POSITIVE / FALSE_POSITIVE / BENIGN / UNRESOLVED` 중 하나다. 서버는 `principal_trust=LOCAL_SELF_REPORTED`, `scope=LOCAL_TIMELINE_ASSESSMENT_ONLY`를 붙인다. 이것은 해당 비교 범위의 **별도 로컬 분석 의견**이며 원 생산자 판정·현재 침해·인증된 사람/운영 승인·AI ACCEPT가 아니다. 근거가 부족하다는 이유와 범위를 밝힌 UNRESOLVED 의견도 유효한 조사 기록이다.

POST는 source facts·원천/문서 해시·파일 경로·모델 설정·승인 키를 받지 않는다. 기존 Origin·X-Aegis-Review:local·JSON 조건을 요구한다. 성공 응답은 기존 work detail envelope다. 이후 명시적 GET으로 새 timeline을 읽는다. 자동 재시도·자동 재개·자동 저장은 없다.

## 저장·경합·이력

기존 schema_version1 journal에 **처음 명시 저장할 때만** `investigation_timeline` 필드를 추가한다. 이전 행에는 기본값/새 키를 주입하지 않아 기존 dictionary·개별행 bytes/digest·전역 및 업무별 hash chain을 보존한다. 이 선택 필드는 schema1의 기존 `_revision` 경로에서 체크리스트와 함께 그대로 복사되며 일반 업무 편집·질문 저장으로 사라지지 않는다.

timeline 저장도 기존 `_commit`의 배타 잠금·동일 FD·해시 검증·원자 교체를 재사용한다. 잠금 안에서 anchor와 모든 선택 Work의 `expected_revision`을 현재 journal에 대조한 뒤, 서버가 원 context에서 metadata를 투영한다. 각 동결 선택은 정확한 Work ID/revision/entry SHA/source context SHA에 결속한다. 이후 journal을 읽을 때도 해당 과거 행의 투영과 정확히 일치하는지 검사한다. HTTP가 임의 metadata를 만들어 넣을 수 없다.

선택한 업무가 바뀌면 이전 자료/메모/의견을 자동으로 새 revision에 결합하지 않고 `RETAINED_WITH_CHANGES`로 보존한다. 원천 읽기 부재/STALE 역시 과거 자료를 지우지 않는다. 보존 비교의 편집 자체는 가능하지만 다음 POST는 화면에서 명시한 정확한 선택 revision을 다시 확인한다. anchor 자체의 일반 메모 개정만으로 source context를 새 사건처럼 바꾸거나 자기업무 선택의 즉시 stale 루프를 만들지 않는다.

CLOSED 업무의 저장은409로 차단한다. 기존 업무 endpoint로 명시 재개해야 한다. stale revision/선택 revision 충돌 역시409이며 입력을 보존해 다시 조회한다. 잘못된 선택/사유/근거/추가필드는422, 저장소/원천 장애는 기존 고정 오류/불가용 표시를 따른다. 동일 원천의 현재 건강과 source/review가 commit까지 원자적으로 불변이라고 주장하지 않는다. 원자적으로 대조하는 범위는 기존 로컬 journal의 선택 revision들이다.

## 보고서·기존 AI 보존

timeline이 없으면 이전 보고서 반환 bytes를 바꾸지 않는다. 저장된 경우에는 기존 보고서의 전체 반환을 정확한 prefix로 두고, 시간순 비교·출처·시각 역할·개정/원천 상태·별도 로컬 의견을 끝에 추가한다. 이 과정의 anchor revision이 보고서 본문과 달라졌으면 새 자료를 섞지 않고 부록 불가용으로 표시한다. 이후 개정의 업무 이력 본문이 이전 개정 보고서와 동일하다는 뜻은 아니다. 이전 보고서 사본·이력은 보존한다.

현재 AI 입력·input/draft/proof SHA·로컬 검토·질문 basis를 자동 변경하지 않는다. 여러 관측을 고른 사실은 자동 상관 규칙·공격 캠페인·전체 TC-CORR/E2E 완료가 아니다. 새 DB/설정/검증 framework·모델 호출·조치·후보 적용·지식 승격은 추가하지 않는다.

## 확인 범위와 원복

### 2026-12-01: 보존 필드 비교표

GET 응답에 읽기 전용 `field_comparisons` 배열을 추가한다. anchor와 **저장된 selected snapshot** 각각을 비교하며 작성 중인 UI 선택이나 선택 업무의 최신 metadata로 대체하지 않는다. 각 비교는 선택 Work ID/revision과 양쪽 source context SHA에 결속한다. 기존 저장 schema/selection hash/원장은 변경하지 않는다. POST는 이 필드를 받지 않는다.

비교 항목은 `src_ip, dst_ip, src_port, dst_port, protocol, source_timestamp, manager_timestamp` 7개다. 실제 원 값은 보존하면서 IP 표기를 정규화하고 알려진 프로토콜 라벨의 대소문자를 비교한다. 시각은 같은 역할끼리만 timezone을 고려해 비교하며 차이는 `선택−기준` 초다. 원천 발생 시각이 없으면 Manager 시각으로 채우지 않는다. 포트0도 실제 값으로 보존한다.

결과는 `SAME_VALUE / DIFFERENT_VALUE / MISSING_BOTH / MISSING_ANCHOR / MISSING_SELECTED`이며 누락값끼리는 일치가 아니다. `same_incident=NOT_ESTABLISHED`는 이 필드 비교만으로 동일 사건을 입증하지 않는다는 범위다. 기존 분석가 의견·원천 판정·AI 검토를 대체하지 않으며 같은 흐름·현재 신원·침해·튜닝/상관 정확도도 증명하지 않는다. 화면과 보고서에 값/누락·시각 역할·보존 개정을 함께 표시한다. AI 입력이나 모델 호출은 추가하지 않는다.

새 좁은 시험은 synthetic 임시 WorkStore에서 기존19행의 개별 bytes/hash·원 권위, timezone/미제공 시각, 출처, 자기/중복/8개 초과·stale/닫힘·추가 facts 거부, 선택 과거행 결속·위조 거부, 체크리스트/일반 편집 보존, 원천 부재의 동결 비교, 기존 보고서 prefix/무필드 bytes와 HTTP 경계를 다룬다. 시험 코드를 실제 운영 결과로 표시하지 않는다. 실제 사용자 흐름과 검사 결과는 구현 묶음 후 별도로 기록한다.

원복은 이 선택 UI/새 endpoint를 숨기는 것으로 기능 사용을 멈출 수 있다. 이미 timeline을 가진 journal에는 구 코드가 새 optional 필드를 이해하지 못하므로 **구 parser를 같은 journal에 그대로 연결하지 않는다**. 현재 compatible reader를 유지하거나 변경 전 사본을 별도 읽기 용도로 선택한다. 사본 선택 시 이후 기록을 삭제/덮어쓰지 않는다. 원천·원 판정·기존19개 기록·새 기록·FAIL은 보존한다.
