# 인증 관측 AI의 필드·주소 역할 결속

2026-11-29 KST. 기존 [관측 브리핑](RETAINED_OBSERVATION_INTELLIGENCE_2026-11-28.md)·[수집 시점 실행 정보](ASSET_RUNTIME_OBSERVATION_2026-11-29.md)에 추가한 auth 전용 구현 계약이다. 승인 모델·VMware 구조·고정 버전·원천 시각/원문 정책을 변경하지 않는다. 이 문서만으로 native 품질 PASS를 부여하지 않는다.

## 관측과 생성 역할

auth는 Wazuh sshd 규칙의 SUCCESS/FAILURE 분류 metadata다. 발생 시각/목적 IP/탐지 서명이 null이면 그대로 미제공이다. Manager 기록 시각은 원 정밀도로 별도 표시한다. Agent 등록 주소는 목적 IP가 아니며 decoder는 탐지 서명이 아니다. 계정 참조 SHA는 원천 범위 가명이며 계정 신원·의도·안전을 입증하지 않는다.

`auth_grounding`은 이 필드로 정리한 `summary_choices`와 필드 역할, 실제 후보 연결 대상을 가진다. V2에서는 요약과 연결 확인 질문/이유 쌍을 원천에서 정리한 선택지로 제한하고, 추가 조사 질문은 모델이 작성한다. 생성 요청·입력 SHA·후검증은 같은 AUTH_SYSTEM/schema를 사용한다. native 응답의 문장을 사후 수리하거나 실패를 fallback으로 성공 처리하지 않는다. non-auth SYSTEM/VERSION/기존 입력 hash는 유지한다.

새 auth draft의 `context_summary.summary_method=SOURCE_DERIVED_SELECTION`과 `context_question_method=SOURCE_ROLE_SELECTION`은 화면과 보고서에 각 작성 방식을 알린다. 기존 초안에 이 값을 소급하지 않는다. 원천 선택의 정확성과 자유 추가 질문의 의미 검토는 별개이며 둘 다 확인해야 해당 초안을 채택할 수 있다. 이 방식이 모델의 범용 정확도·침해 판정 능력을 증명하지 않는다.

## 조사 질문의 근거 역할

첫 질문은 O1과 첫 A 근거의 등록 후보 연결을 확인할 읽기 자료를 묻는다. `candidate_link_targets`는 실제 `matched_addresses`를 `reference_id/asset_id/observation_field/address`로 결속한다. 예를 들어 A1이 `agent_ip=10.77.30.20`으로 선택됐으면 Agent 등록 주소와의 후보 연결만 비교 대상으로 삼는다. 요청자 `src_ip=10.77.20.20`과의 동일성으로 바꾸지 않는다. 질문 자체에 실제 역할을 명시하고 질문·이유에 쓰인 주소도 그 대상에 한정한다. 한국어 에이전트/소스/목적 주소 표현을 허용하며 내부 키를 사용자에게 강제하지 않는다.

V2의 `context_question_choices`는 각 실제 match에서 만든 `{question,reason,evidence_refs}` 쌍이다. JSON schema의 객체/문구 enum과 후검증이 같은 쌍을 요구한다. A가 없으면 O1 원천 연결 질문 쌍만 제공한다. 모델이 잘못 작성한 문장을 이 쌍으로 바꿔 저장하지 않으며, 원 native 응답 자체가 정확한 선택인지 검사한다.

두 번째 질문은 H1이 있으면 수집 시점 자료와 사건 시점 자료를 구분할 읽기 전용 기록을 묻는다. H1이 동일 boot/PID를 관측해도 사건 시점이나 현재 상태로 소급하지 않는다. 모든 질문은 실제 질문형·물음표·읽을 자료/대조 목적을 가져야 한다. 질문/이유의 alias는 해당 evidence_refs 범위여야 하고 명령·차단·설치·재시작 요청은 거부한다. 과거에 실행한 서비스의 기록을 읽는 질문은 실행 요청과 구분한다.

이 검사는 사람의 의미 검토를 대체하지 않는다. 문법/구조가 맞더라도 다른 주소 역할의 일치성·인과관계·현재 안전 등을 암시하면 원문을 보존하고 기각한다. 원천 미검토, accepted=false, 침해 UNRESOLVED·조치0은 유지한다.

## 입력 변경과 이전 실패

기존 cache의 canonical draft SHA와 승인 모델 proof를 먼저 확인한다. 온전한 과거 초안이 새 input/ref/source/intelligence context와 다르면 고정 `OBSERVATION_CACHED_INPUT_CHANGED` 상태로 표시한다. 원문·검토는 보존하고 현재 입력의 결과로 재사용하지 않는다. 새 생성은 명시적 CLI 소유 모델·남은 예산과 별도 동작이 필요하다. 손상된 draft/proof를 입력 변경으로 완화하지 않는다. 기존 초안에 대한 새 맥락의 검토·질문 편집도 허용하지 않는다.

head가 FAILED이면 `OBSERVATION_PREVIOUS_GENERATION_FAILED`와 현재 성공 초안 없음을 표시한다. 완료 응답의 후검증 실패는 원천 연결 장애와 구분하며 안전한 고정 metadata만 읽어 새 초안 미저장·원문/실패 보존을 안내한다. 동적 오류/모델 원문을 오류 안내에 반사하지 않고 이전 기각 초안으로 fallback하지 않는다.

실제 실패 원문/기각·수정 후 native 실행·검토/보고서의 범위는 후행 [실행 기록](../04-deployment/AUTH_H1_BRIEFING_EXECUTION_2026-11-29.md)에서 판정한다. 이전 FAIL은 이후 성공과 함께 보존하며 전체 프로젝트·Release 판정은 별도다.
