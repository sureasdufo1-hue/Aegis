# 일반 관측 질문의 생성·검사 정합화 결과

Status: FAIL — 실제 한국어 질문 품질은 해결되지 않았다. 아래 source 변경·선택 검사·검토/정리 결과와 구분한다.

## 변경

직전 EV-INTEL-047의 CANDIDATE_FIELD_ROLE_MISSING을 확인했다. 후행 검사는 등록 후보와 관측의 필드 역할을 요구하지만 일반100100의 생성 pattern은 역할이 없는 질문도 허용했다. 기존 trusted candidate_link_targets와 해당 질문이 인용한 참조에서 실제 주소 역할만 도출해 context_question의 생성 조건에 반영했다. 후보가 없을 때 역할을 만들지 않고 문장 접두문·raw 필드명·주소 값을 강제하지 않는다.

같은 보존 업무에서 대상은dst_ip뿐이다. 소스 역할을 목적 역할로 바꾸거나 현재 신원·정찰·SQL 실행을 확정하지 않는다. 기존 참조 배열·주소/필드 역할·시각·명령/조치 금지 검사는 유지했다. 모델·VMware·고정 버전은 바꾸지 않았다.

첫 응답은 QUESTION_LENGTH_INVALID였다. 이 영수증만으로 길이의 상한 초과/하한 미달을 구분할 수 없다. 초기에 ‘초과’라고 표현한 설명은 철회한다. 별개로 생성 pattern의 자유 구간 합계가 후행93자 상한을 넘을 수 있는 불일치를 확인해, 역할과 종결어미를 포함한 전체 pattern을93자 안에 묶었다.

둘째 응답은 READ_MATERIAL_MISSING이었다. 일반 관측 생성 pattern에 읽을 자료·조사 동사를 필수 anchor로 넣되 가능한 순서를 허용했다. 과거 참고를 인용하는 evidence_question은 과거/현재 구분 anchor도 사용한다. 후행 검사는 계속 권위이며 이 변경이 모든 품질 오류를 방지한다는 주장은 아니다. 변경은 같은 일반100100 경로에 한정하며 웹·인증·Canary 계약을 유지했다.

## 검사와 실제 고정 모델

최종 기존 영향 검사142 PASS/1 기존 deprecation warning, Ruff/whitespace 통과다. 중간142건들을 합산하지 않는다. 누락/다른 필드 역할·자료 누락·동사 누락·긴 문장을 생성 pattern에서 거부하고, 자연스러운 서로 다른 문장 순서·기존 후행 참조/주소/조치 거부를 확인했다.

업무0ea51157-b89e-4c09-911f-ac48973575b0의 실제 보존 맥락을 같은 고정 Qwen2.5 7B Q4_K_M8K/Ollama0.33.3의 별도 소유 세션3개에서 각1회 생성했다. 새 다운로드·자동 재시도·fallback은 없다. ELK는 이번 확인 중 정지 상태이며 동일 ELK 부하 성능 대조가 아니다.

|요청|관측|품질 결과|
|---|---|---|
|역할 pattern 추가|HTTP503/121.400초·응답/후행 신원 확인·QUESTION_LENGTH_INVALID|FAIL,초안 없음|
|길이 pattern 정합화|HTTP503/115.058초·응답/후행 신원 확인·READ_MATERIAL_MISSING|FAIL,초안 없음|
|자료·동사/과거 구분 조건 추가|HTTP200/118.493초·형식 통과·실제 초안|한국어와 식별자 조각 결합 문제로 로컬 REJECTED·품질FAIL|

마지막 draft SHA는db3ad362ceec298dd3e84073f3a1a218e0b0becc5e24309ebb2e063963ecbfa3, input SHA는b5a3d557fb7f98a4fbbdbea9ae812c634e69294585bf104a5d92ef0a9a6087c7이다. 원 모델 질문을 사람이 고쳐 모델 출력으로 표시하지 않았다. 현재·이전 반려/FAIL은 별도로 보존한다. 요청 시간은 단일 요청 구간이며 냉기동/재사용 SLA나 성능 개선률이 아니다.

형식 조건을 강화하면 한국어가 해결된다는 접근은 이 사례에서 충분하지 않았다. [근거 대상 선택과 본문을 분리할 설계 문제](../02-architecture/DESIGN-ISSUE-OBSERVATION-QUESTION-COHERENCE-2026-12-01.md)를 기록했다. 다음 계약은 아직 구현하지 않았으며 현재 근거 검사를 우회하지 않는다.

실제 기본 콘솔의 GET은 마지막 초안을REJECTED로 반환했고, 기존 report 경로에서도 결정REJECT와 검토 사유를 확인했다. 보고서는18880bytes/SHA256 `4b3f8d5be20c29afd2ca60c4691cf2a9c8a706defa1cf8d2d5d7b1738f45bf18`이다. 이번 보고서 확인은 실제 HTTP API이며 새 브라우저 다운로드·화면 확인을 했다고 주장하지 않는다. 모델 세션3개는 각각runner exit0/후행listeners=[]/소유 자식0을 확인했다. lifetime 영수증의PASS는 출력 품질이 아니다. 기본8878은model/ELK reader off로 복구했다. 조사 원장77개는 변경 전과 byte-identical이며 새 로컬 반려1건 외 원 판정·조치·승인은 생성하지 않았다.

## Phase Result

Phase: 일반 관측 질문의 역할·길이·자료 조건 정합화와 실제 검토
Status: FAIL — 실제 질문 품질 미해결
Completed: 생성 조건 정합화·142 영향 검사·실제3생성·명시 반려·설계 원인/후속안 기록
Runtime Values: 기존8878·고정 Qwen/Ollama·기존 보존 업무
Tests:142 PASS(합성 영향 검사),실제3건 품질FAIL,최종 형식 통과를품질PASS로세지 않음
Evidence: EV-INTEL-048
Issues: regex 본문 강제의 일관성 한계,구조화된 근거 대상과 자유 질문 분리 구현 필요
Changes: 기존 AI 질문 계약·선택 검사·설계/실행 문서,새 인프라·모델·검증 체계 없음
Git: 기반eb94e1e;최종 실제 이력 참조
Gate: 전체 승격0,이전 FAIL 유지
Next Phase: 위 설계 문제에 따라 명시적 근거 대상 선택·검토/화면/보고서의 결속을 구현한다. 고정 질문을 모델 생성으로 바꾸어 세지 않는다.
