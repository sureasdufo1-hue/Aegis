# AI 실패와 독립된 인증 조사 안내·업무 기록

2026-11-29 KST. [표준 관제 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 기존 인증 업무에서 [고정 안내 계약](../03-design/MANUAL_OBSERVATION_GUIDE_2026-11-29.md)을 구현하고 실제 UI 저장·재열기·다운로드를 확인했다. 증거는 [EV-INTEL-024](../../evidence/EV-INTEL-024/metadata.md)다. 모델을 새로 호출하거나 기존 AI ACCEPT 조건을 완화하지 않았다.

## 실제 사용 흐름

1. 기존 auth 업무 `2e236805-04ad-450c-94fb-2759323cb68b`의 인텔리전스를 열었다. `next_questions`를 **고정 조사 안내 · 모델 사용 안 함**으로 표시하고 원천 사실 확정/AI 채택이 아님을 확인했다.
2. 자산 신원 확인 질문의 **다음 조사에 담기**를 눌렀다. 기존 `next_action` 입력 뒤에 질문·업무 개정·원천/인텔리전스 참조만 추가하며 자동 저장하지 않았다. 기존 사유·AI 답변·후보·업무 본문을 바꾸지 않는 것은 좁은 UI fixture로 별도 확인했다.
3. 실제 H1의 수집 시각2026-11-28T21:32:17.507020Z와 O1의 Manager 기록 시각16:03:54.684000Z를 구분하는 조사 사유를 적었다. 수집 당시 VM/SSH/boot/SSHD 결속을 과거 사건 시점 신원으로 소급할 수 없으므로 자산 후보 연결만 유지하고 사건 시점 신원·현재 영향은 미확인으로 남겼다. 작성자는 **Codex 로컬 조사 · 자체 기재**이며 인증된 사람 승인으로 표시하지 않는다.
4. 기존 업무 저장 버튼으로 상태를 NEW→WAITING, 개정을1→2로 기록했다. 원 journal15개 records가 정확한 prefix로 보존되고16번째 record만 추가됐다. 원천 context 전체와 NOT_VERIFIED·침해 UNRESOLVED·조치/승인0은 유지했다.
5. 원천·업무를 다시 열어 개정2·조사 사유·안내를 확인했다. 저장 AI는 여전히 `OBSERVATION_PREVIOUS_GENERATION_FAILED`/성공 초안 null이며 신규 생성은 비활성이다. 기존3회 FAIL·두 기각 draft/review·FAILED head를 수정하지 않았다.
6. 실제 브라우저의 업무 부록 다운로드11290B가 API UTF-8와 같았다. SHA-256은 `c45194a8efbd94a00419759e27248012ee206a1238eb7e1fb9acd1e91c626e96`이다. 이전9963B 보고서도 private 사본으로 보존했다. 새 이력 보고서는 현재 개정과 이력을 다시 출력하므로 이전 보고서 전체의 prefix 불변을 주장하지 않는다.

## 영향과 보존

프런트엔드만 변경하고 새 backend/API·수집기·모델·권한·VM·Wazuh 설정은 추가하지 않았다. 표준8878 프로세스는 유지하고 새 static 파일을 브라우저에서 다시 읽었다. 현재 로그 접수의 PARTIAL 거부·reader 날짜/기한·AI 채택 후 질문/후보 조건은 그대로다. 고정 질문은 새 증거 등록이나 채택된 AI 질문이 아니다.

기존 B/C14933B/SHA `6be6554f5196ded53daa66e371f423f16a7b6f976ccd42819515cdba71269b45`와 웹8105B/SHA `e05fb7a7515f29c063811fa638e3fbe357872b1293a0fbaee53e0b62edadbe43` 보고서는 byte/hash가 같다. 기존 AI cache7개·표준 private 구성·모델 lock·정식 원장도 편집 전 SHA를 유지한다.

모델 비활성/FAILED·미저장 입력 보존·업무/개정/맥락 변경·중복/길이·종료/처리 중 거부·문자열 안전·기존 관측/AI/업무/후보를 포함한104개 검사가 통과했다. 합성 UI/API 회귀와 실제 브라우저 저장·다운로드는 서로 다른 근거다. JS 구문 검사 exit0도 별도로 확인했다.

후행 확인 helper의 첫 두 가정 오류도 보존한다. 첫 번째는 기존 Markdown escape를 고려하지 않은 raw substring 비교, 두 번째는 기존 API의 `briefing_draft`를 `draft`로 잘못 읽은 것이다. 제품/API/보고서나 업무를 고치지 않고 원래 출력 형식에 맞게 대조했다. 이 두 확인 시도는 저장/다운로드 뒤의 읽기 검사이며 추가 업무 저장·모델 호출은0이다.

복구 사본·원 journal·원/새 보고서·확인 실패 영수증은 접근 제한된 `runtime/manual-observation-guide-2026-11-29/`에 있다. UI 연결을 되돌릴 때는 편집 전 static 사본을 검토해 복원하고 새 업무 개정·보고서·AI FAIL은 보존한다. 원 journal로 실제 기록을 덮어쓰거나 실패를 성공으로 바꾸지 않는다. 이번에 실제 원복 실행은 하지 않았다.

## Phase Result

Phase: AI가 비활성/실패인 기존 auth 업무의 고정 안내→수동 기록→보고서  
Status: PASS — 위 UI/저장/다운로드와104개 영향 검사 범위만.

Completed: auth 전용 안내·입력 추가·명시 저장1회·개정2 재열기·11290B 동일 다운로드·원15records/기존 보고서/AI 보존.  
Runtime Values: 표준127.0.0.1:8878, 모델 NOT_REQUESTED/model_started=false, 신규 모델·조치·승인0.  
Tests:104 passed, JS 구문 exit0, 실제 UI·API·download·journal prefix/hash 대조. 두 helper 기대 오류 보존.  
Evidence: EV-INTEL-024, 선행 EV-INTEL-021/022/023, 접근 제한된 사본과 영수증.  
Issues: 사건 시점/현재 신원·자산 영향·auth AI V2 native·전체 조사/Release는 미확인/미완료.  
Changes: console.js, 좁은 UI 회귀, 고정 안내 설계/실행 기록. 승인 VMware·모델·고정 버전 변경0.  
Git: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.  
Gate: 기존10 PASS/4 BLOCKED 유지. 전체 IMPLEMENTATION IN PROGRESS.  
Next Phase: Wazuh100104의 근거 없는 침해 확정 수정, 자산 영향의 부족한 근거를 조사로 이어가는 기존 경로 보강.
