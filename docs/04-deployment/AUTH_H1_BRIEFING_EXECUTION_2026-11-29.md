# 인증·H1 AI 브리핑의 실제 실패와 근거 역할 보완

2026-11-29 KST. [표준 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)과 승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/8K로 기존 인증 업무 `2e236805-04ad-450c-94fb-2759323cb68b`를 실행했다. **이번 인증 AI 출력의 실제 의미 인수는 FAIL이다.** 최신 V2 선택 계약은 소프트웨어 검사만 통과했으며 native 출력은 NOT VERIFIED다. [EV-INTEL-023](../../evidence/EV-INTEL-023/metadata.md)·[구현 계약](../03-design/AUTH_BRIEFING_GROUNDING_2026-11-29.md)을 함께 읽는다.

## 실행 범위와 실패 보존

표준8878은 모델 비활성을 유지하고, 분리한8879 journal 사본과 기존 protected AI cache를 명시적으로 구성했다. 각 CLI는 native generate 예산1로 시작했다. 첫 실패 뒤 코드 수정·영향 검사·새 입력을 만든 다음 별도 CLI/명시적 UI 동작으로 다음 요청을 실행했다. 총3회이며 backend 자동 재시도·fallback·추가 다운로드는0이다. 현재 VM·IDS·SIEM/모델 버전·네트워크/방화벽 변경·새 공격 시험은0이다.

| 실행 | 원 native 출력에서 확인한 사실 | 판정·처리 |
|---|---|---|
|1 · prompt2696/output323, native151.91초|signature=null을 decoder sshd로 대체, dst_ip=null을 Agent 주소로 대체, Manager 시각의 역할/정밀도 손실, R1 내용/O1·A1 인용 불일치와 서술형 질문|FAIL. 실제 UI에서 REJECT, 원문/검토/14,198B 동일 다운로드 보존|
|2 · prompt3330/output345, native184.76초|원천 선택 요약은 정확하고 H1 질문은 실제 시점 구분 질문. 첫 질문/이유가 A1 Agent 등록 주소를 요청자 src_ip와의 일치성으로 전이|FAIL. 실제 UI에서 REJECT, 원문/검토/14,437B 동일 다운로드 보존|
|3 · prompt3501/output357, native203.92초|요약과 H1 질문은 제공됐지만 같은 Agent/src 역할 오류 재현|FAIL. 새 candidate-role 후검증이 `OBSERVATION_AUTH_CANDIDATE_ROLE_INVALID`로 저장 전 차단. cache FAILED/sequence3/draft_sha256=null, 새 성공 초안0|

시간은 native 서버 응답의 total_duration이며 전체 CLI lifetime·브라우저 왕복·첫 모델 적재 시간과 구분한다. 각 요청 원문과 decoded native API 응답은 private에 보존했다. 모델 문장을 수정해 성공 초안으로 등록하지 않았다. 첫 두 로컬 검토는 Codex가 자체 표시명으로 기록한 의견이며 인증된 사람/원천 승인·침해 판정·운영 승인과 다르다. 세 번째는 저장 전 거부라 새 draft/review가 없다.

## 구현한 보완

- auth 전용 AUTH_SYSTEM/schema/input SHA가 같은 source-derived summary 선택지를 사용한다. 발생/Manager 시각, null, decoder/signature, Agent/destination, 계정 SHA의 역할을 분리한다. non-auth SYSTEM/VERSION과 기존 B/C 입력 SHA는 그대로다.
- 실제 `matched_addresses`를 reference/asset/관측 필드/주소로 결속한다. 이번 A1은 Agent 등록 주소10.77.30.20의 후보 연결이며 요청자10.77.20.20과의 동일성 기준이 아니다. 이 검사로 실제 세 번째 잘못된 출력의 저장을 차단했다.
- 최신 V2는 연결 확인 질문/이유도 실제 역할에서 만든 선택 쌍으로 제한한다. 추가 H1 조사 질문은 모델이 작성한다. 화면/보고서에 요약·연결 질문의 선택 방식과 추가 질문의 작성 방식을 나누어 표시한다. V2의 native 생성·의미 인수는 아직 하지 않았다.
- 온전한 과거 입력의 draft는 INPUT_CHANGED로 보존하고 명시적인 새 생성만 허용한다. 손상된 cache/proof를 이 상태로 완화하지 않는다. FAILED head는 이전 실패·현재 성공 초안 없음으로 보여주며 기각 초안으로 fallback하지 않는다.
- 완료 응답의 근거 후검증 실패를 원천 연결 장애와 구분한다. 화면에는 고정 안전 안내만 표시하고 원 모델 문장·동적 오류를 오류 안내에 반사하지 않는다. 원천은 NOT_VERIFIED, accepted=false, 침해 UNRESOLVED·조치0을 유지한다.

## 검사·표준 경로·보존

수정 단계160개, candidate-role 단계173개, 최종 V2/실패 상태/UI 묶음188개가 통과했다. 서로 중복되므로 합산하지 않는다. 최종188개는 합성 단위·API/UI·기존 source/cache 회귀이며 native 모델 품질 PASS가 아니다. 선택 Python lint와 JS 구문 검사도 통과했다. 실제 V1/model 호출의 의미 실패는 이 결과로 지우지 않는다.

각 새 입력을 cache에 쓰기 전에 표준8878에 호환 코드를 먼저 반영했다. 최종8878은 모델 옵션 없이 원 private 설정으로 실행하며 auth GET은 `OBSERVATION_PREVIOUS_GENERATION_FAILED`, 성공 draft null, 생성 불가를 반환한다. 실제 사용자 탭과 동일 다운로드 보고서에서 실패 보존 안내를 확인했다. 업무 원장15records와 기존 B/C draft/state/review·표준 설정은 보존하며, 기존 B/C14,933B·웹8,105B 보고서의 SHA와 원 입력을 대조했다. 새 auth 질문 답변·개선 후보·조치는 만들지 않았다.

세 CLI의 소유 서버 종료와 11434/8879 listener 부재·cache 보존을 확인했다. Windows Ctrl+C 후 외부 PTY/CLI exit1과 owned-server cleanup exit1을 관측했으며 CLI exit0·범용 정상 종료를 주장하지 않는다. runtime receipt의 PASS는 OWNED_RUNTIME_LIFETIME_ONLY_NOT_OUTPUT_SEMANTIC_REVIEW 범위다. 최종 모델 프로세스0이고 표준8878만 유지한다. reader의 기존 정확한 index·검토 종료를 연장하지 않았다.

원복은 모델 옵션과 선택 AI 연결을 해제해 Core/기존 업무를 유지하는 방식이다. 이전 unsafe 계약을 복원하거나 FAILED head를 성공으로 바꾸지 않는다. 원 native 응답·두 기각 draft/review·세 실패 기록·188개 검사·private 복구 사본은 `runtime/auth-h1-briefing-2026-11-29/`에 보존한다. 실제 배포 전 버전 전체로 되돌리는 원복 시험은 이번에 실행하지 않았다.

## Phase Result

Phase: 인증·H1의 실제 AI 초안/기각/보고서와 source-role 보완  
Status: FAIL — 세 native 인증 AI 의미 인수. V2 native는 NOT VERIFIED.

Completed: 실제 생성3회·의미 실패 분리·REJECT2건/동일 다운로드·저장 전 차단1건·V2 선택 계약/실패 UX·표준 모델 비활성 복귀.  
Runtime Values: 승인7B Q4_K_M/Ollama0.33.3/8192 유지, native 총3, 각 세션 예산1, 추가 다운로드/자동 재시도/조치0.  
Tests: 최종 소프트웨어188 PASS; 실제 의미3 FAIL. 서로 다른 판정 범위다.  
Evidence: EV-INTEL-023와 위 접근 제한된 원문·cache/검토·runtime 영수증.  
Issues: V2의 실제 생성·의미·채택 질문/보고서 흐름은 미인수. 기존 native AI 사례나 전체 모델 정확도로 일반화하지 않는다.  
Changes: auth 근거/질문 역할·enum·stale/failed cache 표현·UI/보고서/회귀. 승인 구조·모델·기술 버전 변경0.  
Git: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 stage/commit/push 없음.  
Gate:10 PASS/4 BLOCKED 유지. 전체 IMPLEMENTATION IN PROGRESS.  
Next Phase: 기존 EV-WAZUH-009의 중립 volume 후보를 canonical Wazuh source/운영 경로에 반영해 남은 실제 Core 항목을 닫는다. V2 native AI 인수는 별도 열린 항목이며 성공으로 대체하지 않는다.
