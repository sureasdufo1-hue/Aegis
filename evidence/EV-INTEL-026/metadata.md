# EV-INTEL-026 — 인증 V2 단일 실모델·로컬 채택·질문/보고서

Evidence ID: EV-INTEL-026  
Requirement: 근거/판정 주체/시각 구분, 실제 모델·검토·조사·보고서 흐름  
Design: AUTH_BRIEFING_GROUNDING_2026-11-29  
Implementation Phase: 기존 auth/H1 업무의 V2 native1회와 모델 없는 후속 조사  
Test: 실제 native/UI/API/입력·출력·review/cache/journal/download 대조와 독립 의미 읽기  
Scenario: 기존 O1/A1/H1, 새 공격/수집0, 이전3회 FAIL 보존  
Timestamp: generated2026-11-28T23:28:35.207492Z, 질문 저장23:34:36Z  
Component: 승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/8192, 표준 Host8878/소유 preview8879  
Expected: 주소/시각/null/근거 역할·불확실성 보존  
Actual: 정확한 원천 선택 요약/첫 질문, H1 시점 한정 추가 질문, 로컬 ACCEPT·UNKNOWN2 저장  
Result: PASS — 이 단일 출력 의미·사용 흐름만  
PCAP: 신규 없음  
Rule: O1의 Wazuh5760은 원 분류이며 침해 판정 아님  
Incident: source NOT_VERIFIED·accepted=false·UNRESOLVED·조치/승인0  
ATT&CK: 새 매핑 없음  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 commit 없음

[실행 기록](../../docs/04-deployment/AUTH_V2_NATIVE_EXECUTION_2026-11-29.md)·[native 원 출력](native-output.json)·[선택 역할 정책](prepared-role-policy.json)을 따른다. 요약과 첫 질문은 서버 선택지이며 추가 질문만 모델 작성이다. 문장을 사후 수정해 통과시키지 않았다. 단일 정확성은 범용 자율 판단/정확도 인수가 아니다. 추가 질문이 일반적이라는 한계와 실제240.562초 지연을 남긴다.

[로컬 검토](local-review.json)는 Codex 자체 기재 의견이며 인증된 사람·원천·침해/운영 승인이 아니다. 별도 수정 의견은 원 native와 분리했다. [모델 없는 조사](model-off-flow-summary.json)는 원16records를 보존한17번째 기록/auth개정3·UNKNOWN2·19590B 동일 다운로드다. 새 실측 증거나 개선 후보를 만들지 않았다.

[소유 runtime](runtime-lifetime-summary.json)의 PASS는 lifetime만이다. 요청1/다운로드0/재시도0이며 cleanup exit1·listener_after=[]를 구분한다. 새 모델/버전 변경0,8879/11434·Ollama process 부재와 기본8878 모델 비활성을 확인했다. 기존 두 기각 draft·review2개 prefix·FAILED sequence3 사본과 EV-INTEL-023의3 FAIL은 보존한다. 새 draft는 sequence4다.

현재/사건 시점 신원·자산 영향·침해·새 전송·실시간 성능·전체 AI/Release는 미인수다. 정식10 PASS/4 BLOCKED를 유지한다. IMPLEMENTATION IN PROGRESS.
