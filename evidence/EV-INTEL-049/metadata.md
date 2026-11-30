# EV-INTEL-049

Evidence ID: EV-INTEL-049

Requirement: 근거 대상과 자연어 질문 분리, 출처/검토/판정 경계 유지

Design: DESIGN-ISSUE-OBSERVATION-QUESTION-COHERENCE-2026-12-01

Implementation Phase: 구조화된 대상 선택·체크리스트/화면/보고서 연결

Test:163 PASS 합성 회귀, 실제 모델1 FAIL, 실제 실패 화면·원장/소유 서버 종료 확인

Scenario: 기존 보존 업무0ea51157-b89e-4c09-911f-ac48973575b0

Timestamp: 2026-11-30T20:06~20:10UTC / 2026-12-01KST (실제 모델 세션)

Component: 기존8878·Qwen2.5 7B Q4_K_M8K/Ollama0.33.3

Expected: 정확한 대상 선택과 사용 가능한 한국어 조사 질문

Actual: 대상 분리 구현, 실제 출력 후행 READ_MATERIAL_MISSING 거부·새 초안 없음

Result: FAIL — 실제 질문 수용; 합성 검사/실패 보존과 별도

PCAP: 새 트래픽·PCAP 없음

Rule: 기존100100metadata이며 SID·UA·정찰/침해 추정 없음

Incident: NOT_VERIFIED / UNRESOLVED / accepted=false / actions=0

ATT&CK: 새 기법 귀속 없음

Git Commit: 기반a4f278a; 최종 실제 Git 이력 참조

거부 질문 원문은 digest-only 실행 기록에 없다. 한국어 문법·새 초안의 실제 채택/보고서·ELK 동일 부하 성능은 검증되지 않았다. 이전 FAIL·반려는 보존한다. 상세 범위는 배포 기록과result.json에 구분한다.
