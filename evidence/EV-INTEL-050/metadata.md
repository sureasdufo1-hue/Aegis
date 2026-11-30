# EV-INTEL-050

Evidence ID: EV-INTEL-050

Requirement: 근거 대상과 모델 질문의 정확성·명시 검토·보고서 연결

Design: DESIGN-ISSUE-QUESTION-LEXICAL-ACCEPTANCE-2026-12-01

Implementation Phase: 어휘/의미 분리·역할 중심 입력·캐시 회차 수정·실제 모델/로컬 검토

Test:164 PASS 합성 회귀, 실제 모델4요청, 전송 전 실패1, 로컬 REJECT3, CUA·다운로드/API 보고서 해시 일치

Scenario: 기존 보존 업무0ea51157-b89e-4c09-911f-ac48973575b0

Timestamp: 2026-12-01KST / 실제 세션 UTC 시각은result.json 참조

Component: 기존8878·Qwen2.5 7B Q4_K_M8K/Ollama0.33.3

Expected: 근거 범위를 지키는 구체적인 한국어 조사 질문

Actual: 형식/가독성/구체성은 달라졌으나 최종 이유에서 미제공 연결 이력을 관측된 것으로 표현해 반려

Result: FAIL — 질문의 근거 정확성. 반려·보고서 연결 한정 PASS와 별도

PCAP: 새 트래픽/PCAP 없음

Rule:100100metadata의 미제공 SID·서명·발생시각 유지

Incident: NOT_VERIFIED / UNRESOLVED / accepted=false / actions=0

ATT&CK: 새 귀속 없음

Git Commit: 기반136ec27; 최종 실제 Git 이력 참조

마지막 반려 초안6a27d2ebc24c12128f8d3f193e143de40cd5ae5d86af89b32b808e3848b352df와 대상/전송 범위를 실제 화면·보고서에서 확인했다. 채택된 질문은 없고 기존 조사 원장77개·이전 FAIL은 유지한다. 상세 범위는 배포 기록과result.json에 구분한다.
