# EV-INTEL-023 — 인증 AI 의미 실패·기각과 저장 차단

Evidence ID: EV-INTEL-023  
Requirement: AGENTS§9/16/17/19/28, 원천·AI 검토·조치 승인 분리와 근거 없는 단정 금지  
Design: docs/03-design/AUTH_BRIEFING_GROUNDING_2026-11-29.md  
Implementation Phase: 기존 인증·H1 업무의 실제 모델 실행/검토/보고서와 auth V2 보완  
Test: native3회·UI기각2/동일 다운로드·저장 전 거부1·최종 합성 소프트웨어188 PASS  
Scenario: 기존 인증 업무2e236805-04ad-450c-94fb-2759323cb68b와 H1; 새 공격/게스트 수집0  
Timestamp:2026-11-29 KST, 원 관측/Manager 시각과 모델 생성/검토 시각을 분리  
Component: 승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/8192·표준 host console·기존 cache/로컬 review  
Expected: 인증 필드/주소 역할·정확한 시각·원천 한계를 지키는 실제 한국어 초안/질문  
Actual: 첫2회 의미 실패를 원문 그대로 기각하고,3번째 역할 오류는 새 후검증이 저장 전 거부  
Result: FAIL — 이번 native 인증 AI 의미 인수. 최신 V2 native는 NOT VERIFIED  
PCAP: 새 수집0; 본 기록은 packet/IDS gate가 아님  
Rule: 기존 Wazuh5760 분류는 관측 맥락이며 룰/기술 버전 변경0  
Incident: 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED·조치0 유지  
ATT&CK: 새 매핑 없음; NOT VERIFIED  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 commit/stage/push 없음

[실행 기록](../../docs/04-deployment/AUTH_H1_BRIEFING_EXECUTION_2026-11-29.md)은 세 실패와 V2의 미검증 범위를 구분한다. [native 실행 요약](native-execution-summary.json)의 runtime lifetime PASS는 모델 의미 검토 PASS가 아니다. 각 CLI의 예산1, 총3회, 코드 변경 후 별도 명시 요청, 자동 재시도/다운로드0을 구분한다. Ctrl+C 후 CLI/서버 종료1을 보존하며 exit0이나 전체 운영 정상 종료를 주장하지 않는다.

[실패1](semantic-failure-01.json)·[실패2](semantic-failure-02.json)는 각각 UI REJECT와 동일 보고서 다운로드에 연결한다. [실패3](semantic-failure-03.json)은 native 완료 응답의 역할 오류와 FAILED/sequence3/draft null 상태다. native-output 파일3개는 **FAIL인 모델 문장**을 그대로 포함하므로 원천 사실·채택된 AI·안전한 조치안으로 사용하지 않는다. 실제 Manager 원문·credentials·SMBIOS·절대 raw 경로를 공개하지 않았다.

[소프트웨어188개](software-checks.json)의 PASS는 fixture/API/UI/회귀 범위다. [최신 V2 준비](latest-v2-preparation.json)는 요약/연결 질문을 원천 역할 선택으로 제한하고 추가 질문은 모델이 작성하는 구현이며 native 생성·의미 인수는 아직 없다. 이전 실패를 새 성공으로 소급하지 않았다.

[표준 최종 상태](standard-final-check.json)는 모델 비활성·실패 안내·원 journal15records와 기존 보고서/파일 보존을 확인한다. 새 질문 답변·후보·조치는0이고 원천/침해 판정도 변하지 않았다. 정식 원장10 PASS/4 BLOCKED와 이전 FAIL을 유지한다. 전체 IMPLEMENTATION IN PROGRESS이며 다음 Core 작업은 기존 native 후보를 canonical Wazuh 분류 원천에 반영하는 것이다.
