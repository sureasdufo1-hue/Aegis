# EV-REPO-019 — 통합 이벤트·권한·대상·저장 연결의 로컬 회귀

Evidence ID: EV-REPO-019  
Requirement: 사용자 승인 계획1~2, 실제 원문 보존·최소권한·엄격한 스키마와 잘못된 성공 판정 방지  
Design: 승인 ADR-015/016/017 A안; [구현 기록](../../docs/04-deployment/STORE_CONTRACT_IMPLEMENTATION_2026-11-25.md)  
Implementation Phase: 소스 구현 후 로컬 계약 확인. 실제 저장 배포·전체 SIEM 인수 아님  
Test: 새 unified/policy/target/journal/execution과 기존 ECS adapter/store/transport/pipeline/archive/ingestion  
Scenario: 명시적 전체 이벤트·exact UTF-8·권한/대상 불일치·민감정보·소스 보강 거부·중복/응답 유실·손상 장부  
Timestamp: 최종 JUnit 시작2026-11-25 17:02:47.429844 KST  
Component: Python source contracts; SYNTHETIC fixtures와 교체된 transport  
Expected: 형식/원문/정책/대상 결속, 외부 요청 전 거부, 불확실 저장의 무재시도·근거 보존  
Actual: 최종372개 중370 PASS·2 SKIP·0 FAIL·0 ERROR, exit0  
Result: **PASS — 실행된 로컬370개 범위만. 생략2개와 실제 runtime 인수는 제외**  
PCAP: 새 캡처 없음. 실제 PCAP 가시성·탐지·카빙 인수 아님  
Rule: 새 규칙 배포·탐지 실행 없음  
Incident: 합성 회귀 입력. 실제 침해·AI 판정 없음  
ATT&CK: 새 mapping/technique 판정 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 commit 없음

[verification.json](verification.json)은 실제 JUnit·stdout의 counts/시간/원본 SHA와 소스13개 해시를 기록한다. 원본은 private runtime에 보존한다. JUnit11.799초와 stdout11.95초는 서로 다른 측정이며 같다고 표기하지 않는다.

최초 실행은369 passed·2 skipped·2 errors였다. 기존 transport 시험의2MiB 초과 fixture가 자동 node ID에 그대로 포함돼 Windows 환경변수 길이를 넘었다. 입력/기대값을 바꾸지 않고 짧은 explicit ID만 지정한 뒤 같은 묶음을 재실행했다. 최초 FAIL·로그·XML은 보존한다. 초기 긴 출력의 후처리에서 대기한 소유 PowerShell2개는 테스트 프로세스 종료와 원본 보존을 확인한 뒤 종료했다.

두 SKIP은 해당 Windows 환경에서 심볼릭 링크 생성이 불가능해 기존 ingestion의 leaf/parent ancestry 시험이 생략된 것이다. 이를 PASS로 변경하지 않는다. 새 source 모델은 공통 계약을 검증하며 원천 분류의 정확성·전체 ECS/AI 확장·실제 계정 RBAC/FLS를 자동 인증하지 않는다.

기존 gate 원장 SHA와9개 최소조건 PASS/5 BLOCKED, 기존 원문 UTF-8 FAIL, 전체 SIEM/E2E/Release BLOCKED는 그대로다. 새 대시보드 현재 수집은 활성화하지 않았다.
