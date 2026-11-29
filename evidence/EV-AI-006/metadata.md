# EV-AI-006 — PII 명시적 일회 복원과 검토 화면

Evidence ID: EV-AI-006  
Requirement: 승인 ADR-020의 PII MASK·Secret BLOCK, 명시 권한과 원문 비보존  
Design: 승인 VMware·고정 모델 유지, 선택적 암호화 메모리 세션·동일 HTTPS origin  
Implementation Phase: PII 준비·일회 복원·감사 연결·검토 화면 구현 묶음  
Test: 최신 고유 395 PASS /1 SKIP, 실제 TLS1.3 합성 HTTP 12요청, 독립 코드 검토  
Scenario: 합성 JWT·PII·Secret과 비모델 FixtureBackend. 실측 보안 사건·실제 사용자 신원·실제 모델 인수와 구분  
Timestamp: 2026-11-29 UTC. 각 XML·private 영수증의 실제 기록 시각 유지  
Component: RestorationStore·Gateway RESTORE API·혼합 v1/v2 로컬 감사·검토 UI  
Expected: 기본 off, 정확한 소유자/역할/입출력 SHA, 한 번만 원문 반환, 만료·close·오류 시 암호 참조 폐기  
Actual: TLS 12건 기대 응답·41개 로컬 감사·idle cleanup·종료 후 세션0. 실제 모델 호출0  
Result: **PASS — 구현 회귀와 실제 임시 TLS의 합성 API 기능 범위**  
PCAP: 해당 없음. 이번 결과가 IDS·실측 사건 gate를 대체하지 않음  
Rule: ADR-020 PII 6범주 MASK/5건 이상 BLOCK·Secret 20종 BLOCK 유지  
Incident / ATT&CK: 새 침해 판정·기법·탐지 효과·운영 조치 승인 없음  
Git Commit: 이 기록을 포함한 실제 전달 commit 이력 참조

[실행 기록](../../docs/04-deployment/PII_RESTORATION_EXECUTION_2026-11-29.md)·[선택 결과](summary.json)·[source/영수증 해시](artifact-manifest.json)를 따른다. 고유 testcase의 최신 결과만 집계했으며 Windows symlink 권한 부족 1건을 PASS에 포함하지 않았다. Node/DOM UI 회귀는 합성 시험이다.

복원은 consume/key 참조 폐기 → FINAL 감사 → JWT 재검증 → 세션 TTL/monotonic/소유자/해시 재검사 → 원문 응답 순서다. 감사 행의 `RELEASE_PREPARED`는 사용자 수신 완료를 뜻하지 않는다. 원문은 감사·영수증·브라우저 영속 저장에 남기지 않는다. 메모리의 포렌식 삭제·Redis·WORM·SIEM 전달 인수는 주장하지 않는다. RESTORE만 schema2이고 기존 v1 감사 bytes는 재작성하지 않는다. 구 parser로의 원복 시 기존 v2 로그를 보존하고 별도 호환 경로를 선택한다.

임시 PID22796/127.0.0.1:54181은 종료 exit0과 OS listener 소멸을 확인했다. 실제 TLS를 사용했지만 입력·신원·backend는 합성이며 실제 모델 호출0이다. RTT 약53.6~420.5ms는 왕복값으로50ms SLA PASS가 아니다.

실제 IAB는 `NET::ERR_CERT_AUTHORITY_INVALID`에서 차단되어 **브라우저 정상 복원 흐름 = BLOCKED**다. 경고 우회·호스트 CA 설치·브라우저 JWT/PII 입력은 하지 않았고 생성한 오류 탭을 닫았다. 정식8080 배포는 기존 Oracle listener PID4612와 bind 거부로 **BLOCKED**, [ADR 후보023](../../docs/02-architecture/ADR-CANDIDATE-023-AI-GATEWAY-LOOPBACK-PORT.md)은 미승인이다. 실제 모델 왕복과 운영 trust는 **NOT VERIFIED**다.

기존 콘솔8878/PID25456·private 구성·업무 journal SHA, 지식30일·선택 상태·reader 범위·기존 FAIL은 유지했다. 공식 gate 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`, **10 PASS/4 BLOCKED**, **IMPLEMENTATION IN PROGRESS**를 유지한다.
