# EV-AI-005 — 인증된 HTTP 인입·검색 전 문서 권한

Evidence ID: EV-AI-005  
Requirement: 구현계획 §41–43·§56–57, 승인 ADR-020, LLD §14의 서명 인증·거부 우선·문서 사전 권한  
Design: 승인 VMware/Core·고정 모델 보존, 별도 Gateway loopback TLS·명시 JWT/문서 정책·로컬 감사  
Implementation Phase: 제품 요청 경계·고정 provider adapter·실행기·legacy 상태 보존·시험 문안 정합화  
Test: 최신 고유421 PASS/2 SKIP, 실제 TLS1.3 HTTP12개 합성 입력, 문서 open/trace 대조, 기존 콘솔 동일 설정 재기동  
Scenario: 합성 JWT·역할/tenant·지식3개·Prompt/PII/Secret 입력. 실제 사용자 인증·실제 공격·실제 모델 인수 아님  
Timestamp: 2026-11-29 UTC. 원 시험 XML·native private 기록의 처리 시각을 유지하며 과거 실측 사건에 소급하지 않음  
Component: AI Gateway·HS256 verifier·기존 Prompt/DLP 검사·로컬 keyword RAG·AuditLogRecord·기존 분석 경로  
Expected: 비인가/주입/Secret403·원문 전송0·PII 마스킹·비인가 문서 읽기0·기존 초안/검토 보호  
Actual: TLS12건 기대 응답·요청 trace/감사37기록 일치, tier1 허용1·tier3 허용2 문서만 읽음, 다른 tenant0. 모델/백엔드 요청0  
Result: **PASS — 구현·회귀·임시 TLS 합성 기능 확인 범위**  
PCAP: 해당 없음. HTTP·TLS·문서 open·로컬 감사·source/영수증 해시가 이번 근거이며 네트워크 IDS gate를 대체하지 않음  
Rule: 기존 DISPATCH-INSPECTION-1·ADR-020 PII6/Secret20 정책, JWT exact HS256/issuer/audience/tenant/roles/time  
Incident / ATT&CK: 새 침해/기법/실측 경보 판정 없음. AI 검토·운영 승인·기존 FAIL 유지  
Git Commit: 이 기록을 포함한 실제 전달 commit 이력 참조

[실행 기록](../../docs/04-deployment/AUTHENTICATED_GATEWAY_EXECUTION_2026-11-29.md)·[선택 결과](summary.json)·[source/영수증 해시](artifact-manifest.json)를 따른다. 최초 legacy fixture8오류와 Windows symlink2 SKIP을 숨기지 않는다. fixture 수정과 독립 검토의 시계 경계 수정 후 필요한 영향만 재실행했다. 현재 결과를 더하지 않고 고유 testcase별 최신 결과로 셌다.

임시 PID27832/loopback55677은 종료0이며 테스트 CA는 호스트에 설치하지 않았다. TLS1.2는 거부됐다. client RTT16.7–553.1ms는 TLS/시작/로컬 감사 포함 왕복이며50ms 인라인 SLA PASS가 아니다. 로컬 감사37개는 WORM·SIEM 전송100%가 아니다.

운영8080은 별도 LISTEN/PID4612와 단회 IPv4 bind 거부(WinError10013)를 확인해 **BLOCKED**다. [변경 검토](../../docs/02-architecture/DESIGN-ISSUE-018-AI-GATEWAY-PORT-ADMISSION.md) 없이 listener·포트·방화벽을 바꾸지 않는다. 실제 운영 JWT/문서 역할 정책·고정 모델 왕복·PII 권한 복원/UI·전체 Gateway/ES/OPA/성능 인수는 남아 있다.

기존8878은 같은 모델 비활성 구성·동일 journal bytes/SHA로 재기동했다. reader 날짜/기한·지식 등록/30일·원문·초안·검토·조치 승인·VMware·고정 버전 변경0이다. 정식 **10 PASS/4 BLOCKED**, 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`, **IMPLEMENTATION IN PROGRESS**를 유지한다.
