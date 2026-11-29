# EV-ELK-007 — ELK 수집기 실행 카운터의 한정 관측

Evidence ID: EV-ELK-007  
Requirement: 마지막 문서 시각과 실제 수집기 실행 상태를 구분하는 관제 메타데이터  
Design: ADR024/025, 기존 표준 loopback 콘솔·기본 off·유한 trusted-host 선택  
Implementation Phase: window03의 변경 없는 고정3종·collector 구현  
Test: 초기 합성57개·독립 경로 후행60개(중복 집합), 작성자의 class.read1회, Root의 이전 복합 API 영수증 읽기  
Scenario: 기존 Logstash의 node/pipeline/output 카운터; 새 SSH/공격/모델0  
Timestamp: 직접 관측 UTC2026-11-29T22:46:52.502752~22:46:52.874544; Root API22:49:02.150959  
Component: 고정 ELK8.19.20·exact3 container ID·표준8878의 독립 collector 경로(이전 단계는 health 주석)  
Expected: 고정 원천의 실제 숫자만 반환하고 누락·memory 기본0·복합 오류를 정상으로 바꾸지 않음  
Actual: pipeline2/output2 관측; in/out13·digest-error documents.successes13·alert documents 미제공/null, memory queue 미계측  
Result: **PASS — 모듈 직접 관측과 이전 복합 API collector 부분·후행 합성 검사만. 현재 독립 경로 native 양성은 NOT VERIFIED**  
PCAP: NOT VERIFIED; 패킷/탐지 인수 아님  
Rule: 신규 규칙 없음; 카운터를 원 경보·침해 판정으로 승격하지 않음  
Incident: 원천 검토·판정·조치 승인 변경 없음  
ATT&CK: NOT VERIFIED; 수집기 메타데이터에 공격 기법 강제 매핑 없음  
Git Commit: 작성 시점 소스4개 미커밋; 이 근거를 포함한 전달 commit의 Git 이력 참조

상위 API는 HTTP503/UNAVAILABLE·ES UNKNOWN이었다. `collector_runtime.AVAILABLE`이 이 오류를 덮지 않는다. 후속 제한 ES reader의 cluster health 요청403/security_exception은 별도 권한 경계이며 권한을 확대하지 않았다. 최초503 body 미보존/검사 미도달과 기존 FAIL을 보존한다.

57개와 후행60개는 합성·mock 경계 시험이며 합산하지 않는다. 직접 native1회는 작성자가, 이전 복합 API 전환/조회는 Root가 수행했다. 작성자는 새 브라우저·API 호출을 하지 않고 API 영수증을 읽어 대조했다. 복합 health·지속 운영·health UI·전체 Release는 **BLOCKED**다.

현재 `GET /api/elk/collector-runtime`은 ES health/auth/event reader를 호출하지 않는 별도 read guard 경로다. 기존 health 실패의 접수 캐시 무효화 영향을 피하기 위해 분리했으며 기존 `/health` 계약은 복원했다. 새 독립 경로의 native 양성은 아직 미검증이다. 이전 복합503·collector 부분 관측을 새 경로의 native 성공으로 재사용하지 않는다.

후행 Root 실행 보고와 정지/health/복귀 업무 영수증을 읽어 기한 종료·원 구성 복귀를 확인했다.22:50:51.766369 UTC의3종 stop 명령 exit0과 실제 ES Exited143은 별개다. 종료 후 collector는 UNAVAILABLE/components[]이고, 원 구성1,847B·SHA `b9efe261d3194b978c98980539b9e878b00f6a4153e5fbf8b5f20eea8c77e41b`를 유지했다. 기존 업무는 GET200/revision1/NEW·원 해시·NOT_VERIFIED/UNRESOLVED/accepted=false를 유지하며 source binding은 UNAVAILABLE로 표시됐다. 새 업무/AI/조치·기한 연장은 없다.

[실행 기록](../../docs/04-deployment/ELK_COLLECTOR_RUNTIME_IMPLEMENTATION_2026-11-30.md)과 artifact-manifest의 SHA를 따른다. manifest의 private 항목은 bytes/SHA만 공개하며 원문·native 전체 응답·로그·자격/비밀은 포함하지 않는다. 초기 Ruff 결과 전사는 원 stdout 파일과 구분하고 후행 실제 출력은 `collector-route-ruff-02.private.txt`로 결속한다. 원 EV005/006과 정식10/4 원장은 변경하지 않았다.
