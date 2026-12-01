# EV-INTEL-061

Requirement: 공통 AI 조사 출처·기록 연결 계약 정합화와 실제 ELK 관측의 조사·검토·보고서 연결.

Design: docs/03-design/INVESTIGATION_COMMON_CONTRACT_2026-12-01.md; docs/03-design/APP_RECORD_INVESTIGATION_2026-12-01.md; docs/04-deployment/STANDARD_ELK_SESSION.md

Implementation Phase: SOC 인텔리전스 재개. 전체 프로젝트는 IN PROGRESS.

Timestamp: 2026-12-01 KST; 개별 UTC는 summary.json과 private 원 영수증 참조.

Component: 기존 ELK8.19.20 3종·ES heap2GiB·같은 볼륨·고정 Qwen2.5 7B Q4_K_M/Ollama0.33.3·표준 콘솔·기존 WorkStore.

Expected: 카탈로그 선택 밖에서도 출처 인용을 유지하고 기록/연결/목적을 모델이 구분한다. 실제 관측을 저장·검토·보고서로 연결하며 불충분한 AI 답은 채택하지 않는다.

Actual: 복구 사본3개·소스8/private15 pin 일치. 실제 인증5710/웹100102 관측2건 접수와 Manager 레코드 hash 대조, 수동 UNKNOWN각5개·선택 비교·보고서 연결. 원장82→89행이며 기존 prefix·AI 검토25파일 유지. v5 합성 모델2회와 실제 관측 브리핑2회를 구분해 수행했다.

Result: 로컬 구현·선별 실제 수신/저장·검토·보고서 흐름 PASS. 관측 AI 질문 품질 FAIL/REJECT2, 실제 UI BLOCKED. v5 네트워크 판단의 합성 제공 주장 귀속과 흐름 구체화 한계를 유지한다. HTTP200·소유 모델 세션 PASS를 전체 답변 의미 품질·공격 성공·Release PASS로 바꾸지 않는다.

Runtime: 첫 한정 세션은 STOP_REQUESTED로 소유3종 정지 확인. 후속 운영창은 같은 구성으로17:46:14 KST까지 선택했으며 준비·API 조회·실행 상태만 관측했다. 미래8시간 안정성/종료는 미인수. 첫 RAM 조건 중단·후속 NATIVE_COMMAND_UNAVAILABLE·원 영수증은 보존했다. 자원 조건 완화·새 버전·권한 확대·자동 조치0.

Tests: 최종 영향 범위의 단일 실행342 PASS·기존 경고1개. 이전 v5 228·reader106·v4 206개 실행과 합산하지 않는다. 건강403 조회 뒤 실제 비어 있지 않은 접수 맥락200·같은 보존 시간창의 이벤트/통계5개 일치도 확인했다. TTL·권한은 유지한다. 후행 KEV/인증 Gateway 지침은 소프트웨어 보존 범위다.

Previous FAIL: v4 SSRF·네트워크 일반 fallback, INTEL055/057/058/059·INTEL060의 첫 UI403과 이번 두 기각·운영 기동 중단을 보존한다.

Evidence: summary.json; implementation-tests.txt; artifact-hashes.json. 원 private 생성·검토·보고서·세션·복구 사본은 runtime/soc-intelligence-resume-2026-12-01/에 보존한다. v4 원 응답과 source-v4/는 이전 private 실행 폴더에 보존한다.

PCAP / Rule / Incident / ATT&CK: 새 PCAP·룰 변경·공식 침해 판정·ATT&CK 매핑 없음. 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED 유지.

Git Commit: 이 문서와 함께 전달되는 로컬 소스 이력 참조. 공식 게이트 변경0.
