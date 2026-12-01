# EV-REPO-021 — 원문·패킷 결합의 로컬 회귀

Evidence ID: EV-REPO-021  
Requirement: 실제 source commitment를 검증한 후에만 경보와 근거 연결  
Design: ADR-015/016/017, [실행 기록](../../docs/04-deployment/SOURCE_ADMISSION_EXECUTION_2026-11-25.md)  
Implementation Phase: strict source admission builder 구현·묶음 후 회귀  
Test: source admission62개 + 기존 콘솔224개 = 최종286개  
Scenario: framing·변조·checksum·EOF·잘린/fragment packet·중복 packet·시각/metadata/flow·경로·모드의 양성/음성 시험  
Timestamp: JUnit2026-11-25 19:28:19 KST, duration10.132초  
Component: 새 source_admission.py 및 기존 metadata/console 경계  
Expected: exact source·packet·metadata 결합, 출처/정밀도/권한 경계 유지  
Actual: [verification.json](verification.json)의286 passed/0 failures/0 errors/0 skipped, 기존 warning1  
Result: **PASS — LOCAL SYNTHETIC REGRESSION ONLY**  
PCAP: 로컬 합성 fixture이며 실제 자료는 EV-ANALYSIS-004와 구분  
Rule: 합성 native identity fixture, 운영 규칙 변경 없음  
Incident: 새 사건/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

중간57/62/224개 결과는 최종286개에 더하지 않는다. console10.23초와 JUnit10.132초는 다른 측정 형식이다. 단위 회귀와 독립 코드 검토만으로 실제 원천 인증·현재 탐지·ECS 저장·SIEM/E2E를 인정하지 않는다. Ruff는 모듈 부재로 미실행이며 설치/검증 PASS로 표시하지 않았다.

새 모듈은 공개 endpoint·자동 등록·수집/버전/망 변경을 만들지 않는다. 외부 manifest pin과 실제 source 검토는 명시적인 trusted caller 입력이다. 원문/packet/payload/path는 detail에서 제외한다. 소스 및 시험 원본 hash는 JSON, 공개 자료 hash는 [manifest](artifact-manifest.json)에 있다.
