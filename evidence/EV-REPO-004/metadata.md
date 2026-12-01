# EV-REPO-004 — 보고서·웹·합성 그림의 근거 없는 완료 판정 차단

Evidence ID: EV-REPO-004  
Requirement: AGENTS.md 9/16/17/18/23/28, 합성·실측 구분과 근거 기반 PASS  
Design: 승인 Hyper-V·passive IDS·고정 버전 유지, 기존 오프라인 증거 검토 계약 재사용  
Implementation Phase: P1 보고 산출물 신뢰성 보완  
Test: 웹/보고 상태/합성 그림/기존 Pages 관련42회귀  
Scenario: 원본 근거 없이 성공·완료를 재생성하는 경로 차단  
Timestamp: 2026-11-23 Asia/Seoul, 실행 기록/SHA-256은 [원장](validation-results.json) 참조  
Component: 웹·포트폴리오 생성기, 합성 터미널 일러스트 생성기  
Expected: 미제출 증거 BLOCKED, 역사/수동 자료 UNKNOWN, 합성 예시 SYNTHETIC  
Actual: 고정 gate PASS/최종 승인/무손실·완료 수치를 검토 결과·미검증 템플릿으로 구분  
Result: PASS — 생성기 소스/정책 시험 범위. 실환경·실제 산출물 완성 아님  
PCAP / Rule / Incident / ATT&CK: 새 실측 자료·룰·사건·매핑 생성 없음  
Git Commit: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## 동작 변경

- 웹은 공통 `evaluate_quality_gates`의 선언·파일 무결성 검토 결과를 표시하고 실제 관측과 구분한다. 미제출은 BLOCKED이며 동적 상태/사유를 HTML escape한다. 고정 NIC·NET PASS·무손실·전 경로 완료 주장을 설계/미검증으로 바꿨다.
- Word 생성기의14 gate는 같은 검토 결과를 사용한다. 과거 본문·표·코드·그림·시험 수는 UNKNOWN/미검증 템플릿 인용으로 보존하며, 인용 밖 강조 접두어로 실측 주장이 새어 나오지 않게 했다. 오프라인 PASS를 릴리스 승인/IMPLEMENTATION COMPLETE로 승격하지 않는다.
- 합성 그림은 새 `docs/ai/synthetic/terminal_illustrations/` 경로와 명시적인 SYNTHETIC footer·메타데이터를 사용한다. 기존 이미지/metadata는 덮어쓰지 않는다. 생성 시각을 캡처 시각으로 쓰지 않는다. 선택 렌더러가 없으면 실제 렌더 전에 명확히 중단하고 provenance/file-safety 검사는 별도 수행할 수 있다.

이번 구간에서는 실제 사이트 빌드·게시, Word/DOCX/PDF·그림 렌더, 기존 이미지 수정, Downloads 복사를 실행하지 않았다. 테스트는 합성 선언과 fake renderer/encoder를 사용했다. 기존 정적 HTML·Word 산출물의 내용이 새 소스로 재생성됐다고 주장하지 않는다.

## Phase Result

Phase: P1 보고/예시 생성 경계 수정  
Status: PASS — 소스 검증 범위

### Completed

웹·포트폴리오의 고정 성공 판정과 합성 그림의 출처/덮어쓰기 경계를 수정했다. 기존 역사 자료·이미지·사용자 변경은 보존했다.

### Runtime Values

현재 저장소 기본 runtime registry 검토는 BLOCKED다. 이 도구들은 실제 호스트/센서/IDS/SIEM을 관측하지 않는다. 센서 접속 또는 실측 파일 경로 답변을 기다리는 상태이며 값을 추정하지 않는다.

### Tests

최종 통합42passed: 웹10, 포트폴리오20, 합성 그림8, 기존 Pages4. 원문: ignored `runtime/wp04-core-validation-2026-11-23/reporting-freeze.txt`. 포트폴리오 최종20개 실행/6파일 hash 기록도 원장에 연결했다. 실제 산출물 render QA·runtime 시험은 하지 않았다.

### Evidence

[validation-results.json](validation-results.json), 실제 시험 stdout·pure/fake renderer 회귀·최종 소스 SHA-256. 앞선 P0 검증204개는 [EV-REPO-003](../EV-REPO-003/metadata.md)의 별도 범위다.

### Issues

Blocker: 실제 패킷 가시성/IDS/SIEM 데이터 미검증. 기존 승인 센서 SSH 경로를 지정 저장소·환경에서 찾지 못했으며 전체 인증 수단 부재로 단정하지 않았다. 확인 질문은 하나만 유지한다.

Required Action: 기존 센서 SSH 접속 정보 또는 실측 PCAP/EVE 경로 확보 후 승인 Lab의 같은 흐름을 검증한다. VMnet 설정 재작업·아키텍처 변경·근거 없는 완료 선언으로 대체하지 않는다.

### Changes

생성기 Python·테스트·증거만 변경했다. 실제 보고서/이미지/사이트·VM·네트워크·서비스·방화벽·고정 버전 변경 없음.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 미커밋 상태

### Gate

생성기 소스 회귀: PASS. runtime Host/NET/IDS/SIEM/E2E/최종 release: BLOCKED. 오프라인 서류/해시 검토는 실측 인증이 아니다.

### Next Phase

승인 센서의 실제 접속 경로 또는 이미 수집한 자료를 통해 packet visibility→Suricata/EVE→Snort offline→Wazuh 전 경로를 검증한다. **IMPLEMENTATION IN PROGRESS**.
