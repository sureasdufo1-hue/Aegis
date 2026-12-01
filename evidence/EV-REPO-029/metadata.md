# EV-REPO-029 — 기존 AI 분석 전용 경계

## Phase Result

Phase: AI 기본값·자동 Mock 대체·분석→승인/조치 연결 제거.
Status: PASS

Scope: 로컬 소프트웨어·fixture/fake HTTP와 Compose 소스 구성만.

### Completed

기본 미설정 provider·nullable/PENDING, 실제 입력 ID/원문 SHA 참조, secret/private text 억제·비신뢰 JSON, ID/hash/version/path 출력 결속, 지식 기본 거부·원문 재확인, 정확한 incident/cache 귀속을 구현했다. 분석 경로의 자동 도구/승인/조치는0이며 기존 수동 승인 경로는 임시 DRY_RUN 회귀로 분리했다.

### Runtime Values

Windows Python의 실제 로컬 시험·47B 임시 파일 stat 관측이다. 모델·guest·탐지·SIEM·운영 조치 실행 증거가 아니다. 기존4VM/3zone·고정 버전·runtime gate는 변경하지 않았다.

### Tests

초기19파일/384개 중376 PASS·8 FAIL. named-stat/FD-stat ctime 차이를 실측해 해당 Windows 교차 비교만 교정한 뒤 영향7파일/146개 PASS. 첫 실패 이력은 보존하며 중복을 합산하지 않는다. 관련 Ruff는 수정 후 해소, app.py 기존11개 및 static profile 기존2개는 전체 lint PASS로 표시하지 않는다. Compose config exit0, legacy entry는 의도한 BLOCKED/exit2다. 기존 deprecation 경고를 위해 버전을 변경하지 않았다.

### Evidence

[실행 기록](../../docs/04-deployment/AI_ANALYSIS_ONLY_EXECUTION_2026-11-26.md), [선택 관측](selected-observations.json), [길이·SHA manifest](artifact-manifest.json). 관련 JUnit/로그·stat 원문·수정 전/후 source snapshot은 manifest의 private 경로에서 연결한다.

Evidence ID: EV-REPO-029. Requirement: AGENTS.md §§9/16/17/20/27 및 사용자 분석 전용·묶음 검증 지시. Design: SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26 묶음B의 독립 코드 경계, ADR-013/015/016/017 유지. Implementation Phase: Core 분석 코드. Test: 위384개 선택 회귀와146개 영향 재검사·Ruff·Compose config·legacy entry. Scenario: 명시 SYNTHETIC/local fixture·fake HTTP. Timestamp: selected-observations의 UTC 수집 시각. Component: AIOrchestrator/provider/evidence/RAG/FastAPI. Expected: 미확인 보존·잘못된 참조 거부·분석에서 승인/조치 생성 없음. Actual: 위 소프트웨어 시험. Result: PASS(위 범위). PCAP: 새 PCAP 없음. Rule: 변경0. Incident: 소프트웨어 fixture 또는 기존 카드 내부 입력 계약, 새 실제 사건 없음. ATT&CK: 새 공식 매핑 인수 없음. Git Commit: 아래 기존 HEAD.

### Issues

실제 모델·검토 지식2문서 등록·의미적 분석가 검토·native GUI·원문 저장·서비스 전환·전체 SIEM/TUNE/E2E/Release는 BLOCKED/NOT VERIFIED다. 인용 ID 검사와 알려진 secret 패턴 억제는 사실성·완전한 DLP/주입 방어의 증명이 아니다.

### Changes

기존 AI·앱·provider 기본값과 관련 시험/문서만 수정했다. 새 검증 도구·아키텍처·고정 버전·VM·서비스·모델 활성화·운영 승인 쓰기 없음.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD).

### Gate

Gate: 분석 전용 로컬 코드/구성 검사.
Result: PASS

정식 원장9개 최소 PASS/5개 BLOCKED·전체 Release BLOCKED 유지.

### Next Phase

지식2문서의 실제 검토·등록 준비와 모델 권위 정리 후 조건을 충족한 단일 모델의 두 보존 사건 초안 대조.
