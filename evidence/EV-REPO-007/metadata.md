# EV-REPO-007 — ADR-013 release 프로파일 계약 수정

Evidence ID: EV-REPO-007
Requirement: AGENTS.md §2·8·16–18·25·30; 승인 기준 일치와 증거 없는 PASS 방지.
Design: [승인 ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [검증 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md).
Implementation Phase: 저장소 검증·최종 release 검토기의 정적 계약 보정. Lab 운영 phase 인수와 구분한다.
Test: gate 계약68 + 직접 보고 소비자/PCAP 검사52 = **120 passed**, 실패0. 전체 프로젝트 회귀를 실행했다고 주장하지 않는다.
Scenario: 합성 임시 registry/파일/PCAP 바이트로 현재 플랫폼과 증거 거부 조건을 검사한 로컬 pytest 실행.
Timestamp: 52건의 actual JUnit timestamp `2026-11-24T23:40:07.950724+09:00`. 첫68건의 별도 시작 시각은 수집하지 않았다. Publication `2026-11-24T14:48:01.431344+00:00`.
Component: scripts/verify_master_release_gate.py; tests/test_evidence_gates.py; EVIDENCE_VALIDATION_CONTRACT.md.
Expected: 현재 VMware Workstation Pro + ADR-013 계약을 수용하고, 과거 Hyper-V/미승인 platform과 증거·주소·passive/type 위반을 계속 차단한다.
Actual: 정확한 현재 profile과 ADR 필드를 적용했다. 기존 artifact·무결성·출처·타입·dependency AST는 유지했다. 현재 기본 registry 부재와14개 BLOCKED를 확인했다.
Result: **PASS — 정적 소스 계약 수정과 위 로컬 시험 실행 범위. Lab gate/Release PASS가 아님.**
PCAP: 합성 바이트로 구조 거부 로직만 검증. 실제 트래픽·탐지·packet visibility 증거 없음.
Rule / Incident / ATT&CK: 해당 없음. 탐지 룰·사건·매핑을 바꾸지 않음.
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d는 기존 기준이며 이번 미커밋 수정의 commit이 아니다. stage/commit/push 없음.

[verification-summary.json](verification-summary.json), [task-only.patch](task-only.patch), [source-index.json](source-index.json), [68건 terminal 결과](gate-contract-pytest-output.txt), [52건 actual JUnit](direct-consumers-junit.xml), [manifest](artifact-manifest.json)을 대조한다. 테스트 입력은 **SYNTHETIC**, pytest의 실제 로컬 실행은 **RUNTIME**이다. 이 실행을 VM·IDS·Wazuh의 실측 gate로 사용하지 않는다.

기존 검토기는 현재 승인 환경과 충돌하는 Hyper-V profile을 강제했다. 정확한 `VMware Workstation Pro`와 `platform_decision=ADR-013`만 현재 계약으로 요구하도록 수정했다. 일반 VMware 별칭·역사 Hyper-V·다른 ADR을 자동 허용하지 않는다. profile을 선언해도 실행 기록·artifact·선행 gate가 없으면 BLOCKED다. **실제 기본 evidence/runtime-gates.json은 없고14개 gate 모두 BLOCKED다.** 예시나 임시 pytest registry를 실제 증거로 생성·채택하지 않았다.

수정 전부터 존재한 dirty verifier 변경과 untracked 테스트/계약 문서는 private preimage로 보존했다. 이번 patch는 그 직전 상태와 비교한 한정 수정이며, 이전 전체 dirty diff를 이번 작업으로 주장하지 않는다. VM·Docker·서비스·주소·방화벽·고정 버전은 이 작업에서 변경하지 않았다.

## Phase Result

Phase: 현재 플랫폼 release 계약·로컬 회귀 검증

Status: PASS

### Completed

- exact VMware Workstation Pro + ADR-013 current profile과 conflict reason 수정.
- 독립 literal fixture와 플랫폼·ADR·passive/L3/IP/type 거부·증거 미제출 검증.
- 68 + 직접 소비자/PCAP52건 실제 로컬 시험, preexisting dirty source 보존.

### Runtime Values

로컬 pytest120 passed/0 failed. 52건의 actual JUnit 원본과68건의 tool-returned bounded stdout 보존본을 구분한다. 실환경 VM/네트워크/IDS 측정값은 이 시험에서 수집하지 않았다.

### Tests

120개 targeted tests PASS. 전체 suite·실제 packet·엔진·SIEM/통합·release 검증으로 확대하지 않는다. 추가 실행 없이 이미 수행한 두 테스트 실행의 산출물을 발행했다.

### Evidence

선별 summary·task-only diff·whole-source SHA·terminal/JUnit·artifact manifest. raw private fixture, credential, lab 로그를 공개하지 않았다.

### Issues

실제 registry가 없으므로14개 gate는 BLOCKED다. artifact 선언/무결성의 offline 검토도 실제 관측 경위·같은 사건의 전체 사슬을 독립 인증하지 않는다.

### Changes

승인 플랫폼 계약·거부 회귀·문서의 current example/Hyper-V 역사 문맥만 수정했다. 이전 dirty 변경은 유지했고 새 runtime registry나 gate PASS를 만들지 않았다.

### Git

Branch: main. Commit: NOT CREATED. HEAD: 위 기존 기준 참조. stage/push 없음.

### Gate

정적 repository 계약 검증: PASS. 실제 기본 Lab gate14개: BLOCKED. GATE-E2E-01 / Final Release: BLOCKED.

### Next Phase

현재 승인 환경의 실제 증거를 수집·검토하고 필요한 전체 catalogue·운영·E2E·Release 조건을 별도로 인수한다. 이 정적 수정으로 다음 gate를 자동 승격하지 않는다.
