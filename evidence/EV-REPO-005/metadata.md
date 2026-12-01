# EV-REPO-005 — Hyper-V 배포 변경 경로의 안전 판정

Evidence ID: EV-REPO-005  
Requirement: AGENTS.md 7/8/9/17/24/26/27/28  
Design: 승인 Hyper-V 이름·주소·하드웨어·passive sensor·단계 순서 유지  
Implementation Phase: P0 네트워크/프로비저닝 진입점 안전 보완  
Test: 모의 cmdlet·AST·기존 조회/프로파일 통합 회귀 201개  
Scenario: 실제 설정 변경 전에 충돌·권한 오류·단계 건너뛰기·허위 PASS 차단  
Timestamp: 2026-11-24 Asia/Seoul — [검증 원장](validation-results.json) 참조  
Component: Hyper-V 01/02/03/04/deploy_all 및 신규 테스트 3파일  
Expected: 잘못된 구성은 보존·거부하고 관측 성공·구성 일치·runtime gate를 분리  
Actual: 구성/메타데이터/권한/부분 실패와 preview 경계를 모의 시험으로 확인  
Result: PASS — 소스 회귀 범위  
PCAP / Rule / Incident / ATT&CK: 새 실측 자료·탐지 룰·사건·매핑 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## Phase Result

Phase: P0 배포 소스 안전 수정  
Status: PASS — 코드 검증 범위

### Completed

- 01은 기존 IPv4 일괄 삭제를 제거했다. switch type·host IP 소유·gateway 자기주소 등 충돌과 조회 실패를 쓰기 전에 차단한다. 04는 잘못된 next hop·interface·경합 경로를 이미 완료된 경로로 판정하지 않는다.
- 03은 정확한 승인 VM 이름·Gen2·CPU·Startup RAM·NIC 이름/연결을 검사한다. 기존 VM·ID·Saved·디스크를 수리·재생성·기동하지 않는다. 기존 4대의 NIC가 모두 미연결인 사례를 FAIL로 분리했다. 신규 VM의 ISO 경로는 새 DVD 장치 추가로 처리한다.
- 02는 정확한 victim/monitor NIC 두 개만 대상으로 삼고 관리 NIC를 보존한다. 필수 metadata 누락은 BLOCKED, 실제 미연결/불일치는 FAIL이다. host 구성 확인을 무L3·패킷 수신 PASS로 승격하지 않는다.
- deploy는 01→03의 단일 ConfigurationResult만 확인하고 Phase 4 수동 검증 경계에서 BLOCKED로 반환한다. 미러링·route·자동 부팅·고정 완료 판정을 제거했다.
- preview 종류와 수동 선행 조건, MAC export/원복 경계는 [검증 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md)에 반영했다.

### Runtime Values

이번 회귀의 객체와 read/write cmdlet은 합성 fixture다. 실제 구성·복구 파일 재검증은 [EV-NET-002](../EV-NET-002/metadata.md)의 별도 범위다. 모의 admin token 치환은 ignored 시험 사본에만 적용했고 운영 소스에 권한 우회 옵션을 추가하지 않았다.

### Tests

통합 **201 passed in 154.05s, exit 0**. 신규 안전 회귀 121개와 기존 mirror/prerequisite/topology/approved profile 회귀를 함께 실행했다. 원문 경로·SHA-256·정확한 명령·최종 소스 9개 hash는 원장에 있다. 직전 전체 497 passed / 1 skipped는 이 변경 전의 역사 결과이며 이번 결과와 합산하거나 현재 전체 회귀라고 주장하지 않는다.

### Evidence

[validation-results.json](validation-results.json), ignored `runtime/ssh-readiness-2026-11-24/integrated-network-safety-tests.txt`. 기존 사용자 변경과 분리하기 위해 이번 5개 tracked script의 기반 Git blob도 기록했다. 신규 Gen2 DVD 문제는 독립 읽기 검토에서 발견해 ISO 존재 분기 회귀로 확인했다. 실제 provider 적용·부팅·패킷 시험은 이 코드 시험에 포함하지 않는다.

### Issues

- 02의 방화벽/라우팅/연결 선행 증거는 문서화된 수동 운영 전제이며 자동 검증하지 않는다.
- 01에서 새 host adapter에 자동/예상 밖 IPv4가 나타나면 보존하고 중단한다. 새 switch가 부분 생성됐을 수 있으므로 보고된 새 객체만 원복 검토 대상이다.
- 03과 deploy의 설계 preview는 현재 상태를 조회하지 않는다. 기존 VM 불일치는 자동 보수하지 않고 별도 변경 단위를 요구한다.
- 실제 승인 환경의 host·firewall·mirror·packet gate는 아직 충족되지 않았다.

### Changes

5개 PowerShell 소스·신규 테스트 3개·검증 계약·증거를 수정했다. 이 회귀는 실제 VM·VMnet·주소·route·방화벽을 변경하지 않았다. 후속 호스트 주소 정리의 별도 승인·실행 기록과 구분한다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 기존 미커밋 작업 유지

### Gate

소스 안전 회귀: PASS. 실환경 HOST/NET/IDS/SIEM/E2E: BLOCKED. source/구성 PASS는 packet visibility 증거가 아니다.

### Next Phase

사용자가 허용한 정확한 호스트 주소 정리 단위를 새 보존본·적용 전후 조회로 실행한다. 승인 Hyper-V 구조 복원은 실제 선행 조건과 수동 Phase 4~6 검증 경계를 지킨다. **IMPLEMENTATION IN PROGRESS**.
