# EV-HOST-012 — gateway 검사 사본의 읽기 전용 디스크 메타데이터 확인

Evidence ID: EV-HOST-012  
Requirement: AGENTS.md 9/16/17/18/25/28, 복구 사본 보존  
Design: 승인 Hyper-V gateway 유지; 원본·주 복구 사본에 mount/부팅/쓰기 금지  
Implementation Phase: Phase 0 Host Readiness / 보존 상태 확인  
Test: 별도 검사 사본 생성·해시·부모 체인·읽기 전용 attach·partition metadata·detach·전후 비교  
Scenario: 기존 Saved VM의 OS 상태를 추정하지 않고 제한된 메타데이터 확인  
Timestamp: 2026-11-24T07:49:05+09:00 ~ 07:49:16+09:00  
Component: soc-gateway / 새로운 I: 검사 사본  
Expected: 선택한 두 디스크 노드의 무결성·원본/백업/VM 상태 유지·소유 attach 정리  
Actual: 위 보존 검사 PASS; RAW / 파티션 수 0; OS·부팅 NOT VERIFIED  
Result: 보존·메타데이터 수집 PASS; GATE-HOST-01 BLOCKED  
PCAP / Rule / Incident / ATT&CK: 해당 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d; 신규 커밋 없음

## Phase Result

Phase: Phase 0 / gateway 검사 사본  
Status: PASS

### Completed

- 검증된 주 복구 사본의 gateway VHDX/AVHDX 두 파일을 새 비공개 검사 디렉터리로 복사했다. 실제 복사량은 8,388,608bytes다. 원본 C: 또는 주 복구 사본을 mount하지 않았다.
- 새 leaf만 ReadOnly + NoDriveLetter로 연결하고 디스크 메타데이터를 확인한 뒤 해당 실행이 소유한 연결을 해제했다. 파일시스템 탐색·포맷·부팅은 하지 않았다.
- 원본과 복구 사본 두 노드의 길이·SHA-256, gateway ID/Saved/체크포인트/연결 디스크를 전후 비교했다. 검사 사본의 해시도 유지됐으며 잔여 attach는 false다.

### Runtime Values

- VM: soc-gateway / 7a445086-3cae-4864-abd5-08f6608f2932 / Saved 유지.
- 검사 경로: `I:\SOC-Lab-Inspection\gateway-20261124T074903-c9612371`.
- 디스크 메타데이터: Number 2, Size 17,179,869,184bytes, PartitionStyle RAW, NumberOfPartitions 0, IsReadOnly true.
- `Get-Disk`가 파티션 0을 보고했으므로 별도 `Get-Partition` 조회는 하지 않았다. 이 미실행 조회의 결과는 BLOCKED로 기록했으며 조회 실패나 파티션 존재의 증거로 해석하지 않는다.

### Tests

사전 helper 검증은 provider·mount·ACL을 모킹한 합성 12개 테스트 PASS다. 첫 시험의 실패와 수정 후 출력은 로컬 원문에 보존했다. 이 테스트를 실제 attach의 증거로 사용하지 않는다. 실제 실행의 수집·해시·체인·상태 보존·정리는 [원장](gateway-inspection-review.json)에 별도 기록했다.

### Evidence

[gateway-inspection-review.json](gateway-inspection-review.json)에 실제 원문·helper·시험 출력 SHA-256과 선택한 두 노드의 해시를 연결했다. 디스크 원본과 raw 전체 수집물은 Git 대상에 넣지 않는다.

### Issues

RAW/파티션 0은 Windows가 인식한 파티션 메타데이터다. 빈 디스크·OS 미설치·Saved 상태 정상 여부를 입증하지 않는다. OSInstallation/GuestBoot는 NOT VERIFIED다. 이번 실행의 전후 해시는 선택한 gateway 두 노드 범위이며 전체 32파일 재검증과 구분한다. C:/I:는 같은 물리 Disk0이므로 독립 재해복구 사본은 아니다.

### Changes

새 검사 사본만 생성·연결·분리했다. 기존 VM·Saved·체크포인트·원본·주 복구 사본·NIC·서비스는 변경하지 않았다. 새 검사 사본은 보존했다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: GATE-HOST-01  
Result: BLOCKED — 제한된 보존 검사 PASS를 HOST·OS·부팅 PASS로 승격하지 않는다.

### Next Phase

승인 버전 설치 미디어 무결성 확보와 볼륨별 실행·중단·복구 예산을 확정한다. Saved/체크포인트 삭제나 새 OS 설치는 이 검사 결과로 승인되지 않는다.
