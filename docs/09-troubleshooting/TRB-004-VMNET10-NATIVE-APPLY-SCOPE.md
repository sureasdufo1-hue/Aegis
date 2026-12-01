# TRB-004 — VMnet10 native 편집의 적용 범위 미확인

Phase: WP-04 / Host Readiness 전환 준비  
Status: BLOCKED

## Symptom / Environment

VMware Workstation17.5.2 build23775571 관리자 Virtual Network Editor에서 VMnet10 host 연결 한 항목을 미적용 상태로 해제했다. Apply는 활성화됐지만, 관측한 화면에는 다른 VMnet·공용 NAT/DHCP 서비스 영향이나 pending 차분 preview가 없었다. Apply·OK는 누르지 않았다.

## Expected / Actual

| 항목 | 이전 관리자 관측 EV-HOST-007 | 미적용 편집 EV-HOST-008 |
|---|---|---|
| 상단 VMnet10 Type | Host-only | Custom |
| 상단 Host Connection | Connected | - |
| 하단 Host-only radio | Selected | Selected |
| Connect a host virtual adapter | Checked | Unchecked |
| Use local DHCP | Unchecked | Unchecked |
| Subnet / mask |10.77.10.0 /255.255.255.0|같음|
| Apply |Disabled|Enabled|

상단 `Custom`과 하단 `Host-only` 선택을 모두 보존한다. 둘의 의미를 임의로 하나로 통합하지 않으며, 저장된 네트워크 유형이나 승인 아키텍처가 바뀌었다고 해석하지 않는다. pending getter에서 Windows의10.77.10.1/24와 저장된 UseAdapter=1 / AdapterInstalled=1, 설정3개 해시·공용 서비스 상태/PID는 편집 전과 같았다.

## Root Cause / Limits

관측한 초기/미적용 화면만으로 Apply 영향 범위를 검증할 수 없었다. 모든 가능한 preview 기능의 부재나 native Apply의 실제 서비스 재시작 여부는 NOT VERIFIED다. 상단 유형 표시 변화의 의미도 미검증이다.

공식 [Broadcom KB339371](https://knowledge.broadcom.com/external/article?legacyId=1018697)은 host adapter·DHCP·NAT 설정 절차를 설명하지만, 확인한 내용에서17.5.2의 Apply 전 차분·공용 서비스 영향 보장을 찾지 못했다. 문서 환경 목록은15.x까지다. 접근되지 않은17.5.2 릴리스 문서 본문을 검토했다고 주장하지 않는다.

Windows는 앞선 구간에서 Orca의 관리자 입력을 `target_elevated`로 차단했다. 이번에는 관리자 입력을 재시도하지 않고 사용자가 직접 체크 해제·Cancel을 수행했다. 실제 설정 적용 없이 pending 편집을 취소한 것이며 복구/원복 시험 PASS가 아니다.

## Resolution / Re-test

[전환 단위](../04-deployment/VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md)의 “필요한 범위를 확인할 수 없으면 … Apply를 보류” 조건을 적용했다. 사용자가 Cancel로 닫았다고 확인한 뒤 프로세스 부재와 저장 상태를 별도로 비교한다.

같은 GUI 편집·Cancel을 반복해 적용 범위가 검증될 것으로 기대하지 않는다. 다음 진전에는 공식적인 영향 근거 또는 공용 서비스의 잠재 재연결까지 포함하는 별도 변경 범위 검토가 필요하다. 후자는 아직 승인되지 않은 제안이며 VMnet10 Lab 전용 허용을 다른 세그먼트 허용으로 확장하지 않는다. 승인 Hyper-V 주소/VM/센서/IDS/SIEM 기준선은 바꾸지 않는다.

## Evidence

- [EV-HOST-008](../../evidence/EV-HOST-008/metadata.md): 현재 구간 Phase Result·판정·사용자 확인/실측 분리.
- [pending-edit-observation.json](../../evidence/EV-HOST-008/pending-edit-observation.json): pending 화면 값·스크린샷 SHA-256.
- [host-state-comparison.json](../../evidence/EV-HOST-008/host-state-comparison.json): 제한된 전후/편집 중 상태 비교.

Changes: 새 증거·문서만 작성. IP·adapter·route·binding·registry·서비스 설정 적용·VM 기동 미실행.
