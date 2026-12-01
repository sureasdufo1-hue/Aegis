# TRB-003 — 사본 VMCX 비교 시 동일 VM ID 충돌

Phase: Host Readiness / 복구 절차 사전검증

Status: BLOCKED — 실제 import/복구 호환성 검증 범위

## Symptom

2026-11-23 21:19 KST, 검증된 I: 사본의 현재 VM 구성 VMCX4개에 `Compare-VM -Path`를 실행했으나4건 모두 VirtualizationException을 반환했다. 원문은 같은 식별자를 가진 VM이 이미 있다고 알린다. 실제 Import-VM은 실행하지 않았다.

## Environment / Expected / Actual

- 환경: 승인 Hyper-V VM4대가 기존 ID로 등록돼 있고 모두 Saved. 사본 VMCX도 원본 ID를 보존한다.
- 기대: 사본의 호환성 보고서를 읽고 복원 준비의 남은 조건을 확인.
- 실제: 전체45개 읽기 조회 중41개 성공, Compare-VM4개는 BLOCKED. 조회 전후 등록 VM 수4개와 ID/상태는 같았다.
- 기존32파일 사본 해시·원본 ACL·사본 VHD 부모/사용 가능성 검사 성공은 별도 범위로 유지한다.

## Root Cause

현재 호스트에 보존한 VM ID가 이미 등록돼 있어 사본 구성의 비교 작업이 거부됐다. 원문의 한국어 오류는 정상 Unicode이며, 일부 터미널 표시에 보이는 인코딩 깨짐을 원문 손상으로 판단하지 않는다. 이것을 사본 파일 손상이나 게스트 부팅 실패의 증거로 해석하지 않는다.

## Resolution / Re-test

이번 단계는 원본4대의 등록과 ID를 유지한다. 오류를 없애기 위해 Remove-VM, Import-VM, GenerateNewId 또는 복제 VM 생성을 실행하지 않는다. 같은 조건의 비교를 반복하지 않는다.

[복구 runbook](../04-deployment/RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)에서 원래 경로·VM ID·체크포인트·ACL·사본 일관성과 실제 복원 적용 조건을 구분한다. 현재 등록을 제거하거나 사본에서 실제 재개하는 시험은 별도 영향/검증 범위가 필요하다. 파일 사본 무결성 PASS를 import·Saved 복구·부팅 PASS로 올리지 않는다.

[Microsoft Compare-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/compare-vm?view=windowsserver2025-ps)은 호환성 보고 도구다. 보고서 조회와 실제 import·문제 수정은 서로 다른 동작이다.

## Evidence

- [EV-HOST-006 boot-resource-inventory.json](../../evidence/EV-HOST-006/boot-resource-inventory.json): 45조회, VM별 실제 오류·ID/상태·자원/부팅 설정.
- 상세 원문: Git ignored `runtime/wp04-readiness-2026-11-23/admin-20261123T211914/inventory.json`, 수집기 실행 사본과 SHA-256.
- [EV-HOST-005](../../evidence/EV-HOST-005/metadata.md): 실제 사본32파일/해시·사본 VHD8개 검사. 새 호환성 오류로 기존 검증 범위를 소급 변경하지 않음.

Changes: 조회 원문·해석·복구 절차 기록만 작성. 원본 VM/디스크/네트워크/등록 변경 없음.
