# TRB-007 — 기존 NIC 연결 전 구성 사본·자원 수집 중단

Phase: Phase 3 / 기존 NIC 7개 binding만 변경하는 단위  
Environment: Windows Hyper-V, 기존4VM Saved, 승인3vSwitch  
Expected: 구성 사본·보존 검사·새 HOST 인수 후 정확한 NIC 객체만 순차 연결  
Evidence: [EV-NET-005](../../evidence/EV-NET-005/metadata.md)에 최종 실행과 최초 두 중단 원문 연결

## 첫 시도: VMCX 일반 읽기의 공유 모드

2026-11-24 08:49:27~08:50:05 실행은 현재 attacker VMCX의 일반 `Get-FileHash` 읽기가 사용 중인 파일 오류로 중단됐다. HOST 인수 전이며 실제 연결 action은0개다. 후속 getter에서도4VM Saved·NIC7개 미연결을 확인했고 source VHD8개와 기존 I: 복구사본32개 전후 SHA는 일치했다.

기존 보존 도구 `scripts/backup_hyperv_saved_state.ps1`은 `FileMode.Open + FileAccess.Read + FileShare.ReadWrite`를 사용한다. 새 실행기는 이 읽기 방식을 적용하고4MiB 상한·정확한 길이/EOF·사본 CreateNew·원본 전후/사본 SHA 일치를 요구하도록 보완했다. 원본 쓰기·VMMS 종료·핸들 강제 해제·ACL 변경·Saved 삭제는 하지 않았다.

생성한64KiB 임시 파일에서 ReadWrite+ShareRead 핸들을 유지하면 일반 `Get-FileHash`가 공유 위반32를 반환하고, 새 공유 읽기/복사는 원본·사본·독립 Python SHA가 일치함을 시험했다. 이 시험은 임시 합성 파일 범위이며 실제 VM 파일·provider를 사용하지 않았다. 재실행에서는 현재 VMCX4개 총303,104bytes의 사본 수집이 실제로 성공했다. 바이트 일치를 Saved 재개·복구 가능성 시험으로 확대하지 않는다.

## 두 번째 시도: 느린 구성 조회와 고정 대기의 직렬 배치

09:00:53~09:01:47 실행은 구성 사본을 확보했으나, 자원 표본 완료 시각09:01:21.6965473과09:01:35.6631188 사이가13.9665715초였다. 10초 제한에 걸려 HOST 인수·연결 전에 BLOCKED로 중단됐다. 이 실행도 action0개며 VM/NIC 상태와 보호된 디스크/복구사본 해시는 유지됐다.

원인은 자원 수집 loop 안의 전체 NIC/CP/head 조회 뒤에5초를 추가로 기다리는 실행기 배치였다. 10초 제한을 완화하지 않았다. 전체 구성 비교를 baseline 직전/직후 및 각 native 연결 전후에 유지하고, baseline 안에서는 가벼운 `Get-VM` 한 번으로4개 고유 ID/Saved만 약10초마다 확인하도록 분리했다. 자원은 약5초 간격, 실제 span>=60초·count>=13·최대 gap<=10초를 만족해야 한다.

## 검증 범위

최종 실행기 변경의 선택 함수 회귀는23개 PASS다. 순수 plan/보존 함수, 생성한 임시 파일 공유 읽기, 합성 `Get-VM` 상태 함수만 시험했다. 전체 실행기 본문·실제 Hyper-V·관리자·실제 VM 파일·네트워크 연결을 이 모의 시험에서 실행하지 않았다. 실행 전후 전체 helper SHA와 선택 함수 SHA를 원문 원장에 기록했다.

이 문서는 최초 두 실패를 성공으로 덮어쓰지 않는다. 최종 연결 결과는 별도의 실제 getter·action 원장·해시·보존 비교로 판단한다. 작업 권한은 기존 사용자 요청 범위이며, 각 새 관리자 프로세스의 Windows UAC는 사용자가 직접 확인했다.

## 최종 재시험

09:08:18~09:13:06 실행에서는13개 진입 전 표본이65.553526초, 최대 간격5.718669초로 기준을 충족했다. 정확한7기존 NIC 연결과 각각의 후속 getter가 PASS이며,4VM Saved·NIC ID/MAC/mirror·CP/head와 host 네트워크가 유지됐다. VHD8개와 주 복구사본32개 해시도 전후 일치했다. 이 PASS는 연결 구성 범위이며 guest 부팅·패킷 가시성·최종 release에는 적용하지 않는다.
