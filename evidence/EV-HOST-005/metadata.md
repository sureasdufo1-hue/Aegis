# EV-HOST-005 — 복구 사본 확보·VMnet10 영향·저장소 해결안

> 후속: [EV-HOST-006](../EV-HOST-006/metadata.md)에서 사용자에게 VMnet10의 Lab 전용·재연결 가능 범위를 확인했고, 사본/ACL을 Compare-VM 전후 재검증했다. 현재 소유 허용 범위는 해소된 조건이며 아래 당시 미확인과 구분한다. 실제 복원/부팅/IP 변경은 미실행이고, 최신 자원값과 실행 단위는 후속 문서를 사용한다.

| Field | Value |
|---|---|
| Evidence ID | EV-HOST-005 |
| Requirement | 사용자 명시 요청: 작성한 전환 절차에 따른 실제 복구 사본·VMnet10 영향 확인·저장소 부족 해결안. AGENTS.md 4/5/7/9/16/17/18/25/27 |
| Design | 승인 Hyper-V4 VM·3 vSwitch·고정 주소·무IP monitor·고정 IDS/SIEM 버전 유지 |
| Implementation Phase | 전환 전 단위A 파일 보존 실행 / 단위B 영향 조사 / 저장소 해결안 |
| Test |32파일 원본/사본 전후 SHA-256·길이/시각/VM 상태 대조; 사본 VHD8개 부모 경로/사용 가능성; VMnet10 설정/엔드포인트/관리자 방화벽 조회; 복사 도구 회귀12개 |
| Scenario | 원본 Saved VM/체크포인트/디스크를 유지하고 변경 실수에 대비한 사본 확보 |
| Timestamp | 일회성 관리자 bundle 시작2026-11-23T20:56:43.9883436+09:00; 복사 검증 완료20:57:01.9156108+09:00; 방화벽 포함 완료20:57:04.6724513+09:00. 개별 조회 시각은 JSON 참조 |
| Component | Hyper-V Saved files, I: recovery payload, VMnet10, 알려진 VMware/Windows/Docker 저장소 |
| Expected | 검증된 파일 사본과 실제 영향 대상을 확보하고 임의 정리·네트워크 변경 없이 실행 가능한 대안 구체화 |
| Actual | I:에32파일146,914,036bytes 사본. 모든 원본/사본 해시 일치, 사본 체인8개 내부 부모 해석+Test-VHD=True. VM4대 Saved/메타데이터 전후 동일. VMnet10 local endpoints 사용 확인 |
| Result | BLOCKED — 파일 보존 범위는 PASS, 전체 Host/Network 준비 및 실제 복원/부팅은 미충족 |
| PCAP | 해당 없음 — 네트워크 프로브·트래픽 생성·캡처 미실행 |
| Rule | IDS/방화벽 규칙 변경 없음. 필터 메타데이터만 조회 |
| Incident | 해당 없음 |
| ATT&CK | 해당 없음 — 인프라 조사에 기법 매핑을 강제하지 않음 |
| Git Commit | 기반3db8b8af434e824f664f72f4a31957a8afa9f00d + 기존 미커밋 작업. 신규 커밋 없음 |

## 복구 사본 결과

사본 경로: `I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516`. payload 아래 원래 VM별 상대 경로를 유지했다. 상세 manifest는 해당 폴더의 `recovery-manifest.json`, 저장소에서 검토할 비식별 결과는 [recovery-copy.json](recovery-copy.json)이다.

| 검증 | 결과 | 범위 |
|---|---|---|
| 원본/사본 해시·파일 목록 | PASS |32파일146,914,036bytes. source-before/source-after/destination-after-copy/destination-final 네 SHA-256 모두 일치 |
| 원본 VM/파일 전후 상태 | PASS |4대 Saved, VM ID·체크포인트 ID·디스크 연결·NIC·자동 체크포인트 설정과 파일 경로/길이/마지막 쓰기 시각 동일 |
| 사본 VHD 부모 해석 | PASS |8개 시작점이 I: payload 내부의 기대 부모/디스크 ID를 해석. 원본 C: 부모를 따라가는 사본으로 오판하지 않음 |
| 사본 VHD 사용 가능성 | PASS |위8개 시작점 Test-VHD=True |
| 대상 접근 제한 | PASS |새 사본 폴더만 상속을 끄고 현재 사용자/SYSTEM/Administrators FullControl 허용 |
| VMnet10 설정 사본 | PASS |기존 VMware 설정3파일·adapter/IP/routes/bindings 원래값 JSON1개 해시 일치, 정확한 VMnet10 registry 하위 내보내기 성공 |
| 실제 복원·import·Saved 재개·게스트 부팅 | BLOCKED |시험하지 않음. 파일 사본·체인 검사로 승격하지 않음 |
| 독립 물리 디스크 재해 복구 | BLOCKED |C:/I:는 같은 Disk0. 장치 장애에 대비한 독립 사본이 아님 |

[복사 도구](../../scripts/backup_hyperv_saved_state.ps1)는 원본에 쓰지 않고 새 대상 파일을 CreateNew로 만들었다.1GiB 상한·대상1GiB 추가 여유·정확한32파일/체인 구성·기존 대상/보고서 덮어쓰기 거부·reparse 거부·드리프트 중단을 적용했다. 사본 폴더에만 ACL을 설정했으며 원본 ACL은 변경하지 않았다. 원본 SDDL은 접근 제한된 로컬 manifest에 보존하고 저장소 JSON에서 제외했다.

읽기 시 공유 쓰기를 허용했으므로 파일시스템 point-in-time snapshot을 주장하지 않는다. Saved VM의 모든 원본/사본 해시와 메타데이터가 전후 일치했음을 기록한다. 복구는 원래 `C:\SOC-Lab\vm` 경로와 VM ID에 근거한 계획이며, VMCX import나 경로 변경의 호환성은 미검증이다. 현재 등록 VM을 제거하거나 복제 VM을 추가하지 않았다.

I: 여유는 복사 검증 전88,026,324,992bytes, 검증 후87,879,356,416bytes였다. 검증 후 값은 recovery-manifest를 쓰기 전 스냅샷이며 최종 현재 여유와 구분한다. 현재 사본을 실제 운영에 필요한 최대 VM 증가/보존 예산과 혼동하지 않는다.

## VMnet10 영향 범위와 저장소

- [VMnet10 설정 사본](vmnet10-recovery-copy.json): 같은 접근 제한 폴더의 `vmnet10-config/`에 netmap.conf/vmnetdhcp.conf/vmnetnat.conf와 원래 네트워크 조회 JSON을 바이트 단위로 보존했다. 정확한 `HKLM\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig\vmnet10` 하위만 reg.exe export하고 key 범위·해시를 검증했다. registry import·undo·설정 재적용은 시험하지 않았다. 기존 VM32파일 manifest를 덮어쓰지 않고 별도 manifest를 남겼다.
- [VMnet10 영향표](../../docs/04-deployment/VMNET10_CHANGE_IMPACT_2026-11-23.md), [근거 JSON](vmnet10-impact.json): 알려진 VMX20개를 확인했다. 명시적 VMnet10 설정은 없었으나10.77.10.1에 System TCP139 및 Windows/앱 UDP 엔드포인트가 바인딩되어 있었다. socket 존재를 실제 통신·원격 세션으로 해석하지 않는다. 주소/어댑터/서비스 변경은 미실행이다.
- 관리자 ActiveStore 필터 조회2건을 완료했다. VMnet10 명시 interface filter는0개였고10.77.10.1을 포함하는 광범위 remote-address 후보1개를 확인했다. Application/Service 등 모든 조건과 실제 허용 트래픽을 검사한 것은 아니므로 전체 outbound 차단/VMnet10 전용 차단으로 단정하지 않는다.
- [저장소 해결안](../../docs/04-deployment/STORAGE_REMEDIATION_2026-11-23.md), [근거 JSON](storage-remediation.json): 실제 파일/할당량·현재 여유·사용 중인 Docker/VMware 의존성을 바탕으로 후보와 이전 시 피크를 계산한다. I: 여유를 C: 기본 경로에 더하지 않는다. 임의 삭제·prune·compact·디스크 확장·데이터 이전은 수행하지 않았다.

## Phase Result

Phase: 전환 전 단위A 사본 확보 / VMnet10 영향 확인 / 저장소 해결안
Status: BLOCKED

### Completed

- 원본을 유지한32파일 사본과 로컬 manifest를 실제 확보하고 해시를 검증했다.
- VMnet10의 설정3파일·원래 네트워크 조회 JSON·정확한 registry 하위 export를 별도 보존하고 해시를 기록했다.
- 사본 VHD8개가 원본을 참조하지 않는 부모 체인을 해석하고 Test-VHD를 통과함을 확인했다.
- VMnet10의 알려진 VM 설정·Windows/앱 주소 사용과 방화벽 조회를 보완했다.
- 공간을 차지하는 알려진 대상의 사용 의존성과 구체적인 회수/이전 조건을 정리했다.

### Runtime Values

사본 경로/바이트/시각은 위 표와 JSON 참조. VM4대는 Saved 유지, 체크포인트/디스크 연결/NIC 변경 없음. 게스트 인터페이스·부팅·monitor NO L3·tcpdump는 미검증이다.

### Tests

- 실제 사본32/32 파일 네 해시 일치, 사본 체인8/8 내부 경로·사용 가능성 확인.
- 관리자 방화벽2/2 조회 성공. 다른 영향 조회의 범위와 미확인은 VMnet10 JSON 참조.
- [복사 안전 테스트](../../tests/test_hyperv_saved_state_backup.py): **12 passed in7.39s**. 터미널 stdout와명령/시각/exit0을 ignored `runtime/wp04-recovery-2026-11-23/backup-tests/`에 보존했다. 합성 copy/parent fixture와 로컬 경계 검증이며 실제 provider/I: 사본 쓰기는 단위시험에서 수행하지 않았다.
- 전체 앱 suite·실제 복원·게스트/네트워크/IDS/SIEM 시험은 미실행. 파일/원문 해시·문서 링크 검증은 [validation-summary.json](validation-summary.json) 참조.

### Evidence

recovery-copy.json, vmnet10-recovery-copy.json, vmnet10-impact.json, storage-remediation.json, validation-summary.json, ignored 관리자/기타 조회 원문·실행 소스 사본·테스트 stdout 및 I: 접근 제한 복구 파일/manifest.

### Issues

Blocker: 실제 복원/부팅 미검증, VMnet10의 확인된 local endpoint와 나머지 영향/소유 범위, 운영 증가/보존 공간 결정과 기존 소스 충돌 미해결. 승인 스위치3개와 NIC 연결도 미구성.

Verified Cause: 사본은 해시·체인 검사 성공. VMnet10은 Windows/앱에서 실제 주소 바인딩 중이므로 미사용으로 볼 수 없음. 현재 알려진 대형 Docker/VMware 데이터는 삭제 가능한 여유 공간으로 확정되지 않음.

Required Action: 영향표의 endpoint/소유 범위·정확한 IPv4 변경/복구 단위를 검토하고, 저장소 해결안의 명확한 보존/이전 대상·목적지·검증·원본 보존/폐기 조건을 확정. 실제 복원 시험 범위도 별도 준비.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED.

### Changes

새 I: 사본 디렉터리·payload32파일·VMnet10 설정/원래값4파일·registry export·각 manifest와 그 폴더의 접근 제한, 소스/회귀/증거/문서 작성. 원본 VM/디스크/체크포인트/Saved 상태·IP/route/adapter/service/firewall/registry 변경 없음. 기존 사용자 미커밋 작업 보존.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 산출물 미커밋.

### Gate

Gate: 복구 파일 사본 무결성
Result: PASS

Gate: 사본 VHD 체인 사용 가능성(8개 시작점)
Result: PASS

Gate: 실제 복원/부팅
Result: BLOCKED

Gate: GATE-HOST-01
Result: BLOCKED

Gate: GATE-MIRROR-01
Result: FAIL

Gate: GATE-NET-01
Result: BLOCKED

### Next Phase

확보한 사본을 유지한 채 VMnet10 영향/복구 단위와 저장소 방안을 결정한다. 승인 네트워크·기존 NIC의 연결은 선행 조건 해소 후 수행하며 Connectivity→Routing→Firewall→Mirroring→tcpdump 순서를 유지한다. IDS/SIEM 의존 배포는 진행하지 않았다. **IMPLEMENTATION BLOCKED**.
