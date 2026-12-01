# EV-HOST-004 — 체크포인트·디스크 체인·전환 전 준비

| Field | Value |
|---|---|
| Evidence ID | EV-HOST-004 |
| Requirement | AGENTS.md 4/5/7/8/9/17/18/25/27; 사용자 다음 단계 진행 요청 |
| Design | 승인 Hyper-V4 VM·3 vSwitch·고정 주소·무IP monitor 유지 |
| Implementation Phase | WP-03 후속 실사 / WP-04 전환 준비. 네트워크 전환 미실행 |
| Test | 관리자 조회50건, VHD 체인 시작점8개 Test-VHD, 읽기 전용 수집기 회귀8개, VMnet10 inventory 인코딩/서비스 설정 후속 |
| Scenario | Saved/체크포인트/부모 디스크를 보존하면서 남은 조건을 구체화 |
| Timestamp | 관리자 수집2026-11-23T20:37:57.4958648+09:00 ~ 20:38:29.2383791+09:00. 각 조회 시각은 JSON 참조 |
| Component | Hyper-V VM/checkpoint/VHD metadata, 보존 파일 목록, 저장소, VMnet10 |
| Expected | 체인 사용 가능성·현재 상태·운영 준비/복구 결과를 구분 |
| Actual | VM4대 전후 Saved, Standard 체크포인트 각1개, AVHDX→Dynamic VHDX 체인. 현재/체크포인트8개 시작점의 Test-VHD=True. C: free36.9947GiB |
| Result | BLOCKED — 체인 사용 가능성 검사 성공은 부팅/복구/운영 준비 완료가 아님 |
| PCAP | 해당 없음 — 패킷 캡처·트래픽 생성 미실행 |
| Rule | 해당 없음 — IDS/방화벽 규칙 변경 없음 |
| Incident | 해당 없음 |
| ATT&CK | 해당 없음 — 인프라 실사를 공격 기법에 매핑하지 않음 |
| Git Commit | 기반3db8b8af434e824f664f72f4a31957a8afa9f00d + 미커밋 변경. 신규 커밋 없음 |

## 관측과 해석

표준 Windows UAC의 일회성 관리자 프로세스로 [수집기](../../scripts/collect_hyperv_preservation_readonly.ps1)를 실행했다. `Administrator=True`와 완료 원문을 확인했으며 조회50건 모두 성공했다. 현재/체크포인트 연결의8개 시작점에서 부모 경로를 제한된 VM 디렉터리 안에서 추적하고 Test-VHD 결과를 별도로 기록했다. 관리자 서비스·상시 작업은 만들지 않았다.

| VM | 조회 전/후 | 체크포인트 | 현재 체인 | 현재/체크포인트 Test-VHD |
|---|---|---|---|---|
| soc-attacker | Saved / Saved | Standard1 | Differencing→Dynamic | True / True |
| soc-gateway | Saved / Saved | Standard1 | Differencing→Dynamic | True / True |
| soc-victim | Saved / Saved | Standard1 | Differencing→Dynamic | True / True |
| soc-sensor | Saved / Saved | Standard1 | Differencing→Dynamic | True / True |

[Microsoft Test-VHD](https://learn.microsoft.com/en-us/powershell/module/hyper-v/test-vhd?view=windowsserver2025-ps)는 VHD 체인의 사용 가능성을 검사한다. 이번 PASS는 이 범위에만 적용한다. 게스트 파일시스템, OS 설치/부팅, Saved 상태 재개, 원본 사본 생성/복구, 패킷 가시성은 **NOT VERIFIED**다. 체크포인트 표시 이름은 증거 JSON에서 제외했으며 생성 원인을 이름으로 추정하지 않았다.

4대 모두 AutomaticCheckpointsEnabled=True다. 이를 변경하지 않았고, 장래 재개에서 새 차등 디스크가 생기는 경우의 예산을 별도로 고려해야 한다. 구성/상태/디스크 보존 대상32개 파일의 apparent length 합계146,914,036bytes는 실제 할당 블록·운영 필요 용량과 구분한다. 파일 내용의 백업은 수행하지 않았다.

최신 FIXED-DRIVES의 C: 여유는39,722,790,912bytes=36.9947319GiB, I:는88,026,324,992bytes=81.9809GiB다. 이전40.0911GiB는 이전 시각 값으로 보존한다. 여유 공간 감소의 원인을 이번 메타데이터 조회만으로 추정하지 않는다. [저장소 예산안](../../docs/04-deployment/STORAGE_PRESERVATION_BUDGET_2026-11-23.md)은 실측·문서 기준·가정을 나눈 계획이며, 임의 정리·확장·이전·보존 축소는 적용하지 않았다.

VMnet10의 후속은 [vmnet10-followup.json](vmnet10-followup.json)에 기록한다. 이전 inventory9/11 결과는 당시 디코딩 한계를 포함한 과거 관측으로 보존한다. 선언 windows-949-2000을 CP949 strict로 읽어 손상된 경로2개를 복원했고, 실제 존재하는 VMX11/11에서 명시적 VMnet10 설정은0개였다. 기존9개 파일 해시도 이전과 같다. NAT 설정은VMnet8, DHCP 등록 세그먼트는1/11/12/8이었다. 이는 현재 로드된 서비스의 실제 바인딩·다른 사용자/미등록 VM 의존성·소유 범위의 부재를 증명하지 않는다. 주소/어댑터/서비스는 유지했다.

## 증거

- [hyperv-preservation.json](hyperv-preservation.json): Lab 관측50건·체인8개·VM별 전후 상태·보존 파일 목록·수집기/원문 SHA-256.
- [vmnet10-followup.json](vmnet10-followup.json): 범위를 제한한 inventory/encoding/registry/service 후속과 미확인 범위.
- [storage-budget.json](storage-budget.json): 실측/가정/문서 보존 정책 차이를 구분한 용량 계산.
- [validation-summary.json](validation-summary.json): 파일/원문 해시·수치·문서 링크·테스트 기록 검증. 이 PASS도 artifact 검증에 한정.
- 상세 원문과 실행한 수집기는 ignored `runtime/wp04-pretransition-2026-11-23/admin-20261123T203750/`에 보존한다. 비밀·게스트 로그·VM 내용은 저장소 증거에 포함하지 않는다.

## Phase Result

Phase: WP-03 후속 / 보존·용량·VMnet10 전환 전 준비
Status: BLOCKED

### Completed

- 체크포인트 목록·현재/체크포인트 연결·부모 체인 유형·Test-VHD 사용 가능성을 직접 확인했다.
- Saved VM4대의 조회 전후 ID/상태와32개 보존 대상 파일 메타데이터를 기록했다.
- 저장소 예산과 VMnet10의 미확인 범위를 좁히고 [구체적인 전환 전 절차](../../docs/04-deployment/HYPERV_TRANSITION_PRECHECK_2026-11-23.md)를 작성했다.

### Runtime Values

위 관측표와 JSON 참조. Approved vSwitch0개, Lab NIC7개 SwitchName=null은 이번 재조회에서도 유지된다. 게스트 NIC 이름·monitor NO L3·부팅·같은 흐름의 tcpdump는 미검증이다.

### Tests

- 관리자 조회50/50 성공, 메타데이터 체인8/8 및 Test-VHD8/8 성공.
- 새 수집기 회귀검증 **8 passed in11.32s**. 원문 transcript는 미보존이며 ignored `preservation-test-run.json`에 실제 터미널 결과/도구 참조를 구분해 기록했다. stdout을 재구성하거나 실측으로 만들지 않았다.
- 테스트 범위: AST cmdlet/.NET 검토, 비관리자 query 차단, 외부/junction 출력 거부, 기존 report 보존. 합성 provider fixture에서 Test-VHD=False가 query PASS여도 chain FAIL, cycle/범위 밖 부모에서 Test-VHD 미호출을 검증했다. 실제 provider는 단위시험에서 호출하지 않았다.
- 전체 앱 suite 및 게스트/네트워크/IDS/SIEM 실환경 시험은 이번에 수행하지 않았다.

### Evidence

위 네 JSON과 ignored 원문·수집기 실행 사본·실제 터미널 시험 기록·SHA-256, 코드/문서 diff.

### Issues

Blocker: 저장소 증가/보존 예산·Saved 상태/백업 복구·VMnet10 영향 범위와 기존 소스 충돌 미해결. 승인 스위치/NIC 구성도 부재.

Verified Cause: 체인 사용 가능성은 검증됐으나 부팅/복구는 시험하지 않았다. 최신 C: 여유36.9947GiB. 승인 vSwitch3개 없음, NIC7개 미연결.

Required Action: 보존 사본/복구 범위와 저장소/보존 정책·VMnet10 영향 대상을 확정하고 전환 단위별 원래 값/복구 절차를 확보.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED.

### Changes

수집기·회귀검증·메타데이터/해시·예산/전환 문서 작성. VM 시작/중지/재개·Saved State 제거·체크포인트 생성/삭제/병합·디스크 마운트/복사/수정·스위치/주소/route/서비스/방화벽 변경 없음. 기존 사용자 작업 보존.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 이번 산출물 미커밋.

### Gate

Gate: VHD 체인 사용 가능성 검사(이번8개 시작점)
Result: PASS

Gate: GATE-HOST-01
Result: BLOCKED

Gate: GATE-MIRROR-01
Result: FAIL

Gate: GATE-NET-01
Result: BLOCKED

### Next Phase

전환 전 절차의 단위A 보존/복구 위치·단위B 주소 의존성·저장소 예산을 확정한다. 이어 기존 VM의 정확한 NIC를 승인 스위치에 연결하는 단위C를 준비하고, Connectivity→Routing→Firewall→Mirroring→tcpdump를 검증한다. IDS/SIEM 의존 배포는 계속 BLOCKED. **IMPLEMENTATION BLOCKED**.
