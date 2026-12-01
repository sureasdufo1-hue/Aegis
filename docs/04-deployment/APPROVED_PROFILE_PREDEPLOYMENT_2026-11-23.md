# 승인 프로파일 소스·전환 전 확인 절차

작성일: 2026-11-23 (Asia/Seoul). 작업 범위는 WP-01~03이다. 승인 아키텍처·고정 주소·핵심 버전은 변경하지 않았다.

> 최신 준비 묶음: [EV-HOST-006](../../evidence/EV-HOST-006/metadata.md)과 [복구 절차](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)·[VMnet10 전환 단위](VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md)·[한정 P0 예산](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)을 참조한다. 사용자에게 VMnet10의 Lab 전용·재연결 가능 범위를 확인했다. 실제 시작 메모리는17GiB fixed이며, 기존4VM ID·Saved 상태를 유지했다. 이번 단계는1~3 준비이며 IP/VM/스위치 변경을 실행하지 않았다.

> 최신 실행: [EV-HOST-005](../../evidence/EV-HOST-005/metadata.md)에서 I: 복구 사본32파일의 전후 해시와8개 사본 체인을 검증했다. 원본 Saved VM/네트워크 상태는 유지했다. VMnet10에는 Windows/앱 local endpoints가 관측돼 미사용 어댑터로 처리하지 않는다. 현재 실행 기준은 [전환 전 절차](HYPERV_TRANSITION_PRECHECK_2026-11-23.md), [VMnet10 영향표](VMNET10_CHANGE_IMPACT_2026-11-23.md), [저장소 해결안](STORAGE_REMEDIATION_2026-11-23.md)을 함께 사용한다. 아래 이전 시각 실측과 준비 기록은 당시 범위를 유지한다.

## 1. 현재 결과와 진입점

- 기본 `docker-compose.yml`: soc-dashboard만 정의한다. 센서의 Suricata·Snort는 VM에서 실행하며 victim/리버스 프록시 시연 컨테이너를 기본 기동하지 않는다.
- 정규 Wazuh: `wazuh/docker/docker-compose.yml`. 기존 `infrastructure/docker/docker-compose.wazuh.yml`은 include로 같은 정의를 사용한다. Compose include 지원이 필요하며 이번 호스트의 Compose는 5.6.1이었다.
- Wazuh 4.14.7, 3컴포넌트 이름·soc-wazuh-net 유지. MGMT 10.77.10.10의 TCP1514/1515/443만 공개하고 API55000/Indexer9200은127.0.0.1만 사용한다. host5601 추가 노출은 없다.
- 기본 앱은10.77.10.10:8501, 명시적 로컬 개발 override는 SOC_DASHBOARD_BIND_IP=127.0.0.1이다. 앱8501 HTTP backend의 관리 접속 인증/HTTPS 경로는 NOT VERIFIED이며 이를 공개 운영용 엔드포인트로 간주하지 않는다. Wazuh Dashboard443의 TLS와 구분한다.
- 실제 EVE/Snort는 /var/log 아래 read-only bind 입력, 앱 상태·합성 출력은 /app/logs의 별도 named volume이다. 정규 규칙·플레이북·PCAP도 read-only다. 실제 mount 권한·파일 전달·재시작 후 상태는 아직 검증하지 않았다.
- 이미지에는 앱 코드와 의존성만 복사하며 runtime 로그·증거 ZIP·VM 디스크·비밀 파일은 build context에서 제외한다. 이미지 build/pull 및 컨테이너 기동은 이번에 수행하지 않았다.

## 2. 배포 전에 준비할 것

아래 파일·자격증명은 이번에 생성하지 않았다. 빈 .env.example은 구조 예제이며 실제 값은 Git ignored 환경에만 둔다.

| 항목 | 준비·대조 내용 |
|---|---|
| WAZUH_INDEXER_USER / WAZUH_INDEXER_ADMIN_PASSWORD | 비기본 계정/비밀번호와 internal_users.yml hash가 일치해야 함 |
| WAZUH_DASHBOARD_USER / WAZUH_DASHBOARD_PASSWORD | Dashboard keystore의 서비스 계정과 indexer hash·role이 일치해야 함 |
| WAZUH_API_USER / WAZUH_API_PASSWORD | Manager API 계정과 Dashboard wazuh.yml의 계정이 일치해야 함 |
| WAZUH_TLS_DIR | 절대경로. root-ca.pem, root-ca-manager.pem, admin.pem/admin-key.pem, soc-wazuh-indexer/manager/dashboard의 .pem과 -key.pem |
| WAZUH_INDEXER_USERS_FILE | 비기본 password hash·서비스 사용자·roles를 검토한 기존 파일 |
| WAZUH_MANAGER_CONFIG_FILE | 승인 프로파일로 검토한 4.14.7 manager ossec.conf |
| WAZUH_DASHBOARD_API_CONFIG_FILE | 검토한 wazuh.yml. 기존 host ID1513629884013, https://soc-wazuh-manager:55000, API 계정과 실제 Manager 설정 대조 |
| 센서 입력·PCAP | logs/suricata, logs/snort 및 승인된 pcaps/samples·manifest가 존재해야 함. 합성 샘플은 SYNTHETIC 출처 유지 |

TLS SAN/DN은 고정 soc-wazuh-* 이름 및 설정의 DN과 일치해야 full 검증을 통과할 수 있다. Dashboard general YAML은 읽기 전용으로 마운트하고 keystore를 저장하는 디렉터리는 쓰기 가능하게 유지한다. API wazuh.yml은 사전에 검토한 host 항목을 갖춰야 하며 해당 파일을 재작성하는 CONFIG_MAP_* 환경변수를 임의로 추가하지 않는다.

기존 indexer security index·Manager API 볼륨의 비밀번호는 env나 users 파일 변경만으로 자동 회전되지 않는다. 기존 데이터/계정의 보존·회전·실제 인증 결과를 확인하기 전 runtime gate는 BLOCKED다. 필요한 bind source가 없으면 Docker가 빈 디렉터리를 자동 생성하지 않도록 create_host_path:false를 사용한다.

구문 검증 명령은 **실측 선행 게이트를 통과한 뒤 배포 준비를 검토하는 용도**다. 실제 비밀이 출력되지 않도록 --quiet를 사용한다.

```powershell
docker compose --env-file .env -f docker-compose.yml config --quiet
docker compose --env-file .env -f wazuh/docker/docker-compose.yml config --quiet
docker compose --env-file .env -f infrastructure/docker/docker-compose.wazuh.yml config --quiet
```

이번 검증은 실제 .env 대신 격리된 사본과 validation-only dummy 환경을 사용했다. config 성공은 bind 대상 파일 존재·인증서·비밀번호·서비스 정상 또는 통합 성공의 증명이 아니다. 앞선 가시성/IDS/Snort gate가 미충족이므로 up/build/pull은 실행하지 않는다.

## 3. 관리자 읽기 전용 확인 결과

> 최신 후속: [EV-HOST-004](../../evidence/EV-HOST-004/metadata.md)의20:38 KST 조회에서 체크포인트4개와8개 VHD 체인 시작점의 Test-VHD=True를 확인했다. Saved 상태/백업 복구는 미검증이다. 최신 C: 여유는36.9947GiB이며, inventory 인코딩을 바로잡아 알려진 VMX11/11을 확인했다. 아래 표는19:57 KST 당시 관측으로 보존한다. 현재 전환 조건은 [후속 절차](HYPERV_TRANSITION_PRECHECK_2026-11-23.md)를 사용한다.

2026-11-23 19:57 KST의 일회성 관리자 수집에서 11개 조회가 모두 성공했다. 표준 Windows UAC로 실행한 수집기의 `Administrator=True`를 결과 파일에서 확인했다. Codex의 원래 세션은 비관리자이며, 관리자 서비스나 상시 프로세스를 설치하지 않았다. 최초 비관리자 관측은 [EV-HOST-002](../../evidence/EV-HOST-002/metadata.md), 이번 후속 결과는 [EV-HOST-003](../../evidence/EV-HOST-003/metadata.md)에 구분해 보존한다.

| 항목 | 최신 실측 | 남은 조건 |
|---|---|---|
| Hyper-V | Microsoft-Hyper-V-All = Enabled | 기능 활성화·재부팅이 필요하다고 추정하지 않음. `RestartRequired` 원시 필드는 현재 pending reboot의 증거가 아님 |
| 승인 VM | 4대 모두 Generation 2 / Saved | 게스트 부팅·설치 OS·Saved 상태 일관성은 NOT VERIFIED |
| 승인 vSwitch | soc-vsw-mgmt / soc-vsw-attack / soc-vsw-victim 모두 없음 | 관측한 다른 스위치 2개는 보존. 이름을 바꾸거나 재사용하지 않음 |
| Lab NIC | 7개 모두 SwitchName=null | victim Source / sensor monitor Destination 플래그는 있으나 스위치 연결이 없어 미러링 구성 FAIL |
| 연결 디스크 | C:\SOC-Lab\vm 아래 Differencing AVHDX 4개, 각 부모 VHDX 존재 | 부모 체인 무결성·체크포인트 목록·복구 가능성은 NOT VERIFIED. 기동·삭제·병합·마운트하지 않음 |
| 저장소 | C: free 40.0911GiB, I: free 81.9809GiB | 별도 파티션이므로 I: 여유를 기본 C: 경로 예산에 합산하지 않음. VM 가상 용량 합계166GiB와 현재 파일 길이를 구분 |
| VMnet10 | Up, 10.77.10.1/24와 connected route 존재. host10.77.10.10 미관측 | 승인 gateway MGMT 주소와 겹침. 기존 의존성을 해소하기 전 어댑터·주소·경로·서비스 유지 |
| VMware 의존성 | 현재 사용자 inventory 참조11개 중 VMX9개 확인, 명시적 VMnet10 연결0개 | 나머지 참조2개·다른 사용자/미등록 VM·NAT/DHCP 실제 바인딩은 미확인. vmware-vmx 0건은 안전한 비활성화의 근거가 아님 |

**GATE-HOST-01=BLOCKED / GATE-MIRROR-01=FAIL / GATE-NET-01=BLOCKED.** 조회 성공은 준비 게이트 PASS가 아니다. NET은 같은 흐름의 시험을 아직 수행하지 않았으므로 BLOCKED이며, 확인된 스위치 단절은 MIRROR의 구성 실패로 기록한다. IDS/SIEM 배포는 진행하지 않는다.

## 4. 읽기 전용 수집 재현

이번 수집은 [collect_hyperv_readonly.ps1](../../scripts/collect_hyperv_readonly.ps1)로 수행했다. 관리자 문맥에서 재관측이 필요할 때 저장소 루트에서 다음 명령을 사용한다. 수집기는 스스로 권한을 상승시키지 않으며, 비관리자 실행은 privileged query 전에 BLOCKED/exit2로 종료한다.

```powershell
$inventoryDirectory = Join-Path (Get-Location).Path ('runtime/wp03-admin-followup-2026-11-23/admin-' + (Get-Date -Format 'yyyyMMddTHHmmss'))
powershell.exe -NoLogo -NoProfile -NonInteractive -File .\scripts\collect_hyperv_readonly.ps1 -OutputDirectory $inventoryDirectory
```

출력은 이 저장소 `runtime/` 내부 경로로 제한하며, 최신 소스는 기존 junction/reparse 조상 경로와 기존 report를 거부하고 CreateNew로 파일을 쓴다. feature·VM·vSwitch·adapter·연결 Lab 디스크의 Get-VHD 메타데이터·host 주소/경로/여유 공간을 읽고 JSON을 로컬에 쓴다. 상세 원문에는 관계없는 스위치/경로가 포함될 수 있으므로 Git ignored 영역에 보존하고 저장소에는 Lab 관련 관측·원문 SHA-256만 정리한다. 관리자 실행 원본과 이후 출력 안전 보완 소스의 해시는 EV-HOST-003에 구분했다. 보완 후 관리자 조회를 반복하지 않았으며 관련 회귀검증10개가 통과했다.

게스트 monitor 무IP 여부는 Hyper-V IPAddresses 캐시로 판정하지 않는다. 실제 게스트의 `ip -br addr` 및 같은 흐름의 센서 `tcpdump` 증거를 별도로 확보해야 한다. 수집 성공·설정 플래그·파일 존재만으로 게스트/디스크 무결성 또는 패킷 가시성을 PASS로 올리지 않는다.

## 5. 전환 전 중단 조건과 복구 준비

이번에는 상태 변경을 수행하지 않았다. 아래 조건을 해소하고 정확한 변경·보존·복구 대상을 기록한 뒤에만 다음 전환 단위를 구체화한다.

1. **Saved 상태와 디스크 체인:** EV-HOST-004에서 체크포인트 목록과 현재/체크포인트의8개 체인 시작점 사용 가능성을 확인했다. 남은 항목은 실제 보존 사본의 위치·무결성·Saved 상태/백업 복구다. 이를 확보하기 전 VM 재개, Saved State 제거, 체크포인트 삭제·병합, 기존 프로비저닝 스크립트 재실행을 중단한다. 4MiB 파일 길이를 빈 디스크/OS 미설치의 증거로 사용하지 않는다.
2. **용량:** 최신 C: 약36.99GiB를 기준으로 [저장소 예산안](STORAGE_PRESERVATION_BUDGET_2026-11-23.md)의 실측/가정을 구분해 운영 증가·차등 디스크·Saved 상태·ISO·PCAP·로그·Wazuh·host reserve 예산을 확정한다. 166GiB 전부를 즉시 할당해야 한다고 가정하지 않으며, 작은 현재 파일을 운영 여유의 증거로 사용하지 않는다. 승인된 저장 위치와 예산 전에는 생성·확장·이전·정리를 하지 않는다.
3. **VMnet10:** 인코딩 보완으로 기존 미확인2개를 포함한 사용자 inventory11/11을 확인했고 명시적 VMnet10 설정은0개였다. 다른 사용자/미등록 VM 범위, NAT/DHCP 실제 바인딩·소유자·재접속 경로는 미확인이다. 이 의존성이 미확인인 동안 VMnet10의 주소·route·상태·서비스를 유지한다. 삭제/비활성화를 기본 복구 방법으로 삼지 않는다.
4. **스위치/NIC 전후표:** 아래 승인 연결표와 실제 MAC·정확한 NIC 이름을 대조한다. 새 네트워크 구성을 적용할 때 기존 비Lab 스위치는 보존하고, 원래 SwitchName=null과 mirroring 값을 복구 기록에 남긴다. 기존 VM을 중복 생성하지 않는다.
5. **게이트:** 저장소·의존성·호스트 준비 뒤 Connectivity→Routing→Default Deny Firewall→Mirroring→Sensor tcpdump 순서로 검증한다. `10.77.20.20→10.77.30.20`의 같은 시험 흐름이 무IP 모니터 NIC에서 보여야 GATE-NET-01을 판단할 수 있다. 실패/미수행이면 Suricata/Snort/Wazuh 의존 작업을 진행하지 않는다.

| VM / NIC | 관측 SwitchName | 승인 연결 대상 | 승인 Mirror |
|---|---|---|---|
| soc-attacker / nic-attack | null | soc-vsw-attack (Private) | None |
| soc-gateway / nic-mgmt | null | soc-vsw-mgmt (Internal) | None |
| soc-gateway / nic-attack | null | soc-vsw-attack (Private) | None |
| soc-gateway / nic-victim | null | soc-vsw-victim (Private) | None |
| soc-victim / nic-victim | null | soc-vsw-victim (Private) | Source |
| soc-sensor / nic-mgmt | null | soc-vsw-mgmt (Internal) | None |
| soc-sensor / nic-monitor | null | soc-vsw-victim (Private) | Destination |

스위치 유형의 소스는 [01_create_vswitches.ps1](../../infrastructure/hyper-v/01_create_vswitches.ps1)이다. 이 표는 승인 대상과 실측 차이를 설명하며 적용 결과를 뜻하지 않는다. 문서 간 미해결 충돌은 [DESIGN-ISSUE-002](../02-architecture/DESIGN-ISSUE-002-APPROVED-PROFILE-RECONCILIATION.md)에 유지한다. 다른 토폴로지·CIDR·보안 정책을 택하려면 승인 ADR이 필요하다.

소스 복구는 [EV-REPO-002](../../evidence/EV-REPO-002/baseline-manifest.json)의 ignored 사본과 파일별 diff로 수행한다. 실제 전환에는 정확한 변경 대상·원래 값·중단 영향·복구 방법·전후 시험을 따로 기록한다. 기존 사용자 변경·VM·디스크·볼륨은 삭제하지 않는다.

공식 비교 근거: [Wazuh Docker v4.14.7](https://github.com/wazuh/wazuh-docker/blob/v4.14.7/single-node/docker-compose.yml), [Dashboard v4.14.7 API 초기화](https://github.com/wazuh/wazuh-docker/blob/v4.14.7/build-docker-images/wazuh-dashboard/config/wazuh_app_config.sh). 최신 릴리스와 승인 버전 차이는 [VERSION-DRIFT-001](../09-troubleshooting/VERSION-DRIFT-001-WAZUH.md)에 기록했다. 업그레이드는 수행하지 않았다.
