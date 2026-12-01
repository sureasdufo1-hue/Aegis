# 출처·게이트·PCAP 검증 계약

작성일: 2026-11-23. AGENTS.md의 아키텍처·단계·PASS 요건은 유지한다.

현재 플랫폼 계약 수정: 2026-11-24. [AGENTS.md](../../AGENTS.md)의 예외와 승인 [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)에 따라 현재 release registry는 기존 **VMware Workstation Pro** Lab을 명시한다. 역사 Hyper-V 구현과 사본은 보존하며 현재 플랫폼으로 자동 승계하지 않는다.

## 출처와 API

- `data_provenance`: `SYNTHETIC / RUNTIME / UNKNOWN`. 출처 없는 과거 로그는 UNKNOWN이다. 엔진 JSON 모양·파일명만으로 RUNTIME을 추정하지 않는다.
- RUNTIME 표기는 수집자의 선언이며 현재 VM/서비스 상태나 게이트 PASS의 증명이 아니다.
- 시뮬레이터는 `logs/synthetic/suricata/eve.json`, `logs/synthetic/snort/alert_json.txt`에만 기록한다. 기존 `live_inject` 인자는 호환성 이름으로 유지되며 실제 네트워크 공격을 뜻하지 않는다. false면 이벤트도 기록하지 않는다.
- `/api/alerts`, `/api/events`, `/api/stats`, `/api/incidents`는 합성 이벤트를 기본 제외한다. 명시적인 `?include_synthetic=true`로만 합성 데이터가 포함된다. 합성/실측/UNKNOWN은 서로 다른 상관분석 세션을 사용한다.
- 과거 live 로그에 이미 섞인 합성 이벤트는 알려진 마커로 제외한다. 마커가 사라진 자료를 실측으로 복구·추정하지 않는다. 원본 보존 후 별도 수집 이력을 확인해야 한다.
- 센서/인터페이스/CPU/EPS/패킷·차단 수치가 관측되지 않으면 `NOT VERIFIED` 또는 null이다. 설계값은 expected_* 인벤토리다. `/health`는 앱 liveness만 의미한다.
- 현재 시나리오 보고서·내장 CTI 예시는 SYNTHETIC이며 실제 사건·외부 서비스 조회·방화벽 집행 증거가 아니다. 격리 기록은 DRY_RUN이다.

## 게이트 검토

```powershell
.\.venv\Scripts\python.exe -B scripts/verify_master_release_gate.py --registry evidence/runtime-gates.json
```

기본 registry가 없으면 BLOCKED(exit 2), 변조/명시적 실패/잘못된 값은 FAIL(exit 1), 계약을 충족한 증거 검토는 PASS(exit 0)다. 자동 데모 실행이나 증거 자동생성은 하지 않는다.

Registry 필수 구조:

```json
{
  "schema_version": 1,
  "profile": {
    "hypervisor": "VMware Workstation Pro",
    "platform_decision": "ADR-013",
    "sensor_mode": "passive",
    "monitor_has_l3": false,
    "attacker_ip": "10.77.20.20",
    "victim_ip": "10.77.30.20"
  },
  "gates": {
    "GATE-HOST-01": {"status": "BLOCKED", "reason": "실제 실행 기록 수집 전"}
  }
}
```

`hypervisor="VMware Workstation Pro"`와 `platform_decision="ADR-013"`를 정확히 요구한다. 일반 `VMware` 별칭·vSphere·역사 `Hyper-V`·미승인 플랫폼·누락/다른 ADR은 현재 프로파일에 대한 SOURCE-OF-TRUTH CONFLICT로 BLOCKED다. passive·monitor 무L3·고정 주소와 각 필드의 JSON type 검사도 그대로 적용한다. 이 프로파일 선언 자체는 패킷 전달이나 어떤 gate의 실행 증거도 아니며, 예시처럼 실제 gate 기록이 없으면 BLOCKED다. 이 문서의 예시를 실제 runtime registry로 생성·채택하지 않는다.

각 PASS gate는 `scope="runtime"`, `provenance="runtime"`, 시간대가 있는 실제 `observed_at`, `test_id`, `command`, `expected`, `actual`, `artifacts`를 요구한다. artifact는 저장소 내부 `path`, `sha256`, `kind`를 갖는다. 허용 kind는 `command_output/json_event/pcap/screenshot/test_output/dashboard_result`다. 문서·빈 파일·합성 이벤트·누락된 선행 게이트로는 runtime PASS를 만들지 않는다.

**이 도구는 제출된 실행 선언과 참조 파일의 무결성을 오프라인으로 검토한다. 실제 명령 실행·관측 경위나 같은 사건의 전 경로 일치를 독립 인증하지 않는다.** 수집자는 동일 패킷/flow/event가 tcpdump→IDS→EVE→Agent→Manager→Indexer→Dashboard까지 연결되는 원문을 보존·대조해야 한다. 형식 검사를 통과하도록 임의 기록을 만드는 것은 유효한 증거가 아니다.

정적 preflight와 룰 정책 검사는 실행 환경·엔진 문법/탐지를 검증하지 않는다. 합성 E2E 데모는 simulation_status만 PASS일 수 있고 runtime E2E는 BLOCKED다. Python 튜닝 모사 성공도 실제 GATE-TUNE-01을 승격시키지 않는다.

아래 Hyper-V 명령과 계약은 **ADR-013 이전 구현을 보존한 역사 검증 범위**다. 현재 VMware Lab의 배포·기동·미러링 절차로 실행하지 않으며, 이 경로의 성공을 현재 release 프로파일에 자동 반영하지 않는다.

보존된 Hyper-V 준비·토폴로지 검사는 조회 성공과 실제 구성 일치, 전체 준비/가시성 gate를 구분한다. 권한/provider 오류는 BLOCKED이며 관측한 구성 누락·불일치와 혼동하지 않는다. 자원·ISO 파일 존재는 관측값이고, 임의의 고정 여유 용량이나 ISO 유무만으로 기존 게스트 OS 설치·부팅·운영 준비를 판정하지 않는다. 전체 readiness와 monitor 무L3·같은 흐름 tcpdump는 별도 실측이 필요하다.

보존된 `deploy_all.ps1`도 Phase 2/3의 단일 `ConfigurationResult`를 확인하고 Phase 4~6 수동 검증 경계에서 전체 BLOCKED로 끝난다. 미러링·호스트 경로·VM 부팅을 자동 실행하지 않으며 `-StartVMs`도 해당 경계를 우회하지 못한다. 기존 VM 개수만으로 하드웨어·NIC·설치 OS·부팅을 PASS로 판정하지 않는다.

| 검토 명령 | 검증 범위 | 변경 |
|---|---|---|
| `01_create_vswitches.ps1 -Preview` / `-WhatIf` | 실제 switch·host IPv4 선행 조건 읽기 | 없음 |
| `04_configure_host_route.ps1 -Preview` / `-WhatIf` | 실제 관리 인터페이스·주소·next hop·경로 읽기 | 없음 |
| `02_configure_port_mirroring.ps1 -WhatIf` | 정확한 victim/monitor/관리 NIC와 switch·mode 읽기 | 없음; Phase 4~6 증거는 별도 수동 전제 |
| `03_provision_vms.ps1 -Preview` / `-WhatIf` | provider·파일 I/O 없는 설계값만 표시 | 없음; 현재 구성 조회가 아님 |
| `deploy_all.ps1 -DryRun` / `-WhatIf` | provider I/O 없는 설계 계획만 표시 | 없음; 실행·선행 gate 증거가 아님 |

적용 경로에서도 기존 IPv4/route/switch·VM·Saved 상태·ID를 자동 삭제·교체·재개하지 않는다. 충돌과 관측된 불일치는 FAIL, 조회·필수 metadata·적용 후 확인 불가는 BLOCKED다. 새 객체 생성 후에만 자동 주소가 나타나는 경우에도 보존하고 중단하며, 부분 적용은 새로 만든 대상 목록으로 남기고 광범위 rollback을 호출하지 않는다. 03의 MAC export는 명시한 새 runtime CSV에만 가능하며 기존 docs CSV를 덮어쓰지 않는다. 02의 host 구성 PASS는 방화벽 선행·게스트 무L3·같은 흐름 수신의 자동 인증이 아니다. 모의 cmdlet/AST 회귀는 실제 Hyper-V 적용 시험과 구분한다.

정규 탐지 룰의 동일 엔진 SID가 같은 파일 또는 다른 파일에서 중복되면 ERROR로 차단한다. Suricata/Snort의 검사는 엔진별로 분리하며 파일명·rev 차이로 중복을 허용하지 않는다. `--include-legacy`는 추가 역사 소스까지 검사하는 명시 옵션이며 기본 정규 소스를 대체하지 않는다. 이 정책 검사 통과는 실제 `suricata -T` / `snort -T`나 탐지 시험 통과가 아니다.

## PCAP

- 원본 manifest SHA-256과 실제 바이트·파일 형식을 대조한다. 누락/변조/손상은 verified=false로 표시하고 inspect/download/carve는 HTTP 409로 거부한다.
- 최종 게이트도 magic 4바이트만으로 PCAP을 통과시키지 않는다. 지원하는 classic Ethernet PCAP2.4의 전역 헤더와 **전체** 레코드 길이·시각을 검사한다. 잘린 헤더/페이로드·잘못된 길이/시각은 FAIL이며, 헤더만 있거나 캡처된 패킷 바이트가 전혀 없으면 BLOCKED다. PCAPNG·미지원 버전/link type은 구조를 검증했다고 주장하지 않고 BLOCKED로 둔다.
- 게이트의 PCAP 구조 검토는 기존 카빙 검사와 같은16MiB 범위다. 읽기 전 파일 길이와 실제 읽기 길이를 확인하고 읽기 자체도 상한+1바이트로 제한한다. 더 큰 파일은 BLOCKED이며, 해시만 맞는다는 이유로 구조를 검증했다고 판정하지 않는다.
- 알려진 합성 PCAP은 manifest 해시 대소문자나 서로 충돌하는 출처 필드로 실측 gate를 우회할 수 없다. 어느 출처 필드든 SYNTHETIC이면 해당 해시의 실측 사용을 차단한다. 구조/해시 통과 자체는 캡처 경위·동일 흐름·탐지 성공의 인증이 아니다.
- PCAP API도 출처 필드 중 하나라도 SYNTHETIC이면 원본·카빙 결과에 SYNTHETIC을 유지한다. 관측된 출처 선언이 모두 RUNTIME일 때만 해당 선언을 보존하며, RUNTIME과 UNKNOWN/잘못된 값이 충돌하면 UNKNOWN이다. 파일명을 바꾸거나 선호 필드 하나로 출처를 승격시키지 않는다.
- `/api/pcap/carve`는 `src_ip`, `dest_ip`/`dst_ip`, `src_port`, `dest_port`/`dst_port`/`port`, `protocol`/`proto`, `filename`을 받는다. 제공한 모든 패킷 필터는 AND다. `bidirectional=true`일 때만 반전 흐름도 포함한다. API와 엔진에서 별칭 충돌은 기존 HTTP 400/ValueError로 거부한다.
- 미지원 query 키는 원본 PCAP을 읽기 전에 엔진 ValueError와 API request validation으로 거부한다. API extra 필드는 HTTP 422 대상이다. `start_time`/`end_time` 등의 시간구간 카빙 기능은 구현하지 않았으며, 이를 무시해 전체 파일 열람을 성공으로 반환하지 않는다. 원본 packet record의 timestamp 바이트 보존은 시간 필터 지원과 별개다.
- API의 port/protocol/SID는 정수 또는 문자열 타입을 그대로 유지하고 boolean·실수의 정수 변환을 허용하지 않는다. `bidirectional`은 실제 JSON boolean만 허용한다. 범위·주소·문자열 숫자·protocol 유효성은 기존 엔진 검사를 따른다.
- 무일치는 `status="no_match"`, frames=[], download_url=null이다. 다른 샘플로 자동 대체하지 않는다.
- 시나리오만 지정한 원본 열람은 operation=scenario_inspection이며 실제 세션 필터와 구분한다.
- 파생 PCAP은 실제 일치 프레임의 원본 바이트·시각을 보존하고 원본/파생 해시·출처를 제공한다. 해시 일치는 실제 Lab에서 캡처됐다는 뜻이 아니다.
- 지원 범위는 classic Ethernet PCAP, 원본 16MiB다. 파생 다운로드는 프로세스 메모리 최대 32개/총32MiB이며 재시작·회수 후 404가 될 수 있다. PCAPNG/대용량 확대는 별도 작업이다.

## 롤백과 제한

기존 미커밋 app/template 변경은 보존했다. 수정은 파일별 diff로 검토·되돌릴 수 있으며 runtime 로그·VM·서비스·방화벽은 변경하지 않는다. 이전 오염된 로그나 역사 증거는 자동 삭제·덮어쓰기하지 않는다. 코드 롤백은 과거의 증거 없는 PASS를 유효하게 만들지 않는다.
# 2026-11-24 설치 미디어 검증 보완 — 보존된 Hyper-V 경로

`03_provision_vms.ps1`은 없는 VM에 실제로 연결할 존재 ISO만 생성 작업 전에 SHA-256으로 검사한다. 공식 Ubuntu Server 22.04.5 및 Kali 2026.2 installer 고정 해시와 불일치하면 FAIL, 조회 오류나 hash/algorithm/path 메타데이터 누락은 BLOCKED다. 어느 경우도 새 VM·디렉터리를 먼저 생성하지 않는다. 모든 VM이 이미 존재하면 미사용 미디어를 읽지 않으며 Preview/WhatIf도 미디어를 읽지 않는다. 미디어가 없을 때의 hardware-only 구성 검사는 OS 설치·부팅 검증과 구분한다.

실제 기존 Ubuntu 오표기와 교정 확보는 [EV-HOST-013](../../evidence/EV-HOST-013/metadata.md), 이 변경 후 소스 검증은 [EV-REPO-006](../../evidence/EV-REPO-006/metadata.md)에 기록한다. 이전 EV-REPO-005의 201개 결과는 그 원장의 SHA 스냅샷 범위이며 현재 소스 전체 검증 결과로 재사용하지 않는다.

