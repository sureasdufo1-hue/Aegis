# 원 EVE·PCAP·Wazuh 문서 결합 실행

Date: 2026-11-25, Asia/Seoul. [이전 현재 조회](WAZUH_LIVE_METADATA_EXECUTION_2026-11-25.md)의 다음 단계로 외부 pin을 받은 원문·패킷·문서 결합을 구현하고 실제 보존 사건에 적용했다. **보존 사건 결합은 PASS, 새 현재 사건 캡처는 Sensor 보호 조건 때문에 BLOCKED**다. 두 결과를 분리한다.

## 구현과 한정 실측

`dashboard/source_admission.py`의 `build_source_admission`은 명시적인 local root·외부 manifest pin·검토한 실제 source·Wazuh projected row hash를 요구한다. manifest 자체의 RUNTIME 주장이나 self hash를 출처 인증으로 인정하지 않는다. 새 서비스·DB·endpoint·의존성을 추가하지 않았다.

- stable FD/길이/SHA·경로/reparse 거부로 manifest와 정확한 EVE 한 record, Sensor/Victim PCAP을 읽는다. EVE의 LF 등 framing까지 digest에 포함한다.
- classic Ethernet/IPv4/TCP만 지원한다. 전체 PCAP EOF·record 길이·checksum·truncation/fragment·정밀도 손실을 검사하고 지원하지 않는 자료를 거부한다.
- EVE 첨부 packet이 양 PCAP에 유일하게 존재하고 Sensor timestamp와 정확히 같아야 한다. Victim 시각은 별도 보존하며 시계 동기화나 host 간 지연을 추정하지 않는다.
- 실제 원문과 Wazuh 좌표·SID/rev·서명·정확한 uint64 flow·source timestamp를 결합한다. binary float로 정수 flow를 비교하지 않는다.
- ONLINE 수신 ±600초와 OFFLINE_REPLAY를 명시적으로 분리한다. 원문/packet/payload/path를 제외한 detail과 EventCommitment만 반환하며 사례 등록·UI 연결을 자동 수행하지 않는다.

[기존 EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)의 독립적으로 검토된 manifest pin을 확인한 뒤, 기존 최소권한 reader로 같은 역사 문서를 현재 다시 조회했다. 완결된5초 검색 구간의2개 metadata 중 정확한 index/document ID 한 건만 선택했다. 이는 **옛 source의 새 조회**이며 새 이벤트 생성·온라인 수집 관측이 아니다.

| 실측 | 실제 결과 |
|---|---|
| EVE | 1,301B, LF 포함 SHA `3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc` |
| Sensor PCAP | 1,203B/10records, 원 manifest SHA 동일, packet8 |
| Victim PCAP | 600B/5records, 원 manifest SHA 동일, packet4 |
| 첨부 packet | 66B ACK, flags16/payload0, 양 capture에 유일하게 일치 |
| Sensor 시각 | `2026-11-24T23:20:13.448538Z`, EVE와 정확히 일치 |
| Victim 시각 | `2026-11-24T23:20:13.619375Z`, 별도 관측값 |
| 가시성 | Victim 요청 방향5frames 전부 Sensor에 같은 bytes로 존재 |
| Wazuh | `wazuh-alerts-4.x-2026.11.24` / `UmLcD6IBdv-_rbnYJSdL`, Manager `1795562413.2404187` |
| Native identity | flow `1632104176930560`, SID9010001 rev3 |
| context | `OFFLINE_REPLAY`, source_received_at은 이번 로컬 artifact 수신 관측, 현재 승격0 |

원 packet을 전체 HEAD 요청으로 부르지 않는다. 이번 builder가 HTTP stream 전체를 새로 검증했다고 주장하지 않으며 해당 요청 내용은 기존 EV-E2E-005 범위다. 원 EVE retained artifact의 무결성과 같은 사건 결합만 [EV-ANALYSIS-004](../../evidence/EV-ANALYSIS-004/metadata.md)의 PASS다. Manager full_log UTF-8의 역사 **FAIL**, 실제 ECS `event.original` 저장·재조회 **BLOCKED**는 유지한다. source hash 보존으로 저장 요구를 면제하지 않는다.

## 최신 상태와 새 캡처의 중단

기존 pinned SSH key와 제공된 자격을 메모리에서만 사용해 Gateway/Sensor를 읽기 전용으로 관측했다. Source runtime 폴더는 protected DACL/3개 ACE다. 기존 문서2개의 dirty preimage도 보존했다. SSH/sudo 자체의 audit 기록과 읽기의 atime 가능성은 설정 변경0과 구분한다.

Gateway guard는 ONLINE generation13/finalized/unarmed·6checks true·PASS다. Sensor는 같은 모드·정책 의미·망 주소를 유지하지만 보호된 기록과 **두 서비스의4개 필드**가 달라 guard가 BLOCKED다.

| Sensor 필드 | 기록 | 실제 |
|---|---|---|
| Suricata MainPID | 25207 | 48708 |
| Suricata start monotonic | 30304822135 | 56080935307 |
| systemd-networkd MainPID | 825 | 39564 |
| systemd-networkd start monotonic | 13227266 | 55919616902 |

두 서비스의 재시작 원인·현재 실행 파일/설정 lineage는 NOT VERIFIED다. 상태가 active라는 이유로 안전한 변동이라고 단정하거나 guard expected 값을 덮어쓰지 않았다. `recorded_network_equal=false`, 나머지5checks true라는 관측을 [EV-HOST-022](../../evidence/EV-HOST-022/metadata.md)·[TRB-020](../09-troubleshooting/TRB-020-SENSOR-SERVICE-IDENTITY-DRIFT.md)에 남겼다. 승인된 fresh-capture 절차가 요구하는 current guard/VALIDATION 조건을 충족하지 않아 새 HEAD·캡처·모드 전환은 실행하지 않았다.

## 검증과 보존

구현 묶음 후 전용62개와 기존224개를 합친 최종 cohort는 **286 passed /0 failures/0 errors/0 skipped**, console10.23초·JUnit10.132초다. 기존 Starlette/httpx warning1건을 보존했다. 전용57개/62개 결과를 중복 합산하지 않는다. 로컬 fixture는 합성 시험이며 실제 source 증거는 별도다. source와 실제 결합의 독립 읽기 검토도 수행했다. Ruff는 venv 모듈 부재로 미실행이며 설치하거나 검증 완료로 표시하지 않는다.

SSH 첫 venv 실행은 Paramiko 부재로 인증 전에 중단됐고 기존 system Python의 설치본으로 전환했다. 최초 전체 guard 응답 수집은 완결된 인수 결과를 만들지 못해 BLOCKED 이력으로 보존했다. 이후 원래 pinned helper의 선택 응답만 수집하여 실제 guard와4개 차이를 확인했다. 최초 실패만으로 환경 원인이나 PASS를 추정하지 않는다. 비밀·원문 전체는 stdout/공개 evidence에 복사하지 않았다.

## Phase Result

Phase: 원문·paired PCAP·Wazuh metadata 결합 구현과 실제 보존 사건 인수

Status: BLOCKED — 새 현재 사건 경로. 구현/로컬 회귀·보존 사건 결합은 아래 한정 PASS.

### Completed

- strict source builder와 합성 음성/양성 회귀를 추가했다.
- 실제 원 EVE/두 PCAP/현재 재조회한 정확한 Wazuh 문서를 결합했다.
- 최신 Gateway/Sensor 상태와 새 캡처의 차단 원인을 필드 수준으로 보존했다.

### Runtime Values

- Sensor monitor ens38 무L3, MGMT10.77.10.20, 현재 Suricata PID48708을 관측했다.
- Gateway/Sensor ONLINE generation13/finalized/unarmed. Gateway guard PASS, Sensor guard BLOCKED.
- VMware·주소·고정 버전·방화벽·서비스 변경0. 이번에 승인 엔진 버전을 다시 실측했다고 주장하지 않는다.

### Tests

- [EV-REPO-021](../../evidence/EV-REPO-021/metadata.md): 로컬286개. [EV-ANALYSIS-004](../../evidence/EV-ANALYSIS-004/metadata.md): 실제 역사 source 결합.
- [EV-HOST-022](../../evidence/EV-HOST-022/metadata.md): 읽기 전용 current guard/4fields 확인. 새 트래픽0.

### Evidence

- private runtime/source-admission-2026-11-25의 원본 receipt·신규 manifest·문서 preimage와 공개 선별3bundle·해시.

### Issues

- 두 서비스의 변경 원인·독립 runtime identity 확인과 current guard 복구 전 fresh capture BLOCKED.
- Manager UTF-8 FAIL/실제 ECS 원문 저장·현재 조사·전체 SIEM/E2E/Release BLOCKED.

### Changes

- 새 source builder/전용 시험·실측 결합 산출물·문서만 추가했다. 기존 UI/reader/RBAC/수집/VM/망/서비스·정식 원장은 그대로다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: retained source join PASS; fresh source/capture BLOCKED.  
Result: BLOCKED — 전체 SIEM/E2E/Release. 정식 역사 원장9 PASS/5 BLOCKED 변경 없음.

### Next Phase

먼저 두 서비스의 journal·현재 실행 파일·설정/룰 identity와 기동 경위를 독립 확인한다. 그 뒤 복구 사본·명시적인 변경 범위·전후 guard를 갖춘 측정 기록 정합화를 검토한다. 원인 확인 없이 PID를 무시하거나 옛 기록을 덮어쓰지 않는다. current guard를 통과한 후에만 승인 VALIDATION/쌍방 capture READY/무해 HEAD/EVE/같은 Wazuh 문서 순서로 진행한다.
