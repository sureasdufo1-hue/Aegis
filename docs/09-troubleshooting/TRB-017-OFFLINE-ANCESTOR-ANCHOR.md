# TRB-017 — offline 실행 전 공유 부모 디렉터리의 시간값 차이

Phase: 교정된 offline 검사기의 사전 관측과 실제 실행 입장 조건.

Status: **BLOCKED — 첫 launch05는 native 실행 전 anchor 비교에서 중단됐다.** 교정 프로필의 native·mount 격리·탐지 동작은 아직 인수하지 않는다.

## 실제 관측

새 controller는 운영 소켓·PID 파일·SGH 캐시를 FD/경로/전체 해시로 관측하고 preflight와 실행 직전의 기준을 비교한다. 다음 실제 원본을 보존했다.

| 원본 | 관측 결과 | SHA-256 |
|---|---|---|
| `offline-preflight-04.json` | 10초 사전 관측 PASS. 운영 소켓·PID 파일 존재, 캐시457항목/129,153,512B, 표본 가용 메모리 최소2,335,494,144B | `1c291050605ac9fb124594a963dcac97fd683957bd39bb056803c2ae13fc0e70` |
| `offline-launch-05.json` | 새 admission 자체는 PASS. 승인된 preflight와 anchor 비교에서 BLOCKED | `9af1662e609525592df4c9f075d6ed0d340793cfca4c6c39cb9edb23a50ff159` |

원본 위치는 private `runtime/ops-validation-2026-11-24/root-20261124-01/`이다. 전체 원본의 helper와 wrapper stdout JSON도 대조했다. 해시와 preflight 결과를 native 실행 결과로 바꾸지 않는다.

두 전체 anchor를 재귀 대조한 차이는 정확히4개다. 소켓과 PID 파일의 `ancestor_metadata`에 각각 기록된 **부모 `/run`의 `mtime_ns`·`ctime_ns`**만 달랐다. 같은 부모를 두 경로에서 기록해 두 값이 각각 두 번 나타난 것이다. 대상 소켓·PID 파일·캐시의 metadata/hash·목록, 운영 서비스·설정/규칙·web guard·package anchor의 차이는 없었다.

`/run`의 두 시간값이 바뀐 실제 OS 프로세스는 추적하지 않았다. 특정 SSH/MOTD/서비스의 동작으로 단정하지 않는다. 대상 파일의 변경으로 해석하지도 않는다.

고정된 controller 소스에서 이 비교는 `stage()`와 `systemd-run`보다 앞선다. 이번 중단은 그 분기에서 발생했다. 재개 전에는 새 readonly preflight로 같은 RUN 디렉터리와 unit의 부재를 다시 확인한다. intent·이전 출력만 보고 새로운 실행을 반복하지 않는다.

## 비교 계약 교정

공유 부모 디렉터리의 시간값은 보호 대상의 내용·경로 binding과 구분한다. 다음 source revision에서 아래 범위만 교정한다.

1. FD/no-follow로 수집한 **전체 raw 관측과 한 관측창 안의 동일성 검증은 유지**한다.
2. 관측창 사이의 anchor를 만들 때, `ancestor_metadata`의 정확한 `/run` 항목에서 `mtime_ns`·`ctime_ns` 두 필드만 제외한 사본을 사용한다. 적용 정책과 제외 필드를 명시한다.
3. `/run`의 device/inode/type/uid/gid/mode/nlink/size, 다른 부모의 모든 필드, 대상 소켓·PID 파일·캐시의 시간값·해시·목록은 계속 비교한다. 다른 metadata drift를 숨기거나 모든 부모 시간값을 일괄 제거하지 않는다.
4. parent가 검토한 실제 전체 관측과 그 원본 SHA를 보존하고, 같은 projection의 canonical SHA를 fresh admission 및 terminal 비교에 사용한다.
5. 보호 대상 변경·경로 binding/권한 변경은 계속 차단한다. 기존 자원 한도·소유 unit·GO·읽기 전용 mount 검증·정리 조건은 변경하지 않는다.

이 교정은 검사기의 관측 비교 범위에 관한 것이다. VM/망·고정 버전·운영 설정·방화벽을 변경하지 않으며 [TRB-016](TRB-016-SURICATA-NATIVE-CACHE-ISOLATION.md)의 캐시 격리 조건을 대체하지 않는다.

## Phase Result

Phase: 실제 stage 전 중단 분석과 비교 계약 교정.

Status: PASS — 실제 원본의 네 차이와 중단 위치를 확인한 범위. 교정 코드·새 runtime 인수는 BLOCKED.

### Completed / Runtime Values / Tests

두 원본의 모든 anchor 필드를 대조하고 네 차이를 private `offline-prototype-01/actual-launch05-anchor-diff-01.json`에 보존했다. source 순서상 중단 위치를 확인했다. native 검사·패킷 재생·운영 변경을 수행했다는 결과는 없다.

### Evidence / Issues

상단 두 원본·고정 controller19540435…와 plan4771d63c…를 사용했다. 수정된 비교 계약과 새 source pin에 대한 독립 검토·fresh preflight, 실제 unit/kernel 속성 및 native 결과가 필요하다.

### Changes / Git / Gate / Next Phase

이 보충 문서를 추가한다. 기존 원본·명령·봉인 증거·gate 원장은 유지하고 새 stage/commit/push는 없다. 전체 E2E/Release는 BLOCKED다. 다음은 정확한 비교 교정과 새 readonly preflight이며 이후 실제 runtime 결과가 확보된 범위만 판정한다.
