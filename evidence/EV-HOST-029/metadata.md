# EV-HOST-029 — 소유한 무해 unit의 정상 lifecycle 관측

## Phase Result

Phase: systemd 정상 시작·종료 의미의 제한 관측. Status: **PASS — owned sleep unit06만**.

### Completed

- 기존 시험용 unit02의 정확한 파일 원본과 이전 실패의 종료 사실을 확인한 뒤 같은 파일을 재사용했다. 새 파일 생성·reset-failed·global daemon-reload·운영 Suricata 제어는0이다.
- 시작→정상 stop을2회 수행하고, 두 cycle 사이에 같은 D-Bus 연결의 RefUnit을 유지했다. 각 요청은 단계당1회이며 불확실한 제어의 재전송은 없다.
- 준비 중 표본까지 원문으로 보존하도록 수정했다. 동일 PID/start_ticks·unit InvocationID/시작 시각 안에서만5초/최대20표본/128KiB의 읽기 재관측을 허용한다. argv·4UID·실행 파일 inode·소유 cgroup의 최종 기준은 유지한다.

### Runtime Values

실행:2026-11-25T20:57:45.339337–20:57:59.651135Z(2026-11-26KST). 고정 unit은 `soc-auth-lifecycle-probe-20261126-02.service`,424B/SHA `c84f4b98aec32059a507ba1926b4f003c4b4798521169cd237b706bf5bbb5652`다. sleep60·Restart=no·RuntimeMax45s·제한된 sandbox로만 실행했다.

| Cycle | 실행 PID | InvocationID | 시작/종료 단조시각(µs) | 정상 stop 뒤 |
|---|---:|---|---|---|
|1|72682|5cea0043fa7e451090cd98e02abc23d5|109058775266 / 109058982496|inactive/dead, MainPID0, Job없음, Resultsuccess, old process gone/cgroup GONE|
|2|72698|a74cf09ebc4c45f98b25a31bbba9eb2b|109059143240 / 109059343894|동일 종료 조건|

Ref를 유지한 이번 두 inactive 관측에서는 InvocationID·ExecMainPID·시작 시각 기록이 유지됐다. sleep의 종료는 Code2/Status15(SIGTERM)다. 이를 Suricata의 종료 인수 조건 Code1/Status0이나 Ref 없는 모든 unit의 동작으로 확대하지 않는다.

이번6개 process 표본 중 준비 중2개는 `(sleep)` argv·systemd-executor inode였고, 동일 epoch의 다음 표본에서 정확한 sleep argv/실행 inode를 확인했다. 준비 중 표본을 성공으로 숨기지 않았다. actual05에는 그 원문이 없으므로 **05의 세부 실패 원인은 NOT VERIFIED**로 유지한다.

### Tests

Source06의119개 SYNTHETIC fake 회귀와 Ruff PASS, Root 재실행119개 PASS. 실제06의39명령/78stdout·stderr,15개 CLI/typed ExecStop 관측,6개 process 표본/13,330B 원문을 보존했다. 정상 control4개(start/stop각2), 같은 연결의 RefUnit/UnrefUnit각1 및 close를 확인했다. 파일 재사용·전후 ONLINE15/finalized/unarmed fullguard·SSH 종료를 별도로 확인했다.

운영 Suricata의 typed ExecStart/ExecStop도 별도 읽기2회로 확보했다. path·인수 배열·ignore_errors와 runtime 숫자 필드를 그대로 보존한다. CLI는 argv를 공백으로 합치므로 실제 인수 배열의 동등성 판단을 대신하지 않는다. 새 typed policy helper/ServiceIO02의 운영 인수는 별도다.

### Evidence

[선택 관측](selected-observations.json), [artifact 핀](artifact-manifest.json), private `runtime/auth-lifecycle-observation-2026-11-26/`의 각 시도·terminal 조회·독립 감사 및 `runtime/auth-service-probe-2026-11-26/primary-typed-*`의 readonly 원문을 연결한다.

### Issues

01은 넓은 목록 조회의 출력 상한,02는 help 형식 검사,03/04는 CLI가 빈 ExecStop 배열을 생략하는 문제로 제어 전 중단됐다.03/04가 만든 소유 파일은 보존했다.05는 준비 확인 실패 후 소유 unit의 timeout 종료를 별도 readonly 조회로 확인했다. 이전 시도의 BLOCKED를06의 PASS로 바꾸지 않는다.

종료 시 `previous_process_gone/cgroup GONE`은 고정 코드가 실제 커널 조회로 검사한 predicate다. 해당 마지막 ENOENT 자체를 별도 raw로 내보내지는 않았으므로, 그 응답의 독립 재조회 증거로 확대하지 않는다.05 이후의 별도 terminal readonly 조회는 원 ENOENT를 보존한 다른 관측이다.

이는 Suricata의 기동 시간·UID 전환·SC 준비·재시작 정책·운영 stop/start·auth 배포·복구 시험이 아니다. 운영용 typed policy와 실제 Root admission/core/operator, fresh 양 role VALIDATION 사본·제한 배포·원 EVE/Wazuh는 남아 있다.

### Changes

관측용 소유 unit02만 정상 제어했다. 승인 VMware 구조·주소·IDS/SIEM·고정 버전·운영 Suricata source/서비스·방화벽·원장을 유지했다. 기본 CLI/import 및 runtime admission은 BLOCKED다.

### Git

Branch:main. 이번 작업의 stage/commit/push 없음. HEAD:`3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 이력).

### Gate

Gate: owned unit06 관측 **PASS**. 운영 auth admission/배포 및 전체 SIEM/TUNE/E2E/Release **BLOCKED**. 기존 원장9개 최소 PASS/5개 BLOCKED는 변경하지 않았다.

### Next Phase

typed command policy를 새 ServiceIO02에 결속해 읽기 전용으로 확인하고, 실제 Root factory/core/operator를 구현한다. 운영 제어 전 fresh 양 role/자원/사본·VALIDATION finalize를 충족한다. **IMPLEMENTATION IN PROGRESS**.
