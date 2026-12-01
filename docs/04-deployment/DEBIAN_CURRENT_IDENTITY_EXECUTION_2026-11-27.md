# Debian 수집 경로와 현재 실행 신원 확인

사용자의 CVE-2014-0160 후속 지시에 따라 등록 자산의 수집 경로·신원과 현재 OpenSSL 관측 가능 여부를 읽기 전용으로 확인했다. [이전 원천 대조](HEARTBLEED_SOURCE_IMPACT_EXECUTION_2026-11-27.md)의 패키지/시각·현재 영향 미확인은 유지한다.

## Phase Result

Phase: Debian 원천 수집 경로·현재 대상 신원·실행 OpenSSL 관측  
Status: BLOCKED

Blocker: 원천에 선언된 과거 대상과 현재 실행 endpoint의 동일성을 연결할 신원 근거가 없다. 현재 loaded OpenSSL 버전·관측 시각은 확보하지 못했다.

### Completed

- 등록 DB와 원 inventory 객체의 길이/SHA를 검증했다. asset DEBIAN-1ec96d5f / run AUTO-9abb119babac4483의 내부 데이터 결속을 대조했다.
- `first_collection → import_file1 → 같은 asset/run/target1의 관측105개 → assessment83 evidence_link → observation75 /packages/74`가 일치했다. 이는 보존된 데이터 내부의 연결이며 실제 장비 신원이나 전송 경로 인증의 증명이 아니다.
- 원 inventory의 declared target192.168.96.3·bookworm·brief-collector-2와 scope 문구 `Disposable Debian HTTPS verification`을 확인했다. 정확한 역사 endpoint/수집 명령 receipt·장비 식별자는 확인하지 못했다.
- 현재 로컬 Docker/WSL/VMware 객체 목록과 관련 이름 후보를 조회했다. 과거 IP/자산 표시명으로 현재 VM이나 컨테이너를 대신 연결하지 않았다.

### Runtime Values

| 관측 | 값 / 의미 |
|---|---|
| DB | 39,972,864B / SHA216f6469c5624839df998f661fca458fd819226e7591baa5628912448028e2f5 |
| inventory 객체 | 16,683B / SHA5769d21e07988101c54f856531d6d2a94b86407cae5222742db675dbd281206d |
| inventory 식별 필드 | collected_at/packages/release/schema/target/tool_version만 있음 |
| hostname / machine-id / container ID / VM ID | 원 inventory에 없음 |
| 원 관측 시각 | 2026-11-22T00:01:33.362219+00:00. 현재 재측정이 아님 |
| 현재 로컬 관측 | 2026-11-27 14:20–14:22 UTC / 23:20–23:22 KST의 query receipt 참조 |
| Docker | 전체48개 중 실행3개는 기존 Wazuh4.14.7. 관련 이름/이미지 후보 식별 못함 |
| WSL | docker-desktop Running / version2만 조회됨 |
| VMware | 기존 attacker/siem/gateway/victim/sensor5개 실행 관측. 승인 배치에 VM을 추가한 것이 아님 |
| Docker networks | 이름23개 중 관련 assessment/brief/verification 후보 없음. 관련 없는 network subnet은 조회하지 않음 |
| 현재 대상 신원 | NOT_IDENTIFIED_IN_OBSERVED_RUNTIME / NOT_VERIFIED |
| 현재 loaded OpenSSL 버전 / 시각 | null / null — UNAVAILABLE_IDENTITY_NOT_ESTABLISHED |

최종 대상이 삭제되었거나 IP가 재사용되었다고 결론내리지 않는다. 현재 조회한 런타임에서 등록 원천과 연결할 대상을 식별하지 못한 결과다. 실행 중인 Wazuh·기존 VM의 패키지를 Debian 자산의 값으로 대체하지 않았다.

### Collection Path Limits

원 first_collection의 payload SHA `ed2071e1db24125e0f43d76bade0dac6a8be894acb537eb80590d18b6d1c9cf6`은 원 HTTP envelope에 대한 저장 값이다. 별도로 보존한 inventory SHA와 역할이 다르다. 원 HTTP body가 해당 객체 디렉터리에 없어 독립 재검증하지 못했으며 두 해시가 일치한다고 처리하지 않았다.

현재 producer의 collector 코드는 asset/target을 호출자가 제공하는 구조다. 현재 파일을 읽었다는 사실로 역사 brief-collector-2 실행을 입증하지 않는다. 정확한 원 HTTPS endpoint·장비 신원·수집 실행 receipt는 NOT_VERIFIED로 남긴다. 이 제한 때문에 원천 provenance를 실측으로 승격하지 않았다.

### Tests / Observations

기존 제품 코드는 변경하지 않아 영향 시험270개를 재실행하지 않았다. 이번 근거는 원 DB/객체의 해시·제한된 read-only SQL 연결·실제 런타임 명령 출력이다. 원 기록과 현재 대상의 동일성이나 현재 라이브러리 관측을 PASS로 판정하지 않는다.

guest/container exec·SSH·네트워크 스캔·컨테이너/VM 시작·중지·재시작·패키지/모델 변경은0건이다. 기존 전체 collector는 별도 전송/패키지 출처 조회 경로가 있어 실행하지 않았다. 새 openssl CLI를 실행한 결과를 기존 업무 프로세스의 로드 라이브러리로 취급하지 않았다.

### Evidence

[EV-INTEL-011](../../evidence/EV-INTEL-011/metadata.md)에 제한된 수집 경로·현재 runtime 요약·보존 pin을 연결한다. 원 query 출력(다른 로컬 프로젝트 이름 포함)과 상세 원천 trace는 private `runtime/debian-live-identity-2026-11-27/`에만 둔다. 기존 FAIL·봉인 증거·원 package/version/time·검토/업무/후보 상태는 유지한다.

### Issues / Required Action

사용자에게 현재 동일 자산의 컨테이너 ID/이름 또는 SSH 주소를 요청했다. 종료된 대상이라면 종료 상태를 기록하고 현재 관측은 미확인으로 유지한다. 실행 위치가 제공되면 기존 신원 근거와 대조한 뒤 허용된 읽기 전용 조회를 이어간다. 대체 VM/새 컨테이너를 만들거나 시작해 기존 자산이라고 처리하지 않는다.

신원이 연결되는 경우에만 UTC 관측 구간·대상 identity·기존 PID의 시작 시각/변경 여부와 libssl/libcrypto 매핑을 수집한다. device/inode·파일 SHA·패키지 버전이 안정적으로 결속될 때만 로드된 객체와 패키지를 연결한다. 삭제/교체/권한 부족·PID 변경·매핑 미관찰은 해당 범위의 미확인/미관찰로 표시하며 안전·침해 판정으로 확대하지 않는다.

### Changes

이번 변경은 조사 기록·증거 메타데이터·README/계획 포인터다. 관제 제품 코드·자산 등록·원 DB·모델·VMware 구조·네트워크·고정 버전·원 판정/AI 검토/조치 승인은 변경하지 않았다. 기존 자산 카드와 AI 주석의 현재 영향 NOT_VERIFIED는 유지된다.

### Git

Branch: main  
Commit: stage/commit/push 없음; 기존 다수 변경 유지  
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: 현재 Debian 대상 신원과 loaded OpenSSL 관측  
Result: BLOCKED — 현재 endpoint와 원 자산 신원의 연결 필요. 기존 정식 gate 원장·SIEM/E2E/Release 상태는 변경하지 않았다.

### Next Phase

동일 자산의 현재 실행 위치와 신원 근거를 받은 뒤 현재 라이브러리 관측을 이어간다. 그 전에는 자산 영향과 현재 버전/시각을 미확인으로 남긴다.
