# EV-HOST-030 — Sensor 배포 전 보충 사실의 읽기 전용 수집

## Phase Result

Phase: 기존 critical manifest·패키지·PSI 보충 관측. Status: **PASS — 이번 읽기 수집 범위만**.

### Completed

- 기존 reader의 정확한27경로를 변경 없이 재발견하고, 파일 본문을 내보내지 않는 stream SHA/메타데이터 관측을 구현·실행했다.
- 각 파일의4개 FD/name 관측과 ancestor FD를 전역 최종 확인까지 유지했다. 운영 auth는 기존 manifest 밖의 별도 supplement다.
- 설치 패키지 원문과 실제 메모리 PSI를 수집했다. 과거 사본·합성 결과·선언 값을 현재 관측으로 사용하지 않았다.

### Runtime Values

수집:2026-11-25T20:51:10–13Z(2026-11-26KST). 기존 manifest27행, auth 포함 streaming45,463,621B. 패키지1,725행/66,733B, SHA `3e2eff4de28ac51976952e6339c3442387df6bfc8fa839f15f868a744b3037f3`. Suricata `1:8.0.6-0ubuntu0`, Wazuh Agent `4.14.7-1`의 설치·hold 상태를 관측했다. systemd/libsystemd는 `255.4-1ubuntu8.18`이다. Snort/libDAQ 실행 버전의 새 검사는 아니다.

PSI의 실제 some/full avg10·60·300은 모두0.00이다. Windows 가용 메모리는 전후12,294,197,248/12,288,204,800B, C: 여유 공간은52,414,480,384/52,413,796,352B였다. 이는 해당 두 표본의 사실이며 지속 자원 보장이나 운영 transaction의 admission은 아니다.

### Tests

38개 로컬 SYNTHETIC fake 회귀 PASS, Root 재실행38개 PASS. 실제 고정 수집기1회와 전후 frozen359f 전체 가드 각각1회 PASS, ONLINE15/finalized/unarmed 및 동일 state SHA를 확인했다. SSH3요청의 종료와 close errors없음을 대조했다. 보호 파일 본문 반출·파일 쓰기·잠금 획득·서비스 제어는0이다.

### Evidence

[선택 사실](selected-observations.json), [파일 핀](artifact-manifest.json), private 원문 `runtime/auth-root-preflight-2026-11-26/`의 native stdout/stderr/receipt·실행 영수증·host 표본·독립 검토를 연결한다. 기존 reader `c1227917…`를 실행하거나 수정하지 않았다. critical manifest 원 bytes commitment는 `35ea432e8ee81f1ec72bedb2843d78cf99d9585c95bb764db58fa992e161760e`다.

### Issues

이 수집은 구간 관측이며 원자 snapshot·과거 baseline 동등성·복구 사본·guest 전체 자원·Gateway·Root admission·운영 배포를 인수하지 않는다. 비밀 파일의 본문을 의도적으로 반출하지 않았으므로 호스트에서 그 본문을 다시 해시하는 증거도 아니다.

### Changes

새 readonly collector·Root wrapper·로컬 회귀와 증거만 추가했다. 승인 VMware 구조·주소·버전·방화벽·운영 source·서비스·기존27경로를 유지했다.

### Git

Branch: main. Commit: 이번 작업의 stage/commit/push 없음. HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 이력).

### Gate

Gate: 이번 readonly acquisition **PASS**. 운영 auth admission 및 전체 SIEM/TUNE/E2E/Release **BLOCKED**. 기존 원장9개 최소 PASS/5개 BLOCKED는 변경하지 않았다.

### Next Phase

정상 lifecycle 관측의 실패를 보존·수정하고 실제 Root factory/core에 fresh 양 role/VALIDATION·백업·패키지·critical manifest·자원 증거를 결속한다. **IMPLEMENTATION IN PROGRESS**.
