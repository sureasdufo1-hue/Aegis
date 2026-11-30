# ELK 연계 Lab 실행의 원복·최종 결과 집계 정정

**IMPLEMENTATION IN PROGRESS.** 이 기록은 기존 `harmless-head01` 실행의 잘못된 최종 PASS 집계를 정정한 사실과 후속 소스의 오프라인 회귀만 다룬다. 기존 실행·실패·원문·소스 pin은 수정하지 않았다. 해당 실행의 전체 판정은 **BLOCKED**이며, 이후 관측한 ONLINE 복구 성공은 별도 범위로 유지한다.

## 정정한 판정

| 대상 | 보존 사실과 판정 |
|---|---|
| 원 `execution-result.private.json` | 원래 `result=PASS` 바이트 그대로 보존. 정상 원복 실패를 복구 성공으로 덮은 집계 오류가 있음 |
| 정상 ONLINE 원복 | `online-proof-build.json`의 exit1, `HTTPS not fresh after both applies`; 정상 proof/finalize 경로 미완료로 **BLOCKED** |
| observed-state 복구 | 기존 recovery 경로로 gateway/sensor가 ONLINE·generation26·finalized/unarmed이고 최종 full guard를 충족한 범위만 **PASS** |
| 보존된 탐지 부분 | 정상 HEAD0·표식 HEAD1, SID9010001/rev3의 기존 EVE 선택 결과 유지. 정상 원복 실패나 전체 ELK 연결을 덮지 않음 |
| 실행 전체 재판정 | 새 `adjudication-01.private.json`에서 **BLOCKED**. 원 보고서의 PASS를 삭제·수정하지 않음 |

원복 실패 후 `recover_online()`이 성공하면서 `online_restored=true`가 됐고, 기존 실행기의 마지막 조건이 이 값을 정상 원복 성공처럼 사용했다. 복구 함수 자체는 `RECOVERY_ONLY_ORIGINAL_RUN_REMAINS_BLOCKED`를 반환했으나 최종 집계가 그 제한을 반영하지 못했다.

## 시각 조건의 실제 원인

원 assembler는 HTTPS helper의 guest `started_at_utc`를 두 apply의 guest timestamp 및 host `time.time()`과 직접 비교했다. 보존 자료에서 네 HTTPS 모두 기존 after-applies 하한을 충족했고, host에서 관측한 HTTPS 명령 시작도 두 apply의 완료 이후였다. 절차상 먼저 관측을 시작한 사례가 아니다.

| Victim ONLINE 관측 | 보존 값, UTC |
|---|---|
| host transport 시작 | 2026-11-29T23:42:03.195633+00:00 |
| host transport 완료 | 2026-11-29T23:42:03.605577+00:00 |
| guest helper 시작 | 2026-11-29T23:42:03.986118+00:00 |
| guest helper 종료 | 2026-11-29T23:42:04.262942+00:00 |
| 보존 proof-build 파일 기록 시각 | 2026-11-29T23:42:03.865767+00:00 |

guest 시작값은 보존 proof-build 파일 기록 시각보다도 미래였고, guest 종료값은 host 수신 완료보다0.657365초 뒤였다. 따라서 서로 다른 wall clock을 직접 비교한 `0 <= host_now - guest_started_at` 조건이 실패했다. 이는 정확한 시계 offset·NTP 설정을 측정했다는 주장이 아니다. `started_at`을 `ended_at`으로 바꾸거나 대기 시간을 추가해 성공을 만드는 수정은 하지 않았다.

## 후속 revision02의 최소 수정

- `assemble-ops-mode-proof-r02.py`는 완료·종료가 확인된 host transport 구간으로 **두 apply 완료 → HTTPS 시작** 순서와180초 신선도를 검사한다. host 미래 시각·역전·만료·불완전 transport는 계속 거부한다.
- guest 시작·종료 원문은 별도 메타데이터로 보존하고 같은 guest 내 관측 기간의 유효성을 검사한다. 이를 host 시각으로 치환하거나 UTC 동기화 성공으로 표시하지 않는다. 기존 source/mode/TLS·counter·controller·deadman 검사는 유지한다.
- `execute_harmless_heads_02.py`는 `normal_online_restore_succeeded`와 `recovery_attempted`를 구분한다. 정상 proof/finalize·최종 guard가 끝나야 정상 원복 성공이며, recovery 사용 또는 정상 원복 오류가 있으면 최종 결과는 **BLOCKED**다.
- 원 controller의 전환 함수는 후속 assembler 경로만 선택하도록 재사용한다. 정상 원복 실패 후 복구 성공은 접근 복구 사실로 기록하며 실패한 실행을 PASS로 승격하지 않는다.

두 후속 소스와 전용 회귀는 **ignored `runtime/` 안에만 존재한다. 공개 실행 소스 전달·표준 runner 배포·clean checkout 재현은 완료하지 않았다.** 새 디렉터리와 검토된 `driver-plan-02`·source pin이 필요하며, 원 디렉터리의 기존 attempt marker는 재실행을 계속 차단한다. 이 문서 전달이 해당 실행 허가나 배포 완료를 의미하지 않는다.

## 확인과 보존 범위

오프라인 회귀를 단1회 실행해 **10 passed, 0 failed**를 확인했다. 실제 보존 시각 조합의 판정, 순서 위반·host 미래·만료·시각 역전·미종료 거부, 복구 성공으로 전체 PASS를 만들 수 없는 조건을 검사했다. mock/fixture 회귀이며 신규 native 성공이 아니다.

기존174개 파일의 bytes/SHA를 먼저 기록하고 수정 후 대조해 불일치0을 확인했다. 원01 실행기·plan·receipt·실패와 원 assembler는 보존했다. 신규 `adjudication`·시각 분석·02 소스·회귀 결과만 별도로 추가했다. 민감 원문은 공개하지 않으며 [EV-ELK-013](../../evidence/EV-ELK-013/metadata.md)의 manifest에 경로·bytes·SHA만 기록한다.

## Phase Result

Phase: 원복 실패를 덮은 결과 집계 정정과 후속 시각 조건 수정  
Status: **BLOCKED — 원 실행 전체 및 정상 원복 재시험**

- Completed: 별도 BLOCKED 재판정, 복구 ONLINE26 한정 성공 보존, 후속02 소스와 오프라인10개 회귀.
- Runtime Values: 이 수정 작업의 신규 traffic/SSH/native·mode/VM/서비스·모델 실행은 모두0. 기존 시각과 generation26은 보존 영수증을 읽은 값이다.
- Tests: `restore-contract-tests-01.xml`·`.log`에 단1회10 PASS. 이를 실제02 실행·정상 원복 PASS로 사용하지 않는다.
- Evidence: `adjudication-01.private.json`, `timestamp-analysis-01.private.json`, 원174개 보존 hash 목록, `revision-02-manifest.private.json`과 EV-ELK-013.
- Issues: 후속02 실제 실행과 정상 ONLINE proof/finalize 재시험은 **NOT VERIFIED**. 공개 실행 소스·표준 runner 반영은 별도 미완료다.
- Changes: 승인 VMware 구조·제품/모델 버전·정식 원장10 PASS/4 BLOCKED 변경0. source admission·침해 판정·AI 검토·조치 승인 변경0.
- Git: 이 공개 문서·metadata·manifest만 작성했으며 stage/commit하지 않았다. ignored02 소스를 Git 전달했다고 주장하지 않는다.
- Gate: 기존 실패 보존. 복구 한정 PASS와 오프라인 회귀를 정식 게이트 또는 전체 E2E 승격에 사용하지 않는다.
- Next Phase: 표준 runner 담당의 정상 원복/결과 집계 경로 반영 후 필요한 한정 확인. 이 문서는 신규 트래픽이나 기존 원문 저장·재조회 인수를 수행하지 않는다.
