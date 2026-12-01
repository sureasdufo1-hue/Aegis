# auth 승격 component 구현과 격리 파일 검사

Date: 2026-11-26 KST. Status: **BLOCKED — 실제 운영 transaction/admission 미완성**.

후속 실측은 [HOST028](../../evidence/EV-HOST-028/metadata.md)의 실제 readonly ServiceIO/SC·ABI, [HOST029](../../evidence/EV-HOST-029/metadata.md)의 소유 unit normal stop/준비 전이, [HOST030](../../evidence/EV-HOST-030/metadata.md)의 critical27·package·PSI·host 표본에 연결했다. [HOST031](../../evidence/EV-HOST-031/metadata.md)은 새 typed ServiceIO02의 실제 읽기와 STATE 두 측정값의 순수 구현 범위다. 아래 component 작성 당시 미관측 목록과 Phase Result는 그 시점의 이력이다. Root admission/core/operator와 primary Ref/시작 준비·운영 Suricata 제어·배포·복구는 별도로 남아 있다.

[준비 계획](AUTH_RULE_PROMOTION_PREPARATION_2026-11-26.md)에 따라 실제 FD 파일 I/O, service/observer, 저장 native proof loader를 구현했다. 영구 BLOCKED인 synthetic draft02를 real adapter로 실행하거나 scope label을 바꿔 우회하지 않았다. runtime admission과 실제 운영 transaction core/operator는 별도 구현 대상으로 남아 있다.

| Component | 구현·검사 | 미인수 경계 |
|---|---|---|
| FDIO01 |64KiB stream·완전한 ancestor FD·기존 lockNB·create-only 사본/journal·AUTH/STATE만 CAS/atomic/readback·불확실 쓰기 영수증;58fake |실제 운영 lock/쓰기/복구·semantic authority |
| ServiceIO01 |fixed unit/proc/exe/argv/cgroup·SC6개+kernel peer 관측·frozen359f readonly guard·정상 control1회/settled waiter;99fake |실제 SC·inactive InvocationID·stop/start·외부 Root authority |
| host proof03 |고정 verifier와 같은 전체14 작업의 저장 원문,42fake 및 실제 호스트 재판독 |최신 guest identity·원문에 없는 full body·배포 권한 |
| synthetic draft02 |프로토콜83fake;입구는 영구 BLOCKED |실제 adapter 연결 금지 |

Root는 위4모듈의 정확한 최종 source에서282개 fake 회귀를 통과했다. 앞선 [C2 수정](C2_CLAIM_BOUNDARY_EXECUTION_2026-11-26.md)의503개와는 서로 다른 범위이며 전체 프로젝트 분모로 합산하지 않는다. 현재 운영 source·서비스·방화벽은 변경하지 않았다.

[HOST026](../../evidence/EV-HOST-026/metadata.md)에서 실제 Sensor12경로와 별도 auth/state 호스트 사본을 확보했다. [HOST027](../../evidence/EV-HOST-027/metadata.md)에서는 Root의 실제 owned chroot에서 잠금 충돌·사본·원자 교체·복제 원복·중복 거부·245,760B stream을 확인했고 운영4개 원문과 전후 ONLINE15 fullguard를 대조했다. 이는 실제 파일 primitive 검사지만 입력/대상은 합성 clone이며 운영 복원으로 인수하지 않는다.

host proof03의 실제 재판독은55,854B/SHA `cf1c699a5b8bc4b92643f80129350012ee93240e87fbcbd5ea0722aeea59bea0`를 반환했다. Root가 proof298개 descriptor의 path/길이/SHA를 기존 [SURI016 seal](../../evidence/EV-SURI-016/artifact-manifest.json)의299개와 교차 확인했다. 추가1개는 기존 final audit 영수증이다. native 엔진을 다시 실행한 것이 아니다. loader01은 prepared master의 직접 핀을 검증 결과 목록에서 잘못 찾았고,02는 template8개 필드와 observed10개 필드의 전체 equality를 요구해 중단됐다. 원입력 변경이나 native 실패로 해석하지 않는다.01/02 이력을 보존하고03은 승인 template-defined subset과 complete guard SHA를 별도로 결속한다.

실제 서비스 제어 전에는 inactive 시 InvocationID가 유지되는지 확인해야 한다. 현재 엄격한 waiter는 blank/변경을 임의 정규화하지 않고 BLOCKED로 남긴다. 첫 운영 stop으로 이 의미를 추측하지 않는다. source hash나 callback의 bool·producer PASS도 Root의 raw proof/fresh guest 검증을 대신하지 않는다.

## Phase Result

Phase: 제한 승격 component 구현. Status: BLOCKED — 운영 실행 전제 대기.

### Completed

- 실제 POSIX FD와 서비스 관측/제어 primitive, 고정 저장 proof loader를 분리 구현했다.
- 독립 검토에서 broad exception의 falsePASS·SC 실패 원문 유실·stop/settled 요청 연결을 보완했다.
- 실제 센서 원문·사본, 실제 owned clone 파일 검사,282fake를 별도 인수했다.

### Runtime Values

19:13 UTC 원문 관측과19:33 UTC clone 검사 시의 ONLINE15만 [HOST026](../../evidence/EV-HOST-026/metadata.md)·[HOST027](../../evidence/EV-HOST-027/metadata.md)에 연결한다. 이후 운영 상태는 재관측한다.

### Tests

282fake PASS/0FAIL/0ERROR/0SKIP. host proof03 실제 호스트 판독 PASS. owned chroot 실제 파일 검사 PASS. native 서비스/SC·실제 stop/start·인증·연동 시험0.

### Evidence

[HOST027 manifest](../../evidence/EV-HOST-027/artifact-manifest.json)에 source·JUnit·raw transport·Root proof/교차 seal·검토를 연결했다. raw body·credentials는 공개하지 않는다.

### Issues

Root admission/core/operator, 실제 service 관측과 inactive 의미, fresh gateway guard/VALIDATION 전환·변경 직전 사본, 운영 기동/복구·새 EVE/Wazuh·GUI·ADR018·전체 gate가 남아 있다.

### Changes

private component·clone 진단과 증거/문서를 추가했다. 운영 파일·서비스·VM·망·버전 변경 없음. C2의 저장소 수정은 REPO027의 별도 범위다.

### Git

Branch: main. Commit: 없음. HEAD:3db8b8af434e824f664f72f4a31957a8afa9f00d.

### Gate

Gate: 후보 운영 승격 / SIEM / E2E / Release. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

실제 backend readonly probe→소유 격리 unit의 lifecycle 의미 확인→Root 검증기/transaction 결속→fresh 양 role guard/VALIDATION 사본→단일 auth 정상 교체·기동·정합화/복구 순서로 진행한다.
