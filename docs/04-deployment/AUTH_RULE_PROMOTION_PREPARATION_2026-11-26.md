# auth volume 규칙의 제한 승격·복구 준비

Date: 2026-11-26 KST. Status: **BLOCKED — 실제 Root transaction·Ref/시작 준비·최신 배포 사본 전**.

최신 source 변경: [REPO028](../../evidence/EV-REPO-028/metadata.md)·[실행 기록](AUTH_CANONICAL_SOURCE_EXECUTION_2026-11-26.md)에서 저장소 auth를 검증 후보와 동일한1161B/`4d98…`로 반영했다. 아래1278B/`9c537…`는 전환 전 저장소 원문 사본이다. 운영374B는HOST031의 마지막 실측이며 이번에는 배포하지 않았다. [HOST031](../../evidence/EV-HOST-031/metadata.md)의 ServiceIO02 읽기·STATE 두 값 순수 구현 이후에도 실제 Root admission/core/operator·Ref/시작 준비·배포/복구는 남아 있다.

최신 진행: [HOST026](../../evidence/EV-HOST-026/metadata.md)에서 Sensor의 ONLINE15 원문12경로·운영 auth/state 사본2개·별도 저장소 사본을 확보했다. 이는 이후 VALIDATION 변경 직전 사본을 대신하지 않는다. synthetic draft02는83fake 회귀를 거쳤지만 입구는 영구 BLOCKED다. 실제 FD/서비스 component와 Root native raw-proof loader는 별도로 구현·검토하며, 이를 draft의 scope label로 우회 연결하지 않는다. 전체14의 저장 원문 proof와 원seal298개 descriptor 교차 대조는 배포 권한이나 최신 guest identity가 아니다. Root admission·실제 제한 transaction·운영 기동/복구는 여전히 BLOCKED다.

[Component 실행 기록](AUTH_RULE_PROMOTION_COMPONENT_EXECUTION_2026-11-26.md)·[HOST027](../../evidence/EV-HOST-027/metadata.md)에서 실제 FDIO/ServiceIO/host proof 모듈과282fake, 소유 chroot의 실제 파일 교체·복제 원복을 확인했다. 실제 서비스/SC·inactive InvocationID와 Root factory/core/operator는 미인수다. 다음 운영 stop 전에 이 의미와 fresh 양 role/VALIDATION 사본을 먼저 확인한다.

[SURI016](../../evidence/EV-SURI-016/metadata.md)에서 전체14 native 작업과 고정12조건은 인수했다. 미정2행동은BLOCKED다. 초기67fake 검토와 역사374B 사본만 있던 상태 이후 위 작업을 진행했다. 실제 component의 검사는 별도이며, synthetic draft 입구를 운영 권한으로 바꾸지 않는다. 호스트의 최신 원문 사본도 실제 운영 복구시험은 아니므로 아래 전제와 Root transaction을 충족하기 전 배포하지 않는다.

승인 VMware·주소·passive sensor·Suricata8.0.6/Snort3.12.2.0/DAQ3.0.27/Wazuh4.14.7을 유지한다. 이 문서는 [전체 규칙 검사](FULL_AUTH_CASE_EXECUTION_PLAN_2026-11-26.md) 이후의 실행 범위다. 계획 작성·후보 존재·private 입력 동등성만으로 배포를 인수하지 않는다. 실제 실패 로그인은 별도 안전 조건이 입증되기 전 보내지 않는다.

| 대상 | 보존한 전환 전 원문 | 후보/현재 결정 |
|---|---|---|
| 저장소 auth source |1,278B, `9c537ea1d938ba6caa30236d632caa42642e1b8fc1362dfd84bc842d74086b3f` |현재 canonical1,161B, `4d98f57c88609aa1581225212e858b78786ce9b85fe4ecd5aa276b3a3b588469` (REPO028) |
| 운영 `/etc/suricata/rules/9020-auth-validation.rules` |374B, `43a38deec5478167e03032b9d874104f428f30b2bbc9aa4730649ead20d2166a`;9020001r2 하나 | 같은 후보의9020001r3/9020010r3 |
| 운영 YAML |11,458B, `c5ec320c6f2a5a7fb4b55e192afa370e3a098642b373ee6a6cd8d36d1b443bad`, 기존5경로 | 변경 없음 |
| 로드 수 |52,601 | 후보52,602를 실제 SC/native 원문으로 확인 |

전환 전 source1278B·현재 canonical1161B·runtime374B는 서로 다른 자료다. 운영 복구에는374B 원문만 사용한다. 최근 관측 PID48708·start_ticks5608092·ONLINE15는 이력이며 배포 직전 다시 관측한다. 두 role의 generation도 각각 실제 상태에서 계산한다.

1. **전체 실행 인수:** 같은 실행의42명령·84스트림·28로드 카운터·14PCAP/EVE·643프레임과 source/support/운영 가드·unit 정리·SSH 종료를 결속한다. 재전송2개의 미정 행동 판정은 BLOCKED로 유지한다. 이전 실행의 성공을 합산하지 않는다. 모든 소유 offline unit이 종료·수집·정리되기 전 운영 stop은 금지한다.
2. **최신 원문/복구 사본:** host/guest 자원·source7/support2·unit/lock·현재 PID/시작시각·양 role 상태와 전체 가드를 확인한다. 저장소1278B, 운영374B, state의 정확한 원문/메타데이터를 별도 create-only 사본으로 보존한다. YAML을 포함한 나머지source6와 지원2의 보존 commitment 및 후보1161B를 고정한다.
3. **VALIDATION을 먼저 finalize:** frozen359f controller의 정상 apply→외부 proof→finalize를 양 role에 수행한다. `armed=false`를 확인한 뒤 긴 lifecycle 작업을 한다. ONLINE에서 같은 ONLINE mode를 재적용하거나600초 rollback timer를 켠 상태로 lifecycle을 길게 수행하지 않는다. 현재15가 유지된 경우 다음 세대는16/17이지만 하드코딩하지 않는다.
4. **정상 stop 한 번:** 기존 `.lock`을 nonblocking 획득하고 exact unit/process를 다시 확인한다. `systemctl --no-block stop` 제출과 실제 settled 종료·Job 없음·원 process 소멸을 구분한다. timeout/비정상 종료/unknown PID는 조회로 재조정하며 요청을 반복하지 않는다.
5. **auth 파일만 atomic 교체:** dirFD·O_EXCL 임시 파일·fsync·정확한 preimage/ancestor 검사를 거쳐 후보 bytes로 replace하고 FD/path·전체 SHA/길이·UID0/GID110/0644/nlink1·메타데이터를 readback한다. YAML은 쓰지 않는다. 옛 critical manifest가 web/auth를 제외하므로 auth supplement를 별도로 결속한다. 임의 allowlist 확장이나 기존 manifest 재작성으로 가드를 통과시키지 않는다.
6. **정상 start 한 번과 실제 관측:** 새 PID/start_ticks/exe/argv/cgroup·UID110·unit identity·ens38 무L3·AF_PACKET/workers 및 SC52,602/failed0/skipped0을 확인한다. active/running만으로 인수하지 않는다. 재시작에 따른 관측 공백·flow/threshold 초기화·PID/socket/EVE/cache 변화는 기록한다.
7. **state의 실제 측정값 두 개만 정합화:** `MainPID`와 실제 unit의 `ExecMainStartTimestampMonotonic`을 사용한다. `/proc/start_ticks`를 단위가 다른 값 대신 넣지 않는다. 나머지 state/network/service/NFT는 동일해야 한다. 메모리 사본의 frozen fullguard→exact state replace→readback/fullguard를 거친다. generation/mode/이력은 임의 수정하지 않는다.
8. **새 ONLINE과 제한 재시험:** 실제 새 PID 정합화 후 기존 controller로 새 ONLINE apply→외부 proof→finalize한다. 이후 fresh paired capture·무해 Lab 트래픽·원 EVE는 별도 검증한다. 후보 구성/시작 성공을 실제 인증·Wazuh·전체 SIEM PASS로 확대하지 않는다.

## 복구 경계

실패 원문은 보존한다. 현재 auth bytes/메타데이터가 정확한 자기 쓰기 영수증과 일치하고, process가 자기 born handle이거나 확인된 inactive 상태일 때만 운영 **374B 원문**으로 복구한다. 저장소1278B를 운영에 복사하지 않는다. 정상 baseline start 후52,601을 관측하고 **그 새 PID/시작시각**으로 state 두 값을 정합화한다. 죽은 PID가 들어 있는 옛 state 전체 복사는 금지한다. unknown bytes/PID·자동 재기동·강제 종료는 먼저 상태를 재조정하며 blind rollback하지 않는다.

기존 private lifecycle 실행본은 CONFIG/STATE만 허용하고 PID1312·이전 YAML 전환·옛 복구52,593을 강제한다. 이번 대상으로 그대로 실행하거나 globals를 바꿔 우회하지 않는다. 검토한 `ParentFD/read_file/atomic_replace_owned/request_control/wait_stopped/wait_started/refresh_measurement`의 동작 경계와 정확한 두 필드 계약만 새 명시적 transaction에 반영한다. 변경 직전의 사본·복구·소스/한도 검토 없이 운영 파일을 덮어쓰지 않는다.

Wazuh는 별도 transaction이다. 단일 파일 RO bind의 inode 교체·현재 volumes/image/ports·인증/Agent·TLS·queue 보존을 확인해야 하며 이번 Suricata 작업과 함께 임의 recreate하지 않는다. 전체 rule 의미·단일 event의 실제 EVE→Agent→Manager→Indexer→Dashboard 연결은 별도 인수한다.

## Phase Result

Phase: 제한 승격 계획 검토. Status: **BLOCKED — 실행 조건 대기**.

### Completed

- source/runtime 원문 차이와 auth 단일 파일·YAML 유지 범위를 구체화했다.
- 기존 stale writer의 재실행 불가와 정상 lifecycle·두 측정값·복구 경계를 확인했다.

### Runtime Values

표의 byte 핀과 PID/ONLINE15를HOST026의19:13 UTC 수집에 재결속했다.19:33 UTC의HOST027은 clone 파일 시험과 전후 guard 범위다. offline native의 좁은 인수는SURI016에서 완료했으며, 새 운영 변경·운영 배포 인수는 없다.

### Tests

282fake·저장 native proof 실제 호스트 판독·실제 owned chroot 파일 검사를 구분한다. 운영 writer·배포·stop/start·실제 인증 시험은0이다.

### Evidence

[SURI016](../../evidence/EV-SURI-016/metadata.md)의 전체14 native 작업·고정12조건 인수, [HOST025](../../evidence/EV-HOST-025/metadata.md)의 processor 비교, [SURI015](../../evidence/EV-SURI-015/metadata.md)의 이전 중단, [판정 경계 기록](EVIDENCE_TRUTH_BOUNDARY_EXECUTION_2026-11-26.md). 각 범위와 미정2행동·운영 배포 미인수를 구분한다.

### Issues

전체14 native 작업과 고정12조건의 좁은 인수는 완료했다. 미정2행동·최신 사본·실제 I/O transaction 구현/검사·실제 배포/복구·실제 연동은 BLOCKED다.

### Changes

private component와 소유 clone·호스트 사본·증거를 추가했다. 운영 source·서비스·state·VM/망·버전 변경 없음.

### Git

Branch: main. Commit: 없음. HEAD:3db8b8af434e824f664f72f4a31957a8afa9f00d.

### Gate

Gate: 후보 운영 배포/연동. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

실제 backend의 읽기 전용 관측·소유 격리 unit의 lifecycle 의미를 확인하고 별도 Root admission/core를 결속한다. fresh 양 role guard·VALIDATION 변경 직전 사본을 확보한 검사된 단일 목적 transaction만 수행한다.
