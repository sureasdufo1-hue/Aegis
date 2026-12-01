# EV-SURI-007 — 7개 웹룰·인증룰 1개의 실제 native 구성 검사

Evidence ID: EV-SURI-007
Requirement: AGENTS12·17·18·24·28; 배포 전 native configuration validation, 객관적 원문과 운영 원본 유지.
Design: ADR013 VMware; Suricata8.0.6 Primary/passive/AF_PACKET 유지. private catalogue profile만 검사.
Implementation Phase: RUN03 CATALOGUE_SYNTAX; 전체7web+선택auth1 및 기존managed/canary/recon의 private whole 구성 검사.
Test: pinned `/usr/bin/suricata -V` 및 `-T --init-errors-fatal -v -c <RUN03/stage-full.yaml> -l <RUN03/native-logs>`.
Scenario: web7(9010001/9010040rev3, 다른5개rev2)+auth9020001rev2. 5rulefiles/sourceSID52601. 저장소의 다른 인증룰 전체나 탐지 행위 catalogue 인수 아님.
Timestamp: job 2026-11-24T18:25:55.383191+00:00–2026-11-24T18:26:55.450253+00:00; native-T 2026-11-24T18:25:58.269101+00:00–2026-11-24T18:26:54.905666+00:00; terminal 2026-11-24T18:27:44.240721+00:00; cleanup 2026-11-24T18:30:23.615513+00:00; fresh postcleanup 2026-11-24T18:30:50.738522+00:00; publication 2026-11-24T18:35:41.338845+00:00.
Component: Sensor boota736428e…; productionPID1312/start1872 유지. jobPID12441/native-T12458; unit soc-suri-fullt-20261125-fullt-03.service; invocation8ecfece9505544219a480d14cce7fde6.
Expected: native-V/T exit0; reported5files/52601loaded/0failed/0skipped; source/production/full guard 유지와 정확한 소유 unit 정리.
Actual: exits0/0; actual5files/52601loaded/0failed/0skipped. input/source/production 전후 동일, terminal/postcleanup full guard PASS와 unit not-found 확인.
Result: **PASS — RUN03의 지정7web+auth1 private native 구성 검사만.** 배포·offline behavior·새 live 탐지·Wazuh·GUI·전체 인수는 이 증거로 통과시키지 않는다.
PCAP: 없음; 신규 capture/replay/traffic/model calls0.
Rule: [exact7web](web-seven.rules), SHA b5382a3d…/2998B; [exactauth1](auth-selected.rules), SHA43a38dee…/374B. signature SID/rev inventory는 [exact3679B plan](exact-plan.json)에 있다.
Incident / ATT&CK: 신규 공격·침해 관측·기법 mapping 인수 없음. 룰 metadata를 actual attack evidence로 승격하지 않는다.
Git Commit: 기존 main; 새 stage/commit/push0, 새 commit SHA 없음.

## Phase Result

Phase: RUN03 seven-web/one-auth private native configuration validation

Status: PASS

### Completed / Runtime Values / Tests

[Native version stdout](native-version.stdout)39B, [version stderr](native-version.stderr)0B, [native-T stdout](native-T.stdout)1543B, [T stderr](native-T.stderr)0B, [suricata.log](suricata.log)2203B는 **총3785B exact original bytes**다. actual read-only collect15–19의 offset0/EOF·whole/chunkSHA와 native output metadata를 각각 대조했다. [Collection proof](collection-proof.json)는 그 byte 수집만 증명한다.

[Native selected result](native-config-result.json)는 실제 명령 argv/exit/시각·source pre/post·production pre/post·native reported counts를 골라 새 JSON으로 직렬화했다. **원래 guest result.json의 raw bytes 또는 전체 host wrapper라는 주장은 하지 않는다.** [Exact plan](exact-plan.json)은 실제 plan14와 기존plan12가 동일SHAce3971fe…인 원본 bytes다. 입력7web/auth1의 SID/rev 목록도 실제 원본과 대조했다. 이 입력 목록은 개별 SID의 live 로드나 동작 proof와 다르다.

actual native는 `5 rule files processed / 52601 rules successfully loaded / 0 failed / 0 skipped`를 출력했다. 별도 `52606 signatures processed`도 원문에 남겼으며 두 counter를 동일한 값으로 취급하거나 source inventory로 대체하지 않았다.

### Warnings / Remaining Scope

실제 `duplicate instance for http_uri`(9010001rev3)와 기존9000005 SYN 방향 경고를 원문 그대로 보존했다. native0은 warning-free나 올바른 payload matching·정상 억제·탐지율·오탐률을 의미하지 않는다. 이 발행에서 룰·PCRE·의도 동작을 추가 변경하지 않았다.

SID9010040rev3는 RUN03의 whole7web 입력에 포함되어 이 private whole configuration native 검사 범위에 들어왔다. 그러나 SID별 traffic/PCAP/EVE 동작이나 canonical runtime 배포를 검증한 것은 아니다. 저장소 다른 인증룰 전체도 이 프로필에 포함되지 않았다. 첫9010001rev2 실패 [EV-SURI-005](../EV-SURI-005/metadata.md)·[TRB-015](../../docs/09-troubleshooting/TRB-015-SURICATA-WEB-CONTENT-SYNTAX.md), 이후 선택9010001rev3만의 [EV-SURI-006](../EV-SURI-006/metadata.md)은 각각의 원래 범위로 보존했다. 과거 FAIL/NOT VERIFIED를 소급 수정하지 않는다.

### Resource / Continuity / Cleanup

[Unit/resource proof](unit-and-resource-proof.json)는 actual pre-GO properties·중간 running status·terminalMainPID0/exited/sameInvocationID, kernel cgroup/RLIMIT 전후 및 실제58resource sample 요약을 구분한다. 중간14a의 `validation_result=BLOCKED`는 아직 native result가 없는 running 상태였으며 재실행·실패로 바꾸지 않는다. cgroupMemoryMax1GiB/High896MiB/Swap0/Tasks64/runtime180s·CPU120s·file8MiB가 유지됐다. sample/kernelpeak는 exact per-process RSS나 전역OOM불가능·모든시점 무손실의 보장이 아니다. reserve/combined-output 감시는 표본 사이 overshoot가 가능하다.

[Continuity/cleanup](continuity-and-cleanup.json)는 별도 시각의 actual source metadata·binary/config/기존3rulefile SHA와 productionPID1312/start1872, ONLINE gen11/finalized/unarmed full frozen guard를 연결한다. 사전 storage available 값은 그 관측창의 admission일 뿐 이후 여유량을 추정하지 않는다. cleanup14는 정확 소유 unit not-found/MainPID0/inactive/dead, artifact deletion0/production service action0이며 신선한 postcleanup14에서도 full guard·원본 동일성을 다시 확인했다. absent unit의 기본 무제한 properties를 살아있는 job의 limit 해제로 읽지 않는다.

### Evidence / Changes / Git / Gate

[Source index](source-index.json)는 14actual wrapper와 closure/byte-collection 원본·정확 입력·실행 source pins 및 선택 public projection을 분리한다. helper stdout alias와 parsed helper도 동일성을 확인했다. 이 발행은 로컬 읽기·선별 공개만 수행했으며 새 guest/native 실행0, 서비스/네트워크/정책/룰 변경0이다. 기존 sealed evidence·registry·실행계획은 변경하지 않았다. 새 commit 없음.

Gate: 지정private catalogue의 native 구성 검사 PASS. offline behavior·live 배포/로드·bounded 정상/표식 트래픽·paired original PCAP/EVE·same-PCAP Snort·새 Wazuh/GUI 및 전체 release는 별도 인수가 필요하다. 이 collector의 global_gates=BLOCKED는 이 한정 결과로 전체 gate를 승격하지 않는다는 뜻이다.

### Next Phase

경고와 동작 의도를 검토한 뒤 승인된 별도 절차로 behavior 검증·필요한 배포와 실측을 진행한다. native -T 성공만으로 새 SID live detection 또는 전체 프로젝트 완료를 선언하지 않는다.

공개 전 실제 Wazuh8값·인코딩 변형/private-key/JWT 검사0건. Lab을 포함한 부모9값 최종검토는 별도다.
