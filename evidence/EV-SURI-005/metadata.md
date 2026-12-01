# EV-SURI-005 — 첫 whole candidate01의 실제 native FAIL

Evidence ID: EV-SURI-005
Requirement: AGENTS9·12·17·18·24·28; 배포 전 native 검사와 실패 원본 보존.
Design: Suricata8.0.6 Primary/passive/AF_PACKET·기존 VMware망 유지. managed+canary+recon+새 custom2의 private 전체 구성만 검사.
Implementation Phase: 새 웹/인증 후보의 사전 whole-configuration validation. canonical 배포나 새 traffic 단계 아님.
Test: 실제 pinned Suricata -V와 `-T --init-errors-fatal -v -c <private stage-full.yaml> -l <private native-logs>`.
Scenario: candidate01 web9010001/rev2+auth9020001/rev2, 전체5rulefiles/sourceSID52595. source inventory와 실제 native 통계를 구분.
Timestamp: job 2026-11-24T17:47:24.146543+00:00–2026-11-24T17:48:05.374883+00:00; native-T 17:47:26.867166–17:48:05.372602 UTC. terminal 2026-11-24T17:49:14.240660+00:00; cleanup 2026-11-24T17:52:16.283522+00:00; 별도 post-cleanup 2026-11-24T17:55:50.761059+00:00. Publication 2026-11-24T18:02:42.283667+00:00.
Component: Sensor boota736428e…; productionPID1312/start1872; ownedjob9263/native-T9281/unitsoc-suri-fullt-20261125-fullt-01.service.
Expected: nativeexit0; 보고되는 경우5files/52595loaded/0failed/0skipped.
Actual: **nativeexit1; 실제5files/52594loaded/1failed/0skipped.** stderr가 선택 SID9010001/rev2의 content comma-modifier formatting을 직접 거부했다.
Result: **FAIL — 첫 후보의 native 구성 검사.** 읽기 수집·기존 운영 원본 동일성·정확 소유 unit 정리는 한정 PASS. 후속 후보·새 사례/global gates는 BLOCKED.
PCAP: 없음. 패킷 capture/replay/공격0.
Rule: [실패한 원본 selected9010001rev2](failed-web-rule.rules), SHA898445eb… . managed 전체 body는 공개하지 않음.
Incident / ATT&CK: 신규 행위·침해·기법 인수 없음. 룰 metadata T1190을 실제 공격 관측으로 쓰지 않음.
Git Commit: 새 stage/commit/push 없음.

## Phase Result

Phase: 첫 whole candidate01 native 실패와 안전한 종료 기록

Status: FAIL

### Completed

[stdout](native-T.stdout), [stderr](native-T.stderr), [suricata.log](suricata.log)3개 총3279B는 **exact original bytes**다. 각각 root의 actual read-only chunk04–06에서 offset0/EOF/wholeSHA를 대조했다. [collection proof](collection-proof.json)의 수집 PASS를 구성 검사 PASS로 바꾸지 않는다.

[원래 plan](exact-plan.json)은 actual first run plan의 exact3191B다. [native result](native-result-selected.json)는 host helper가 보존한 **실제 전체 parsed native object의 새 JSON 직렬화**이며 원래 guest result.json77088B/SHA8a3c6f6f…의 raw chunk를 공개한 것이 아니다. mode·source pointer·원래 파일 메타데이터를 구분했다. 실패 job의 production_after=null, inputs_after/hardcap_after 부재도 그대로 남겼다.

### Runtime Values / Tests

실제 unit의 MemoryMax1073741824B/High939524096B/Swap0/Tasks64·runtime180s·per-process CPU120s·file8MiB와 job RLIMIT/cgroup 값은 [unit proof](unit-and-resource-proof.json)에 있다. 수집된40표본의 MemAvailable최소1989115904B, 관측된 cgroup peak최대419250176B, 표본swap0/oom counters0이다. 종료 시 누락된 cgroup 통계를 만들거나 전역OOM불가능/exactRSS상한/모든시점 무손실을 주장하지 않는다. 실제 nativeexit1과 parser 진단에 근거한 문법 실패다.

[preflight/admission](preflight-and-admission.json)은 서로 다른 관측창이다. package waiter의 선택 write/lock/descendant 부재는 이 창에만 한정하며 package서비스·timer를 변경하지 않았다. [terminal/postcleanup continuity](production-and-guard-continuity.json)는 같은 productionPID/start·binary/config/기존3rules·frozen webstateSHA86c12979…/ONLINE gen11/finalized/unarmed 동일성을 확인했고 native_configuration_validation은 계속FAIL이었다.

[소유 unit 정리](cleanup-summary.json)는17:52:16.283522 UTC의 not-found/MainPID0/inactive/dead, 파일삭제0·productionserviceaction0에 한정한다. absentunit 기본 Result=success/infiniteproperties는 이전 nativeFAIL을 바꾸거나 runningjob의 limit이 풀렸다는 뜻이 아니다. 이 작업에 새 host SSH tunnel을 만들었다는 주장도 하지 않는다.

### Evidence / Issues

[Source index](source-index.json)에는 actual root transport·실패 당시 source/candidate와 공개 projection의 경계를 남겼다. [TRB-015](../../docs/09-troubleshooting/TRB-015-SURICATA-WEB-CONTENT-SYNTAX.md)가 원인과 수정·재검증 경계를 설명한다. 실제 실패는 선택9010001rev2뿐이다. SID9010040의 유사 문법은 source 추론이며 첫 run에 포함되지 않았다. 선택 룰 수정/재시험은 전체7개 웹룰이나 live 새 SID 탐지를 인수하지 않는다.

### Changes / Git / Gate / Next Phase

이 발행은 로컬 원본 대조·선택 공개뿐이며 guest/native/서비스/정책/룰 변경0이다. 다른 담당자의 후속 source수정·새 native run은 이 firstFAIL과 분리한다. 기존 failedrev2/runtime원본과 봉인된 증거를 덮어쓰지 않는다. 새 commit 없음.

Gate: first candidate native configuration **FAIL**. 수집/원본유지/정리만 한정PASS. 기존 [master9개 최소조건](../runtime-gates.json)은 기록된 운영 구성의 역사 scope이며 이 미배포 후보에 자동 적용하지 않는다. 새 웹/인증 사례·GUI·전체 E2E/Release는BLOCKED다. 다음은 문법 수정한 별도revision/새run의 whole native검증이며 그 뒤에도 배포·PCAP/EVE/Wazuh·화면 인수가 별도로 필요하다.

공개 전 실제 Wazuh8값/인코딩 변형/privatekey/JWT0건 검사. Lab 포함 부모9값 최종검토는별도다.
