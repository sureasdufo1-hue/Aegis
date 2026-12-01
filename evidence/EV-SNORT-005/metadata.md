# EV-SNORT-005 — 구성 검사 성공 뒤 보존한 Snort 합성17사례 탐지 실패

Evidence ID: EV-SNORT-005
Requirement: AGENTS13·17·18·24·28; Snort pinned native 구성/동일 PCAP 행동 검증과 실패 보존.
Design: ADR013 VMware/passive Suricata8.0.6 Primary, Snort3.12.2.0/libDAQ3.0.27 secondary offline. 역할·버전·운영 상태 불변.
Implementation Phase: 수정된 private Snort10rule 구성 검사 및 frozen SYNTHETIC HTTP corpus offline 재생.
Test: [실제 native5명령](native-behavior-failure-selected.json): loader/version/DAQ/-T/-r exits0/0/0/0/0.
Scenario: 합성17flow/170frame/HEAD17/응답17. 예상 selected6alert 대 실제0. 실제 대상 응답·송출 아님.
Timestamp: job 2026-11-24T20:12:52.206478+00:00–2026-11-24T20:12:54.826363+00:00; terminal 2026-11-24T20:14:13.956991+00:00; cleanup 2026-11-24T20:18:04.064756+00:00; 신선 postcleanup 2026-11-24T20:18:23.010125+00:00; 발행 2026-11-24T20:22:55.042205+00:00.
Component: soc-sensor boot a736428e-4bc6-4b38-9529-8f357b86fb79, 운영 SuricataPID1312/start1872, 별도 Snort jobPID17579/start1995264/unit soc-snort-offline-20261125-offline-02.service.
Expected: private-T exit0/10loaded, 동일 frozen PCAP170frame 처리와17사례 selectedSID 기대6 유지.
Actual: native-T0/10loaded/0warnings와 r0/received170/analyzed170/HTTP17; empty alert_json0B·17사례 selected0. 전체 FAIL/FROZEN_BEHAVIOR_EXPECTATIONS_DIFFER.
Result: **FAIL — frozen SYNTHETIC Snort 행동 검증.** 구성 검사 PASS와 별도 운영 보호/정리 PASS는 행동 성공을 대체하지 않는다.
PCAP: combined.synthetic.pcap16193B SHA b9fb9d60d9ed400eff0ccdc2a39860650335bfe1996285f15b3bd168bf596434; 새 복사/실제 capture·송출0.
Rule: [정확 private10rule](exact-ten.rules)2432B SHA670d4606…; [정확 Lua](exact-snort-http.lua)1021B SHA2bff27b3…; 운영 배포 없음.
Incident / ATT&CK: 새 실제 침해·기법 매핑·정오탐 verdict 인수 없음.
Git Commit: 없음; 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push0.

## Phase Result

Phase: Frozen17-case Snort-only offline behavior retest

Status: FAIL

### Completed / Runtime Values / Tests

[원문 native-T](native-snort-T.stdout)는 Snort3.12.2.0, total rules loaded10, `successfully validated ... 0 warnings`를 직접 기록한다. [원문 readback](native-snort-r.stdout)은 같은 corpus170frame의 received/analyzed170, HTTP flows/requests/responses/HEAD17을 기록한다. [원문 alert_json](snort-r-alert-json.txt)은 정확히0B이며 빈 파일의 SHA는 e3b0c442…이다. 파일이 없다고 가정하거나 임의0으로 채운 결과가 아니다.

[선택 native 결과](native-behavior-failure-selected.json)는 원래 FAIL reason과 실제17 case expected/actual을 보존한다. c03/c11의9100010, c05의9100011, c08/c10의9100012, c09의9100013 총6을 기대했으나 모두0이었다. 나머지11사례의 선택0만으로 전체 시험을 PASS 처리하지 않는다. 기대SID·rev·개수는 실패 결과에 맞추어 변경하지 않았다. [정확 frozen Snort 기대값](frozen-snort-expectations.json)과 [정확 plan](exact-plan.json)이 연결된다.

입력 data provenance는 **SYNTHETIC**, 실제 Linux native execution provenance는 **RUNTIME**, 처리는 **OFFLINE_PCAP**이다. Fixture의2020년 packet clock은2026년 실행·capture 시각과 다르다. Fabricated HEAD/200 데이터이며 실제 Victim 동작·침해가 아니다. Suricata는 이 job에서 실행하지 않았고 기존 같은 corpus의 [EV-SURI-008](../EV-SURI-008/metadata.md) 부분 결과를 별도로 참조한다. 그 증거의 원래 Snort-T parser9error 실패와 전체 jobFAIL은 소급 수정하지 않는다.

### Evidence / Changes

[원문 반출 proof](exact-raw-collection-proof.json)는4파일9513B 각각 offset0/EOF/base64/chunkSHA/wholeSHA를 실제 wrapper와 원본 및 native metadata에 대조한다. [READY](ready.json)는 job의 실제 namespace/7개 RO 대상/RUN RW·동일 invocation을 보존한다. [자원·격리 projection](resource-and-isolation-selected.json)은 실제 GO 전1GiB/Swap0/Tasks64/runtime180s/kernel RLIMIT와6표본 요약이다. Visible-path VFS 관측이며 write probe/OS escape 시험은 하지 않았다. 표본 사이 overshoot·정확 최대RSS·전체무접촉은 주장하지 않는다.

[별도 운영 연속성/정리](continuity-and-cleanup.json)는 terminal·postcleanup에서 source_metadata/full_frozen_web_guard/production_identity/SC_PID_cache_projected 검사가 실제 PASS였음을 기록한다. [선택 cache 요약](observed-cache-summary.json)의457항목129153512B 전체 contentSHA/metadata는 전후 동일하며 상세 원문은 hash-pinned wrapper에 남겼다. Socket/PID ancestor 중 정확 `/run`의 mtime_ns/ctime_ns 두 필드만 cross-window 비교에서 제외하고 관측값은 보존했다. 관측창 내부는 raw 전체 동등이며 다른 target/ancestor/cache 필드는 동일하다.

정리는 실패 unit MainPID0/ExecMainStatus2를 정확 owned not-found/inactive/dead로 정리했으며 파일삭제0·운영서비스action0이다. Fresh postcleanup도 운영PID1312/start1872/full frozen ONLINEgen11/finalized/unarmed 및 선택 보호대상 동일이다. 부재 unit의 default infinite 속성은 실행 당시 한도 해제가 아니다. 원래 failed job의 production_after=null과 inputs_after/hardcap_after 부재는 그대로이며, 별도 운영 source 보호 관측이 guest staged input의 post-hash를 대신하지 않는다. 과거 cache 영향 NOT VERIFIED도 유지한다.

### Issues

**원인은 아직 NOT VERIFIED다.** HTTP 기본 buffer 선택 가능성은 후속 가설이며 이 결과만으로 확정하지 않는다. [고정 commit content 구현](https://github.com/snort3/snort3/blob/14aeb09f5a0856812dbe08ead3c21f99e8860aa0/src/ips_options/ips_content.cc)과 [고정 parser 구현](https://github.com/snort3/snort3/blob/14aeb09f5a0856812dbe08ead3c21f99e8860aa0/src/parser/parse_rule.cc)은 [공식 source context](official-source-context.json)에 exact SHA로 구분했다. Source 추론과 별도 통제 A/B의 실제 결과를 합쳐야 원인을 판단할 수 있다. 이번 발행은 추가 실행·설정·룰 수정을 하지 않는다.

Native-T 성공은 detection 유지·일반 엔진 동등성·live 배포 인수가 아니다. ICMP24/25/26과 reset 경계는 이 HTTP corpus에 없어 NOT VERIFIED다. 실제 web/auth·동일 live PCAP 비교·SIEM/새 GUI·조사/튜닝/재시험·전체 gate는 별도 검증이 필요하다. [Source index](source-index.json)의 collector/job source는 command output으로 부르지 않으며 JSON은 명시한 실제 필드의 재직렬화 projection이지 whole guest/host 원문 bytes가 아니다.

### Git / Gate / Next Phase

Branch: 기존 main. Commit/SHA: 새 commit 없음.

Gate: private native configuration PASS; frozen17-case behavior FAIL; operational continuity/owned cleanup PASS. 전체 jobFAIL 및 global acceptance BLOCKED, 기존 정식 원장 변경0. 다음은 기대값을 보존한 단일변수 buffer 가설 검증과 동일 PCAP retest이며 결과는 새 증거로 남겨야 한다.

Child는 발행 전 실제 Wazuh8값과 encoded 변형/private-key/JWT를 검사한다. 부모 Lab 포함9값 최종 검토는 별도다.
