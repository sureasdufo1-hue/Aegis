# EV-SNORT-006 — 단일 raw TCP 설정의 합성17사례 A/B

Evidence ID: EV-SNORT-006
Requirement: AGENTS13·17·18·24·28; 동일 frozen PCAP/기대값을 유지한 bounded native 비교·원문·전후 보호 검증.
Design: ADR013 VMware/passive Suricata8.0.6 Primary, Snort3.12.2.0/libDAQ3.0.27 secondary offline. 운영 역할·버전 불변.
Implementation Phase: private raw diagnostic profile만의 native 구성 및17 frozen SYNTHETIC case 검사.
Test: 실제 loader/version/DAQ/-T/-r5명령 모두0; configuration10loaded, received/analyzed170/HTTP17, expected6=actual6.
Scenario: 기존 omitted setting profile0alert 대 search_engine.detect_raw_tcp=true profile6alert. 동일10rules/170frame/17case/기대값.
Timestamp: job 2026-11-24T20:24:46.470596+00:00–2026-11-24T20:24:49.326132+00:00; terminal 2026-11-24T20:26:47.818149+00:00; cleanup 2026-11-24T20:30:36.787091+00:00; postcleanup 2026-11-24T20:30:49.528634+00:00; 발행 2026-11-24T20:35:35.813455+00:00.
Component: soc-sensor boot a736428e-4bc6-4b38-9529-8f357b86fb79, 운영SuricataPID1312/start1872. 별도 jobPID19218, 실제 Snort-rPID19244, invocation c3666cc7ed404405a7adcf2de05afb9e.
Expected: native-T10loaded/exit0, frozen17case별 SID/rev/count6, 원본/운영/설정/격리/자원 한도 전후 동등.
Actual: 모든 native exit0,17case expected=actual/selected6/other0, 입력·production·native closure·VFS·hardcap 전후 동일/OOM0, 별도 fullguard/정리 PASS.
Result: **PASS — 정확 raw diagnostic profile과 현재 분할되지 않은17 SYNTHETIC case만.** 최종 표준 profile/live 배포/일반 분할·재전송·body 동등성은 인수하지 않음.
PCAP: combined.synthetic.pcap16193B SHA b9fb9d60d9ed400eff0ccdc2a39860650335bfe1996285f15b3bd168bf596434, 실제 capture·송출0. 원본 중복 복사 없음.
Rule: [exact10rules](exact-ten.rules) SHA670d4606…; [raw diagnostic Lua](exact-snort-http.lua) SHA c899c6ac…; [exactplan](exact-plan.json) SHA8b940521….
Incident / ATT&CK: 새 실제 침해·기법·일반 정오탐 판정 없음. 합성 fixture 결과와 비교 차이를 기록.
Git Commit: 없음; 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/commit/push0.

## Phase Result

Phase: Fixed synthetic corpus single-setting Snort raw diagnostic

Status: PASS

### Completed / Runtime Values / Tests

[원문 native-T](native-snort-T.stdout)와 [readback](native-snort-r.stdout)은10rule/170frame/HTTP17 처리 및 native 종료를 기록한다. [정확 alert6행](snort-r-alert-json.txt)은3782B SHA e5684e350817aa52ac43ec43f59f3f31c9f3bdc1260e46a43fc7f906c1536a78다. c03/c11의9100010rev3, c05의9100011rev2, c08/c10의9100012rev2, c09의9100013rev2가 각각1개이며 나머지11사례의 선택0도 frozen 기대와 일치한다.

[독립 raw 분석](independent-actual-review.json)은 원본 PCAP170record EOF/checksum,17개 per-case 원본 SHA와 alert6행의 packet/time/seq/ack/flags/headerlen/5tuple/base64/rule/msg/rev를 직접 대조했다. Payload bytes·pcap frame24/44/74/84/94/104와 원문 lineSHA를 연결한다. 모든 alert의 native service는 실제 **unknown** 그대로이며 aggregate HTTP17·독립 HTTP packet 분석이 그 필드를 http로 바꾸지 않는다.

입력 provenance는 **SYNTHETIC**, native 실행은 **RUNTIME**, 처리는 **NATIVE_SNORT_OFFLINE_PCAP**이다. Fixture의2020년 packet clock은2026년 실제 실행 시각이 아니다. HTTP HEAD/200은 합성 응답이며 실제 Victim 서비스 검증·패킷 송출이 아니다. Suricata는 이번 job에서 재실행하지 않았다.

### Single Variable / Limits

[단일변수 proof](single-variable-profile-proof.json)는 include RUN namespace만 정규화한 뒤 추가한 search_engine.detect_raw_tcp=true 한 줄을 제거하면 기존 Lua 원본과 정확히 같음을 검증한다.10rules·동일 PCAP·17개 case별 기대값도 그대로다. **직접 관측한 before는 설정 생략**, after는 explicittrue다. Before의 effectivefalse는 [고정 modules 구현](https://github.com/snort3/snort3/blob/14aeb09f5a0856812dbe08ead3c21f99e8860aa0/src/main/modules.cc) 및 [고정 검사 분기](https://github.com/snort3/snort3/blob/14aeb09f5a0856812dbe08ead3c21f99e8860aa0/src/detection/fp_detect.cc)에 근거한 source 추론이며 native effective값 dump로 부르지 않는다.

[EV-SNORT-005](../EV-SNORT-005/metadata.md)의0vs6 FAIL은 그대로 유지한다. 이 A/B는 현재 고정 corpus에서 raw 설정 차이를 뒷받침하지만 일반 재조립·분할·재전송·중복/body 탐지 동등성을 증명하지 않는다. 최종 canonical Snort profile로 자동 승격하지 않는다. 추후 그런 추가 주장을 할 때 필요한3개 경계 사례 제안은 현재17case PASS나 Primary Suricata 배포의 새 필수 gate가 아니다.

c09의 JNDI marker는 **X-SOC-Marker HTTP header**에 있으며 URI marker라고 바꾸지 않는다. c11 UNIONIZED+SELECT는 Snort SQL rule에 잡힌 정상 token-boundary 반례로, 기존 Suricata 선택 탐지와 다른 관측을 보존한다. 이를 삭제하거나 기대값을 바꾸어 엔진 동등성을 만들지 않았다. Snort4개 web counterparts와 Suricata7종은 서로 다른 coverage이며 타3종의 Snort 지원을 인수하지 않는다. 나머지6개 Snort rule의 모든 행동·ICMP24/25/26/reset 정책 경계는 이 corpus로 인수하지 않는다.

### Evidence / Changes

[원문 반출 proof](exact-raw-collection-proof.json)는4파일14022B 각각 offset0/EOF/base64/native metadata/wholeSHA를 대조한 exact bytes다. [선택 native 결과](native-behavior-pass-selected.json)는 원래 PASS와 실제5명령·17cases·원본 input/native identity/production/VFS/hardcap **전후 전체 동일 필드**를 재직렬화해 보존한다. Whole guest JSON 원문 bytes라고 부르지 않는다. [READY](ready.json) 및 [한도/자원 proof](resource-and-isolation-selected.json)는 실제1GiB/Swap0/Tasks64/runtime180s·kernel/RLIMIT 전후와6표본/OOM0을 기록한다. 표본 사이 overshoot·정확 최대RSS·OS escape 안전성을 보장하지 않으며 write probe도 없다.

[별도 운영 보호/정리](continuity-and-cleanup.json)와 [cache 요약](observed-cache-summary.json)은 full source/운영PID1312/start1872/ONLINEgen11/finalized/unarmed 및 socket/PID/cache457항목129153512B contentSHA·metadata 동등성을 보존한다. Cross-window는 정확 `/run` ancestor mtime_ns/ctime_ns 두 필드만 제외하고 실제 값은 남겼으며 각 창 내부는 raw 전체 동등이다. 과거 공유 cache 영향 NOT VERIFIED는 소급 인수하지 않는다.

정리는 terminal exited/MainPID0/ExecMainStatus0의 정확 owned unit만 not-found/inactive/dead로 정리했으며 원본파일삭제0·운영서비스action0이다. Fresh postcleanup도 source/fullguard/선택 보호대상이 동일하다. 부재 unit의 default infinite 속성은 실행 당시 한도 완화를 뜻하지 않는다. [Root closure](exact-root-closure.json)와 [source index](source-index.json)가 각 실제 관측창·분석·source를 구분한다. 이 발행은 추가 guest/native/설정/룰/정책/모델/송출0, 기존 봉인·소스·원장 변경0이다.

### Git / Gate / Next Phase

Branch: 기존 main. Commit/SHA: 새 commit 없음.

Gate: 현재 raw diagnostic profile의 fixed17 SYNTHETIC offline 비교만 PASS. 일반 엔진 동등성·전체10rule 행동·livecapture/Primary배포·Wazuh/GUI·정오탐 튜닝·최종 profile/global release는 별도이며 정식 원장은 변경하지 않았다. 후속 범위는 기존 승인 계획에 따라 결정하며 이17개 성공을 축소하거나 추가 미측정 범위로 확대하지 않는다.

Child는 실제 Wazuh8값·encoded 변형/private-key/JWT를 발행 전 검사한다. 부모 Lab 포함9값 최종 검토는 별도다.
