# EV-SURI-008 — 합성 HTTP 17사례의 실제 Suricata offline 부분 검증

Evidence ID: EV-SURI-008
Requirement: AGENTS12·17·18·24·28; 고정 버전의 native 검사, 원문과 packet/flow/event 대조, 부분 성공과 실패 분리.
Design: ADR013 VMware/passive Suricata8.0.6 Primary, Snort3.12.2.0/libDAQ3.0.27 secondary offline. 운영 아키텍처 불변.
Implementation Phase: private whole-configuration 및 frozen SYNTHETIC web catalogue offline 검증. 실제 서비스 배포 단계 아님.
Test: 원래 native Suricata -V/-T/-r와 별도 Root-host 분석 및 독립 stdlib 원문 분석. [실제 argv/exits](native-overall-failure-selected.json).
Scenario: 합성 HTTP 17flow/170frame; 웹7 SID와 auth1을 포함한5 rulefile/52601 loaded. 합성 HEAD/200 응답, 송출0.
Timestamp: native job 2026-11-24T19:25:38.829476+00:00–2026-11-24T19:27:33.863266+00:00; Root 분석 2026-11-24T19:49:25.252077+00:00; 독립 분석 2026-11-24T19:52:28.658191+00:00; 신선 postcleanup 2026-11-24T19:46:25.162165+00:00; 발행 2026-11-24T20:05:56.747148+00:00.
Component: soc-sensor boot a736428e-4bc6-4b38-9529-8f357b86fb79, 운영PID1312/start1872. 별도 jobPID14918, unit soc-suri-offline-20261125-offline-01.service.
Expected: frozen17 case별 customSID/rev/count, 원래 HTTP/flow/packet 관계; 운영 source/full guard/선택 SC·PID·cache 전후 동등.
Actual: Suricata -V/-T/-r exits0/0/0;5 files/52601 loaded/0 failed/0 skipped. 별도 host17case PASS, custom9alerts·HTTP17·flow17·decoder170/invalid0. 전체 guest job은 Snort-T exit1로 FAIL.
Result: **PASS — 별도 host에서 검증한17 frozen SYNTHETIC Suricata offline 사례 부분만. 전체 native job FAIL, Snort readback BLOCKED, global acceptance BLOCKED.**
PCAP: preparation manifest의 combined.synthetic.pcap16193B SHA b9fb9d60d9ed400eff0ccdc2a39860650335bfe1996285f15b3bd168bf596434; 새 복사/실제 capture 없음.
Rule: [whole7 web](web-seven.rules), [auth1](auth-selected.rules), [exact private config](exact-stage-full.yaml). 운영 rule-file 배포 없음.
Incident: 새 실제 침해/조사 판정 없음. 합성 신호 기대값 검증이며 다른9 alert의 verdict는 미평가.
ATT&CK: 이 시험으로 새 실제 기법 매핑을 인수하지 않음; rule metadata와 실제 행동 판정은 별도.
Git Commit: 생성 없음; 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/commit/push0.

## Phase Result

Phase: Synthetic web catalogue Suricata offline subset analysis

Status: PASS

### Completed

[Root-host 분석](parent-host-case-analysis.json)과 [독립 host 분석](independent-host-case-analysis.json)은 기존 native 원문·동일 frozen 기대값을 따로 대조했다. 독립 분석315 checks에서17사례 모두 기대 customSID/rev/count와 일치한다. 7개 웹SID의9 alert, HTTP17/flow17, decoder170/invalid0을 확인했다. 양성8사례는 c03–c10이며 c10은2SID, 나머지9사례의 custom0은 **해당 선택SID만의 결과**다. 비선택6SID/9alert는 원문과 packet 관계를 보존하되 행동·정오탐 verdict를 평가하지 않았다.

18개 모든 alert의 base64 packet은 원본 PCAP의 pcap_cnt Etherframe 및 시간과 정확히 일치한다. 일부 trigger packet은 payload 없는 ACK다. 전체 request는 같은 flow의 별도 원본 request frame/URI로 대조했으며 ACK에 pattern이 있다고 주장하지 않는다. HTTP 완료 packet, 원본 request packet, alert trigger packet을 구분한다.

### Runtime Values / Tests

입력 provenance는 **SYNTHETIC**, 실제 Linux native 실행 provenance는 **RUNTIME**, 처리는 **OFFLINE_PCAP**이다. 원본 packet의2020년 시간은 fixture clock이며2026년 실제 capture 시각이 아니다. Flow event의 늦은 flush timestamp와 flow.start/end·원본 packet 시간도 별도로 보존했다. HTTP행17/17에는 실제 app_proto가 없어서 추가하지 않았고 event_type/http 실제 필드로 대조했다. Custom alert행의 실제 app_proto/rev는 별도 검사했다.

[원문 EVE](suri-r-eve.synthetic.json)는48960B SHA7bba9821…이고 전체53 LF행을 원문 그대로 보존한다. Root 분석 line SHA는 LF 제외, 독립 분석 line SHA는 LF 포함이므로 두 계약을 혼동하지 않는다. [Native-T stdout](native-suri-T.stdout)의52601 loaded와 별도52606 signatures processed는 다른 counter다. 기존 duplicate http_uri/SID9000005 방향 warning을 보존하며 warning-free라 주장하지 않는다.

### Issues

**[전체 guest 결과](native-overall-failure-selected.json)는 FAIL 그대로다.** Snort3.12.2.0/libDAQ3.0.27 버전/loader 확인 후 [Snort-T stderr](native-snort-T.stderr)의 unknown threshold 및 syntax9 errors로 exit1이다. Snort-r/readback과 guest behavior 분기는 실행되지 않았다. 새 host 부분 분석의 PASS를 guest 결과로 바꾸지 않았다. 실패 결과의 production_after=null과 inputs_after/hardcap_after/behavior 부재도 보존한다. 원래 guest post-input SHA는 NOT VERIFIED이며 운영 source의 별도 postflight와 혼동하지 않는다.

이 증거는 실제 웹 서비스, 인증 시나리오, 공격 송출, VMware 패킷 전달, live SID배포, EVE→Wazuh→새 GUI, 정오탐률, 일반 엔진 동등성, 전체 catalogue 외 입력, master gate를 인수하지 않는다. 이전 [EV005 실패](../EV-SURI-005/metadata.md), [EV006 선택 구성검사](../EV-SURI-006/metadata.md), [EV007 전체 구성검사](../EV-SURI-007/metadata.md)는 불변이다.

### Evidence / Changes

[원문 반출 proof](exact-raw-collection-proof.json)의13파일71022B는 각 offset0/EOF/base64/wholeSHA를 전송 wrapper와 원본 파일 및 native 출력 metadata에 대조한 정확 bytes다. [READY](ready.json)는 job mount namespace4026532788과 PID1의4026531841 구분,7개 대상의 실제 VFS read-only와 RUN writable 관측을 보존한다. 쓰기 probe는 실행하지 않았고 adversarial escape 또는 전체 syscall 무접촉 보장은 아니다. [자원 proof](resource-and-isolation-selected.json)는 실제 GO 전 cgroup/RLIMIT와114표본 요약이며 표본 사이 무손실·정확 최대RSS 보장이 아니다.

[운영 연속성/정리](continuity-and-cleanup.json)와 [선택 cache 요약](observed-cache-summary.json)은 별도 관측창에서 기존 source/운영PID1312/start1872/full frozen ONLINE gen11/finalized/unarmed, socket/PIDfile 및457 cache항목129153512B의 content SHA·metadata 동등성을 기록한다. Cache 전체457행은 원본 wrapper에 보존하고 선택 요약에는 실제 root metadata/개수/합계와 host가 계산한 canonical 전체 entry digest를 구분해 적었다. Cross-window에서는 socket·PID ancestor 목록 중 정확한 `/run`의 mtime_ns/ctime_ns 두 필드만 명시적으로 제외하고 실제 값은 공개 projection에 남겼다. 그 외 ancestor/target/cache 필드는 동일하며 각 관측창 내부는 원문 전체 동등이다. 이것은 임의 정상변경 무시 규칙이 아니다.

정리는 원래 failed/MainPID0/ExecMainStatus2의 정확 owned unit만 not-found/inactive/dead로 정리했으며 파일삭제0·운영서비스action0이다. 부재 unit의 default infinite property는 실행 당시 hard limit 완화를 뜻하지 않는다. 이후19:46:25의 신선 postcleanup도 같은 source/fullguard/선택대상 동등이다. [TRB016](../../docs/09-troubleshooting/TRB-016-SURICATA-NATIVE-CACHE-ISOLATION.md)의 **과거001–003 공유 cache 실제 영향 NOT VERIFIED는 그대로**다. 이번 cacheoff/격리 RUN의 관측으로 과거를 소급 인수하지 않는다.

[정확 plan](exact-plan.json), [입력 provenance manifest](synthetic-input-manifest.json), [frozen 기대값](frozen-expectations.json)과 [source index](source-index.json)가 입력·실행·분석·선택 projection을 연결한다. Plan에 있는 계획된 Snort-r는 실행 증거가 아니다. Selected JSON은 재직렬화한 실제 필드이며 whole guest/host 원문 bytes로 부르지 않는다. 이 발행은 로컬 읽기/bytes 대조만 수행했고 추가 guest/native/서비스/정책/모델/송출0이다.

### Git / Gate / Next Phase

Branch: 기존 main. Commit: 없음. SHA: 새 commit 없음.

Gate:17 frozen SYNTHETIC Suricata offline 부분 PASS. 전체 native job FAIL; Snort readback/새 live 통합/전체 인수 BLOCKED. 기존 정식 원장은 변경하지 않았다. 다음에는 Snort 실패를 독립 수정·native검증하고 같은 PCAP 비교를 재수행해야 하며, 이후 승인된 실제 web/auth 경로·SIEM·GUI·조사/튜닝·재시험은 별도 실측이 필요하다.

발행 전 child는 실제 Wazuh8값의 원문/encoded 변형·private-key/JWT를 검사한다. 부모 Lab 포함9값 최종 검토는 별도다.
