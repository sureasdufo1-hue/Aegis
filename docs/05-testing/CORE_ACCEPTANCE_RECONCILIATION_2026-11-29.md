# Core 인수 근거·운영 소스·Git 전달 정합화 — 2026-11-29

이 문서는 기존 승인 기준·공개 증거·조사 보고서와 실제 Git 객체를 읽어 작성한 후속 대응 기록이다. 새 시험·트래픽·VM/서비스·모델·API 호출은 **0**이다. 기능의 새 PASS를 주장하지 않는다. 정식 [runtime-gates.json](../../evidence/runtime-gates.json), 옛 sealed 증거와 그 status·원 판정·관측 시각은 수정하지 않는다. 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**, 정식 원장의 **10 PASS / 4 BLOCKED**를 유지한다.

## 해소된 차이와 판단 경계

정식 원장은 `2026-11-28T21:22:43.447112+00:00`에 발행됐다. TUNE entry의 `NOT CREATED; oldHEAD is not a substitute`와 [당시 설명](MASTER_GATE_STATUS_2026-11-29.md)의 HEAD `3db8b8a…`·stage/commit 없음은 **그 발행 시점의 기록**이다. 이후 실제 소스 전달 commit이 생겼다. 현재도 진단 튜닝 소스가 Git에 없다고 반복 설명하는 것은 부정확하다.

`0d0449f`의 실제 diff에는 Wazuh100101의 광범위 `^9000`을 PCRE2 `^900000[1-5]$`로 좁힌 변경과, SID9000020을 level3·MITRE 없이 정보로 남기는100121이 포함된다. 읽기 시점의 이 두 rule node는 [EV-TUNE-002의 rules-after.xml](../../evidence/EV-TUNE-002/rules-after.xml)과 같다. 옛 전체 XML SHA `da0fb41f32441ada34d674b94db1765c08a074998a06f52d0857f95d3ec754f7`와 현재/commit 전체 XML SHA `b00f402eb89bb3f92fdd9bded947382449297164fcaefb0e7b53f023b2b7c746`가 다른 이유를 숨기지 않는다. 후행 auth/C2 등 변경이 포함된 전체 파일을 옛 튜닝 snapshot과 같다고 부르지 않으며, 특정 두 rule의 보존과 전체 파일 동일성을 구분한다.

따라서 **진단 튜닝·관련 운영 소스의 실제 Git 전달이 없다는 차이는 후행 commit으로 해소됐다.** 다만 commit 존재는 전체 ANALYSIS/TUNE/E2E 인수를 대신하지 않는다. 이 문서는 원장의 과거 문장을 덮어쓰거나 승인된 전체 요구의 분모를 대표 사례 몇 개로 줄이지 않는다. 11월24–26일의 native 관측을 11월29일 commit 이후 실행한 시험으로 바꾸지도 않는다.

## 실제 전달 commit

| 실제 commit / KST | 목적·포함 소스 | 이 기록에서 인정하는 사실 / 인정하지 않는 것 |
|---|---|---|
| `0d0449ff7f0be6623ba7d6f0843f8ecf67cddb1e` / 2026-11-29 09:22:08 | `feat(console): deliver standard operational investigation workflow`. [Wazuh local rules](../../wazuh/rules/local_rules.xml), [Suricata recon](../../suricata/rules/9000-network-recon.rules)·[auth](../../suricata/rules/9020-auth-bruteforce.rules), [Snort 구성](../../snort/config/snort.lua)·[기본 규칙](../../snort/rules/9100-local.rules)·[recon 규칙](../../snort/rules/9101-recon-syn.rules), 기존 조사·업무 소스와 공개 근거를 포함 | 해당 변경과 근거의 실제 commit 전달. 모든 파일을 새로 배포/실행했거나 전용 튜닝·Release 전체를 승인했다는 뜻은 아님 |
| `619f02c1cb54897dd72a3ac54337387f0499abed` / 2026-11-29 10:25:07 | `docs(suricata): record live auth revision deployment and measured thresholds`. [실행 기록](../04-deployment/AUTH_RULE_LIVE_RELOAD_EXECUTION_2026-11-29.md)·[EV-SURI-017](../../evidence/EV-SURI-017/metadata.md) | 실제 운영 r3 반영과 두 무해 빈도 관측의 기록 전달. Git commit 자체를 배포 명령·실제 인증 실패·새 Snort auth 비교의 증거로 삼지 않음 |
| `f32c39a6c19220c4895dd78e5ebfe786343e465d` / 2026-11-29 10:36:37 | `feat(console): connect registered observation timelines and analyst assessments`. [등록 업무 비교](../../dashboard/investigation_timeline.py)·기존 WorkStore/API/UI와 [실행 기록](../04-deployment/INVESTIGATION_TIMELINE_EXECUTION_2026-11-29.md) | 명시 선택 관측 비교·별도 로컬 의견·보고서 연결 소스 전달. 자동 상관분석·같은 공격·인증된 분석가/운영 승인·튜닝 효과가 아님 |

위 세 commit은 실제 `git show`의 ID·시각·subject와 소스 경로를 읽어 대조했다. 이 문서를 위해 stage·commit·push는 하지 않았다. 새로운 correlation-window 구현이 진행되더라도 이번 근거 집합에는 포함하지 않는다.

## 요구 → 사례·증거 → 원 판정·누락 → 적용 소스 → 전달

아래 요구 ID와 AGENTS 조항은 각 원래 요구의 관련 범위다. 일부 사례의 근거가 존재한다는 사실을 요구 전체 또는 정식 gate의 새 PASS로 치환하지 않는다. `TEST-*`, `TC-*`, 사례 ID와 evidence ID를 서로 같은 ID로 고치지 않는다.

| 승인 요구·절차 | 정확한 사례·기존 근거 | 보존 판정·누락 | 실제 적용 소스·운영 대조 | Git 전달 연결 |
|---|---|---|---|---|
| AGENTS §19 조사14단계·§20 ATT&CK, `TEST-IDS-001`/`TEST-IDS-002`의 관련 패킷·교차 엔진 범위 | `RECON-CASE-20261124-01`; [정찰 조사](../07-investigation/RECON_CASE_INVESTIGATION_2026-11-24.md), [EV-ANALYSIS-003](../../evidence/EV-ANALYSIS-003/metadata.md), [후속 재시험](../07-investigation/RECON_CASE_RETEST_CLOSURE_2026-11-24.md), EV-PCAP-003/EV-SNORT-003 | 승인된 SYN 활동은 **BENIGN**. T1046/Discovery의 관측 근거와 진단 오분류를 분리. 악성 행위자·침해 성공·전체 규칙/공격 catalogue를 확인하지 않음 | Suricata9000005/rev1·진단9000020/rev2, Snort의 같은 보존 음성/양성 PCAP 비교, Wazuh100101/100121와 같은 원문·문서 연결. 각 원 기록의 당시 source/PID/시각 유지 | `0d0449f`의 recon/Snort/Wazuh 및 조사 소스·공개 근거 |
| AGENTS §14·§17·§21의 정상 오분류 수정/정보 보존/양성 탐지 유지 | `diagnostic-20261124`; [EV-TUNE-002](../../evidence/EV-TUNE-002/metadata.md)의 [comparison](../../evidence/EV-TUNE-002/comparison.json)·native apply·같은 EVE replay, EV-WAZUH-003/EV-SIEM-003 | 유효한 진단 이벤트와 당시 정찰/T1046 **FALSE_POSITIVE3건**을 구분. 오분류3→0, 정보3→3, SYN1→1은 기존 실측. 대표 정상 workload·전체 공격셋·전체 E2E 결과는 아님 | 원100101 `^9000`→정확한 recon 범위, 새100121 정보 분류·MITRE 없음. 옛 before/after XML 불변. 후행 현재 XML의 해당 두 node가 보존됨 | `0d0449f` 실제 diff에 두 수정이 존재. 원 evidence의 당시 `no task commit asserted`는 그대로 두고 본 후속 기록으로 연결 |
| AGENTS §13·§19, `TEST-IDS-002`의 같은 PCAP Snort 비교 | `web-sql-20261125`; [웹 조사](../07-investigation/WEB_MARKER_CASE_INVESTIGATION_2026-11-25.md), EV-ANALYSIS-005; `web-sql-20261126-01`; [후속 대조](../07-investigation/WEB_CURRENT_CASE_COMPARISON_2026-11-26.md), EV-E2E-007/008 | 승인된 자체 무해 HEAD 표식의 활동 판정은 **BENIGN**. 같은 TCP 흐름의 Suricata ACK와 Snort HTTP buffer/요청 packet은 다름. SQL 실행·침해·과거 UTF8 FAIL 해결·차단/튜닝 효과를 주장하지 않음 | canonical Snort3.12.2.0/libDAQ3.0.27·`1:9100010:5`; 선택 normal0/SQL1. 후속 사례는 원 EVE의 마지막 LF1개 제외 bytes와 Manager full_log·문서 metadata 대조 | `0d0449f`의 Snort 구성/규칙·분석 소스. native 적용은 각 원 evidence가 증명하며 commit의 존재로 대신하지 않음 |
| AGENTS §13·§17의 기본 Snort 구성·같은 입력 재검증 | [EV-SNORT-009](../../evidence/EV-SNORT-009/metadata.md), [기본 경로 배포](../04-deployment/SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md) | canonical3파일·같은4PCAP/27flow 결과 존재. 역사 실측 normal/SQL2flow와 합성25flow를 구분. 합성 XSS/LFI/JNDI를 운영 공격으로 승격하지 않음 | `/usr/local/etc/snort/snort.lua`, 인접 defaults, `rules/9100-local.rules` 최초 배포·native `-T`·경로 override 없는 offline 결과. 전체 catalogue/일반 rule 동등성은 미인수 | `0d0449f`의 canonical Snort source 전달. 기존3파일/원PCAP·native 출력 hash 유지 |
| AGENTS §12·§17, `TEST-IDS-001`의 선택 auth-volume 경계·운영 source 정합화 | [EV-SURI-016](../../evidence/EV-SURI-016/metadata.md)의 합성14 native/고정12조건과 미정 재전송2행동; [EV-SURI-017](../../evidence/EV-SURI-017/metadata.md)의 새 실제 두 경계 | 합성12조건과 미정2행동을 그대로 유지. 실제 SSH배너4/5와 POST9/10의 대상0/1은 **무해 volume**이며 인증 실패/브루트포스가 아님. 전체 경보0·전체 auth 상관·튜닝·새 Snort auth 비교는 미인수 | runtime `/etc/suricata/rules/9020-auth-validation.rules`를374B/r2→저장소 후보1161B/9020001·9020010 rev3로 한 번 반영. 같은 PID·단회SIGUSR2·reload/52602·failed0·skipped0, 선택 EVE→Wazuh100103/level8·콘솔 연결. 로그 tail에서 원 적용 receipt가 BLOCKED인 사실과 별도 읽기 후행 확인을 모두 보존 | r3 source는 `0d0449f`, 실제 적용/관측 기록은 `619f02c`. 예전 “후보 미배포” 문구를 현재 상태로 반복하지 않음 |
| AGENTS §19의 호스트 인증 조사와 판정 대상 분리 | `INV-AUTH-20261129-01`, 업무`2e236805-04ad-450c-94fb-2759323cb68b`; [호스트 조사](../07-investigation/INV-AUTH-20261129-01.md), EV-INTEL-021 및 후행 EV-INTEL-026 | 정상→단일 실패→정상3건. 시험 활동 **BENIGN**, Wazuh5760 실패 분류 정확, 호스트 침해 **UNRESOLVED**. Raw EVE/PCAP 미수집·동일 Indexer 문서 미대조는 그대로. 후행 auth V2의 로컬 ACCEPT를 원천 승인/전체 AI 품질로 확대하지 않음 | 기본 Wazuh5715/5760, 선택 호스트/Manager 행 대조. 원 업무 NOT_VERIFIED/accepted=false 유지. 별도 source100103 volume과 vendor host authentication 결과를 합치지 않음 | `0d0449f`의 호스트 관측/조사 업무 소스 전달. 후행 모델 proof·검토는 각 원 evidence 범위 |
| 조사 기능의 명시 다중 관측 비교·로컬 분석가 의견; 자동 상관 요구의 대체 아님 | auth SSH 업무`cca10089-ae1e-4bf5-952e-7e2be0123455` rev2와 HTTP 업무`c984b89b-184b-4603-942c-02fe5b14586f` rev1; [EV-INTEL-029](../../evidence/EV-INTEL-029/metadata.md)·[실행 기록](../04-deployment/INVESTIGATION_TIMELINE_EXECUTION_2026-11-29.md) | 두 승인 무해 관측 비교 범위의 별도 로컬 **BENIGN** 의견. 원 context의 NOT_VERIFIED/UNRESOLVED·조치0 유지. 같은 공격·현재 자산 신원·AI 검토·운영 승인이 아님 | 기존 WorkStore 원 행·선택 revision/source hash 결속과 별도 timeline. 보고서/재열기·다운로드 범위만 원 기록에서 확인됨 | `f32c39a` |

## 여전히 필요한 승인 매핑과 전체 인수

[ANALYSIS 요구 추적성 검토](ANALYSIS_REQUIREMENT_COVERAGE_2026-11-29.md)의 분리를 유지한다. 그 문서의 읽기 기준은 `d66a409…`였으므로 이후 `619f02c`/`f32c39a`가 전달한 실제 결과를 위 표로 덧붙였으며 원 문서의 당시 기록은 수정하지 않는다.

- **ANALYSIS 필수 집합:** 정식 entry의 “full approved investigation”에 필수 사례/TC ID·분모·제외 범위를 잇는 승인 매핑이 없다. 위 개별 조사들이 존재한다는 사실은 인정하되 대표4영역이나 E2E7개 전체를 에이전트가 새 ANALYSIS 정의로 선택하지 않는다. 근거 있는 UNKNOWN/UNRESOLVED는 조사 결론일 수 있으며 모든 DB 로그·침해 성공을 알아야만 해당 사례가 존재하는 것은 아니다.
- **정의/목록 공백:** `FR-XCORR-001`의 `SCN-12` 정의/시험 대응, 시험계획의 P0총45개와 최종 열거 P0 30개 사이 정확한 목록, 요구·구현계획·시험계획 사이 우선순위 차이의 적용은 승인된 명시 매핑이 필요하다. 빠진 ID를 유사한 기능으로 채우거나 P1 표를 이용해 전체 요구를 삭제하지 않는다.
- **TUNE 전체 범위:** 진단 before/after·정상/양성 보존·source commit의 한정 근거는 위와 같이 연결됐다. 이것만으로 전체 승인 조사 선행/대표 workload·공격 catalogue/모든 tuning 범위가 충족됐다고 판정하지 않는다. 불필요한 규칙 변경을 만들거나 정확한 단일 host 실패 분류를 오탐으로 바꾸지 않는다.
- **E2E와 Portfolio:** 아래 실제 미인수를 유지한다. 예전 모든 작업을 다시 실행하거나 원문 저장·재조회 인수를 독립 조사 기능의 선행조건으로 추가하지 않는다. 미승인 ADR018을 활성화하거나 현재 Wazuh Indexer를 별도 Elasticsearch 전체ECS 저장과 같다고 간주하지 않는다. legacy 포트폴리오의 COMPLETE·전면 gateway/DLP 구현 주장은 해당 소스와 실제 경로 증거 없이 Release 근거가 될 수 없다. 최근 표준 소스 전달·제한 비밀 검토의 근거도 그 범위로만 인정한다.

### TC-E2E-001–007에서 이 자료가 대체하지 못하는 것

| 원 시험 ID | 남아 있는 전체 경로·필수 산출물 |
|---|---|
| `TC-E2E-001` | 같은 run의 scan/EVE/색인→15분 자동 상관 인시던트→AI5항목/T1046→UI와 전 과정15초 미만·사실 오류0. 날짜가 다른 단일 조사·모델 출력으로 그 지연/통합을 계산하지 않음 |
| `TC-E2E-002` | 주입→실제 gateway403→backend 도달0→AI 이벤트·감사 적재와50ms/감사100%. 관측 prompt의 데이터 태깅·출력 의미검사를 전체 인라인 경로로 대체하지 않음 |
| `TC-E2E-003` | 합성 PII/Secret→가명화→실제 모델→허용된 복원/UI와 디스크·인덱스 누출0. 공개 응답 비노출이나 사용자 SHA만으로 DLP 전체 왕복을 인수하지 않음 |
| `TC-E2E-004` | 역할 JWT→RAG ACL 사전필터→비인가 검색0→모델 안전 응답·감사. 검토 지식2문서/선택 인용은 이 사용자별 전체 경로와 별도 |
| `TC-E2E-005` | 정책/티켓·서명/Nonce1회→실제 gateway 룰→3600초 TTL 복귀·replay/rollback 결과. 로컬 AI ACCEPT/후보 게시를 사람의 운영 승인·집행으로 바꾸지 않음 |
| `TC-E2E-006` | 지정 AI/gateway 장애 구간의 scan/SSH 시험 투입량·수집·색인/UI와 손실0/중단0의 분모. 모델OFF 보존 보고서 읽기만으로 증명하지 않음 |
| `TC-E2E-007` | 동일 run의 정찰·웹·SSH·AI주입·RAG인출5원천을15분 안에 단일 CRITICAL95 인시던트→AI→승인→차단으로 연결한 전체 근거. 서로 다른 보존 사건을 실제 단일 공격으로 합치지 않음 |

위 항목은 현재 이 자료로 인수할 수 없는 경로와 산출물이다. 관련 소프트웨어가 전혀 없다고 일반화하거나 이번 문서 작성 중 시험을 실행한 결과로 표시하지 않는다. 합성 데이터가 허용된 시험은 합성으로 실행·기록할 수 있으며 실제 개인정보·악성코드·외부 공격을 새로 수집할 필요가 없다.

## Phase Result

Phase: 기존 Core 조사·튜닝·운영 source와 후행 Git 전달의 요구 대응 기록.

Status: **BLOCKED — 정식 전체 인수와 필수 집합/전체 E2E는 이 문서로 승격하지 않음. 기능 PASS 주장0.**

Completed: 기존 진단 튜닝 source의 실제 commit 존재와 auth r3의 후행 운영 적용, 웹/정상/합성 Snort 범위·보존 조사 및 timeline의 전달을 정확한 사례·source·commit에 연결했다. 해소된 `NOT CREATED`/미배포 항목과 실제 미인수를 분리했다.

Runtime Values: 새 관측0. 위 PID·규칙·시간·판정은 각 원 실행 기록의 당시 값이며 현재 전체 서비스 건강으로 재진술하지 않는다.

Tests: 새 시험0. VM·서비스·API·모델·트래픽·새 검증 도구0. 기존 문서·공개 증거·Git 객체 읽기만 수행했다.

Evidence: 위 기존 EV-ANALYSIS-003/005, EV-TUNE-002, EV-SNORT-003/009, EV-E2E-007/008, EV-SURI-016/017, EV-INTEL-021/026/029와 실제 세 commit. 원 증거·상태·이전 FAIL 변경0.

Issues: ANALYSIS 명시 집합/SCN-12/P0목록의 승인 매핑, 전체 tuning coverage와 위 E2E7개 전체 경로·Portfolio 최종 인수 미완료.

Changes: 이 새 문서1개만 작성. 정식 원장·옛 sealed 증거·소스 코드·권한·아키텍처·버전 변경0.

Git: main. 위 세 commit의 객체를 참조했으며 이 작업의 stage·commit·push0.

Gate: GATE-ANALYSIS-01 / GATE-TUNE-01 / GATE-E2E-01 / GATE-PORTFOLIO-01.

Result: 정식10 PASS/4 BLOCKED 불변. 개별 근거 연결을 전체 gate 정의 축소나 새 runtime PASS로 사용하지 않는다.

Next Phase: 승인된 필수 인수 ID/분모를 명시적으로 연결하고, 위 미인수 경로의 실제 구현·필수 확인만 순서대로 진행한다. 이미 확보한 진단·웹·auth 증거와 실제 source commit을 반복해서 새로 만들지 않는다.
