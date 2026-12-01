# 새 실측 PCAP의 Snort 검증·14단계 사건 연결 결과

Date: 2026-11-25, Asia/Seoul. [실행 검토서](FRESH_SNORT_CASE_REVIEW_2026-11-25.md)에 따라 기존 canonical 구성으로 두 새 실측 PCAP을 offline 검증하고 보존된 사건 조사에 연결했다. 새 트래픽·VM/망/운영 설정 변경 없이 승인 구조·버전을 유지했다.

## 실제 결과

| 범위 | 실측 | 판정 |
|---|---|---|
| Sensor 사전 상태 | Suricata48708·ONLINE15/finalized/unarmed·원 fullguard, pinned prefix·monitor 무L3, MemAvailable약2.13GiB/guest여유약6.3GB | 해당 사전 관측 PASS |
| 소유 stage/GO | 새 default-02 RUN/unit, source/YAML 복구 사본·단일GO·적용된 자원/RO/PrivateNetwork/capless 경계 | 해당 작업 보호 PASS |
| Native Snort | loader→version→DAQ→-T→normal→SQL, 실제6명령 exit0, 3.12.2.0/DAQ3.0.27, 659=12text+647builtin | 구성/native 실행 PASS |
| 실제 두 PCAP | 각10/총20record 완전 readback, 정상 전체 경보0/SQL1:9100010:5 한 건/기타0, IP/TCP checksum·flow·원문/packet epoch 대조 | [SNORT010](../../evidence/EV-SNORT-010/metadata.md) 범위 PASS |
| 독립 검토 | source13pin·SSH9회 raw·23artifact·실제 HTTP왕복bytes·전후 source/canonical/cache/socket·8parent guard·단일GO/정리164비교 | 비교 범위 PASS, 고유 탐지 시험164개 아님 |
| 소유 작업 정리 | unit not-found/MainPID0·cgroup empty, source 삭제/production action0, 최종 SensorONLINE15 fullguard·SSH종료 | 복원·정리 PASS |
| 실제 보존 case | 원 EVE/paired PCAP/metadata/facts를 매 읽기 재검증, 14단계·보고서·같은 Wazuh 문서·기존3+새1사례 | [ANALYSIS005](../../evidence/EV-ANALYSIS-005/metadata.md) 한정 연결 PASS |
| 자체 화면 | 역사6경보/4사례·현재 해당문서 제외·원수신 시각 유지·oldUTF8FAIL 보존·단계11/13/14 `미확인`·보고서 펼침 | [UI004](../../evidence/EV-UI-004/metadata.md) 범위 PASS |

Source traffic은21:52/21:53 KST이며 native6명령은22:31:47.108256–22:31:48.131737 KST다. 처리/보고 시각을 원 source 시각으로 바꾸지 않는다. 정상 PCAP은1188B/SHA `241a7d538b1b27d6f572219adc26be59d358faa97e607c8f26b85c500044059c`, SQL은1203B/SHA `39e495cf914d63c463826fa447673469bc56d870daa80075b949315a22c15c10`이다.

Snort alert는12:53:14.708196Z·원 capture record4 요청의 payload 일부이며 내부 pkt_num5를 capture ordinal로 사용하지 않았다. Suricata 첨부는12:53:14.710455Z·record8의66B ACK/payload0로 별개다. 같은 흐름을 대조했으며 동일packet/time·엔진 간 지연을 주장하지 않는다. Child behavior_result=BLOCKED는 원래 host verifier 대기 계약으로 보존했고, 실제 탐지 PASS는 host의 전체 원문/PCAP/기대값 검증에 근거한다.

## 실제 사건의 판정과 화면

새 사례는 `web-sql-20261125`, 같은 문서는 `wazuh-alerts-4.x-2026.11.25 / L2LEEqIBdv-_rbnYkCyK`, Manager ID `1795611195.462603`이다. 원 수신 시각 `2026-11-25T12:53:22.053727Z`와 ONLINE 수신 문맥은 유지하고 표시 origin은 HISTORICAL_MEASURED로 구분한다. 이미 현재15분 구간 밖인 사건을 현재로 재승격하지 않는다.

판정은 **BENIGN — 승인된 격리 Lab의 정적 endpoint에 보낸 무해 HEAD 표식 한 흐름만**이다. 판정 작성자는 Codex 증거 기반 분석이며 별도의 사람 승인이나 실제 악성 침해 성공을 추정하지 않는다. 정확한 패턴 탐지를 FALSE_POSITIVE로 부르지 않는다. T1190은 원천 rule metadata이며 공식 기법 매핑·침해 성공·실행되지 않은 차단/격리·튜닝 전후 개선은 미인수다. 같은 flow의 reverse banner 문서는 metadata 후보만 보존하고 독립 raw/packet 인수 전까지 별도 선택 경보로 추가하지 않는다.

새 registry는 trusted local Python 실행기로만 설정하며 HTTP 등록 경로·자동 source discovery·credential fallback을 만들지 않았다. 원 EVE·양 PCAP·metadata·조사 facts의 stable FD/hash를 매번 검증한다. 변조·다른SID/doc결합·unknownID는 고정 오류로 거부한다. 기존 raw-backed3bundle·current collector·reader 권한·asset allowlist는 유지했다. 새 PCAP은 metadata/hash만 표시하고 download URL은null이다.

브라우저 검증에서 기존 JS가 FAIL 외 모든 단계 상태를 `기존 관측 범위`로 표시함을 발견했다. API는 NOT VERIFIED를 정확히 반환했다. 상태 allowlist와 별도 라벨로 수정하고 unknown/PASS 상태는 detail을 거부하도록 했다. 수정 후 실제 새 사례의 ATT&CK/대응/튜닝이 `미확인`이고 규칙 대조·제한 판정·보고서가 열리는 것을 확인했다. 기존 UTF8 FAIL과 전역 runtime_verified=false는 유지했다.

미리보기 교체 중 명령 인용 오류로 소유8866 프로세스만 잠시 종료됐다. 새 직접 작성 실행 파일로 같은 포트를 복구하고 PID30020·127.0.0.1 바인딩·API/브라우저를 확인했다. 기존8865/native Wazuh Dashboard·VM·IDS/SIEM 서비스는 건드리지 않았다. [로컬 화면](http://127.0.0.1:8866/)에서 **보존된 실측 → 조사 작업대 → 새 웹 표식 사례**로 볼 수 있다.

## Phase Result

Phase: Phase13–14의 새 두 PCAP 회귀·Phase22 보존 사례 연결·자체 UI 한정 검증  
Status: PASS — 기록된 범위만 / IMPLEMENTATION IN PROGRESS

### Completed

- 기존 canonical 경로·고정 Snort/DAQ로 실제2PCAP/2flow/20record를 읽고 정상0/SQL1·기타0을 검증했다.
- source/metadata/facts typed pin을 받는 readonly retained registry와 기존 API 연결을 구현했다. 실제14단계 조사·명시 판정·보고서를 추가했다.
- 단계 미검증 라벨 오류를 고치고 실제 브라우저에서 확인했다. 원문/private path/download/현재 승격은 추가하지 않았다.

### Runtime Values

- Snort3.12.2.0/libDAQ3.0.27, canonical3파일 bytes/metadata/hash·12custom/647builtin 그대로.
- Suricata48708/ens38 무L3·원 source/cache/socket/PID 보호·SensorONLINE15/finalized/unarmed/fullguard 유지.
- Native unit: `soc-snort-default-20261125-02.service`, 종료 후 not-found/MainPID0. HTTP response는 실제 HTTP/1.0 200 OK/body0이다.
- Preview: 127.0.0.1:8866/PID30020, 현재 collector의15분/60초·reader 검토기한2026-11-26 09:00 KST 유지. 계정 자동 폐기라고 주장하지 않는다.

### Tests

- Snort job/verifier/실행기 로컬41 passed +5subtests passed(JUnit46entries), retained/API84 passed, JS/shell48 passed. [REPO024](../../evidence/EV-REPO-024/metadata.md)의 각 모의 범위이며 중복 집계하지 않는다.
- 선행 retained 전용43 포함164 회귀와 초기 WindowsPath 시험 결함2FAIL/수정28PASS는 별도 이력이다. API/shell 각1개 기존 Starlette/httpx deprecation warning은 보존했다.
- 실제 native6명령·원문/flow·전후 보호/정리, 실제 pinned case/API, CUA 화면의14단계/미확인 라벨/보고서로 해당 runtime 범위를 인수했다.

### Evidence

- [EV-SNORT-010](../../evidence/EV-SNORT-010/metadata.md), [EV-ANALYSIS-005](../../evidence/EV-ANALYSIS-005/metadata.md), [EV-UI-004](../../evidence/EV-UI-004/metadata.md), [EV-REPO-024](../../evidence/EV-REPO-024/metadata.md).
- [조사 문서](../07-investigation/WEB_MARKER_CASE_INVESTIGATION_2026-11-25.md), 원 traffic/source는 [E2E006](../../evidence/EV-E2E-006/metadata.md)/[PCAP005](../../evidence/EV-PCAP-005/metadata.md). raw/PCAP/credentials는 private ignored runtime에 보존한다.

### Issues

- native Wazuh Dashboard 같은 문서 GUI·전체 원문 event.original 저장·인증/다른 catalogue/공식 ATT&CK·튜닝·전체 SIEM/ANALYSIS/TUNE/E2E/Release는 별도 미인수다.
- 과거 E2E005 원문 UTF8 FAIL을 이번 사례의 비교 PASS로 지우지 않는다. ADR018 미결정·ES/Trial/writer 미활성화를 유지한다.

### Changes

- `dashboard/retained_cases.py`, app의 명시 registry/history/detail 연결, JS 상태 allowlist/라벨과 관련 테스트를 추가했다.
- 기존 구현·README/계획/설계·JS·app preimage와 hash를 private 보존했다. 운영 config/규칙/서비스·VM/망·버전은 변경하지 않았다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음, 기존 미커밋 변경 보존  
SHA: 기준 `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 이2PCAP의 canonical Snort 대조·해당 보존 사례/보고서/자체 UI  
Result: PASS  
Gate: 전체 SIEM/ANALYSIS/TUNE/E2E/PORTFOLIO/Release  
Result: BLOCKED  
Canonical ledger: 기존9 minimum PASS/5 BLOCKED, SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25` 유지

### Next Phase

native Wazuh Dashboard에서 새 SQL 문서와 이전 미확인 문서를 원 시간 구간으로 조회·대조한다. 이후 남은 인증/조사/튜닝 수락 조건을 실제 source·증거·검토된 변경/목적별 commit으로 채운다. ADR018 결정 전 ES/Trial/writer를 활성화하지 않으며, 자체 UI004를 native GUI·원문 저장·전체 gate의 대체로 사용하지 않는다. Core 인수 전 새 AI/RAG/허니팟 도구로 우선순위를 바꾸지 않는다.
