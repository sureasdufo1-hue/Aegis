# 현재 reader 재검토와 새1건 조사 연결 범위

Date: 2026-11-26 KST. 사용자 요청: reader 만료·허용 범위를 정리하고 새 실측1건을 기존 조사에 연결한다.

**후속 결과:** [실행 기록](CURRENT_READER_AND_CASE_EXECUTION_2026-11-26.md)·[E2E007](../../evidence/EV-E2E-007/metadata.md)에서 해당23-leaf permission과 새1건의 실제 현재→조사/보고서를 한정 PASS로 인수했다. 아래 BLOCKED/미materialized 서술은 적용 전 검토 시점의 이력이다.

## 관측과 적용 전 권고

기존 application 검토기한 `2026-11-26T00:00:00Z`는 경과했다. backend 계정/암호의 자동 만료는 아니다. TLS CA/hostname/고정 leaf를 확인한 관리 GET으로 기존 role·mapping과 reader sole role/빈 backend roles를 관측했다. 실제 `.26` concrete index의 존재·UUID도 관측했다. 이 준비 단계의 security mutation/data write는0이다.

| 구분 | 기존 | 이번 명시적 범위 |
|---|---|---|
| 계정/role/mapping | 기존 reader 한 개, sole metadata role | 같은 식별자·비밀번호·mapping 재사용. 새 user/own_index 변경 없음 |
| backend index | `wazuh-alerts-4.x-2026.11.24`, `.25` | 기존2개 permission은 보존. 실제 UUID를 재확인한 `wazuh-alerts-4.x-2026.11.26`만 별도 permission으로 추가 |
| FLS | 기존 index2개의 관측 scalar24 | 기존24는 보존. 새 index는 기존 CORE23개 leaf만, 실제 mappings의 scalar 여부 확인 후 적용. UA/raw/payload 부모 권한 추가 없음 |
| DLS/행위 | Sensor001/name·Manager·decoder·EVE경로·alert6조건, GET/Search | 그대로. cluster/tenant/쓰기 권한 없음 |
| 새 application query | 이전 review 만료로 차단 | 오늘 index 하나만 명시 조회, 최근15분·최대100·5초 cache·60초 freshness·수동 요청 유지 |
| 새 application review | 만료 `11-26 00:00Z` | 동일 일일09:00 KST 검토 주기의 **`2026-11-27T00:00:00Z`**까지만. 자동 연장·새 날짜 wildcard 없음 |

`.26`의 현재 field-caps는 일부 기본 필드만 materialize됐고 Suricata CORE 전부가 아직 관측되지 않았다. 새 실제 표식 이벤트가 해당 필드를 만들면 exact CORE23개 mapping을 다시 읽고, object/nested·미매핑이 있으면 새 권한 적용을 중단한다. API가 반환하는 중간 object 목록을 FLS grant로 사용하지 않는다.

첫 role 대조는 server의 빈 `masked_fields=[]` 메타데이터를 요청 body와 비교해0변경으로 중단했다. 후속은 기존 validator와 같은 exact permission 필드 대조로 이를 분리했다. field-caps의 중간 object 목록을 scalar grant로 오인하지 않도록 원 관측·중단도 보존한다. 이전 실패를 PASS로 바꾸지 않는다.

## 변경·복구

적용 직전에 role 전체 hash·mapping hash·index UUID·FLS/DLS를 재확인하고 intent를 보존한 뒤 해당 role의 `index_permissions`에 오늘23-leaf entry만 한 번 추가한다. server409/불확실 응답에는 자동 재시도하지 않는다. 사후 role 전체가 예상한 한 entry 추가 외에 같아야 한다. API의 client-side read-check는 완전한 CAS가 아니다.

원문/packet 강제 projection 비노출·미허용 index/관리 거부·최신 metadata source 조건을 기존 reader로 실제 확인한다. 기존 문서를 수정하는 쓰기 probe는 하지 않는다. 새 preview만 명시 주입하며 admin으로 data-reader를 대체하지 않는다.

복구는 새 preview/주입을 먼저 중단하고 현재 role hash가 이번 적용 후 기록과 같은 경우에만 새 index permission 한 entry를 제거한다. 기존 role/user/mapping/own_index를 삭제하거나 과거 preimage 전체를 덮어쓰지 않는다. 새 관측과 실패 자료는 보존한다.

## 새 실측과 조사 연결

기존 승인 Lab HTTP 표식·paired PCAP·EVE collector를 재사용한다. 고정 capture가 요구하는 최신 자원·VM 저장소·원래 full network guard·패시브 monitor·VALIDATION/ONLINE 복구 조건을 지킨다. 정상/표식 HEAD0/1 대조 외 다른 공격은 추가하지 않는다. suricatasc binary를 root로 실행하지 않고 이미 구현된 소유권 검증 AF_UNIX 읽기만 재사용한다. 서비스/패키지/네트워크 구조 변경은 없다.

실제 source receipt ±600초, PCAP 무결성/유일 packet/Sensor time/가시성, exact metadata index/doc/hash/flow/SIDrev를 기존 SourceAdmission으로 검토한다. 현재 row는 이 독립 commitment와 명시적으로 같은 보존 case에만 연결한다. 클릭하면 현재 관측과 별도로 보존한 같은 사건의 조사/보고서를 열고, 원 시각을 바꾸지 않는다. 60초/15분/검토기한 만료 시 current row를 비우되 이미 보존한 조사 기록은 남긴다. 과거 사건/UNKNOWN/replay를 현재로 가져오지 않는다.

Status: **BLOCKED — 적용·새 캡처·현재→조사 실제 인수 전의 검토**. 구현/범위 검토와 runtime PASS를 구분한다. 승인 VMware/고정 버전·이전 FAIL·원장9/5·전체 Release BLOCKED 유지.
