# DESIGN-ISSUE-005 — EVE 원문과 Wazuh full_log 표현 차이

Date: 2026-11-25 (Asia/Seoul)  
Status: **BLOCKED — event.original 매핑·실제 원문 보존 인수 전**  
Decision: **KEEP_BASELINE**. 원문 보존 요구를 완화하지 않는다. 이 기록은 아키텍처·Agent·Manager·규칙·버전을 변경하지 않는다.

## Original Design

[공식 구현계획 38절](../04-deployment/10_IMPLEMENTATION_PLAN.md#38-raw-event-preservation-원칙-eventoriginal), [LLD 18절](../03-design/08_LOW_LEVEL_DESIGN.md#18-parser-specification), [HLD 13절](07_HIGH_LEVEL_DESIGN.md#13-raw-event-preservation-architecture)은 최초 원시 문자열을 `event.original`에 불변 보존하도록 요구한다. 원시 로그 위치·오프셋, PCAP SHA와 벤더 식별자도 별도로 보존한다. [AGENTS.md](../../AGENTS.md)는 같은 Suricata 이벤트의 Agent→Manager→Indexer→Dashboard 경로 추적을 요구한다.

이 문서들은 `Wazuh.full_log`를 `event.original`로 직접 지정하지 않는다. 같은 이벤트 식별·필드 동등성과 원시 문자열 보존은 각각 검증해야 한다. [ADR-013](ADR-013-VMWARE-WORKSTATION-PLATFORM.md)과 [ADR-014](ADR-014-CONTROLLED-WEB-EGRESS.md)은 이 요구를 변경하지 않는다.

## Observed Problem

승인된 Lab의 정적 파일에 무해한 SQL 표식 HEAD를 한 번 전송했다. 실제 원본 PCAP과 EVE의 SID9010001 rev3 한 건을 연결한 뒤, Manager에서 Agent001 / rule100102 / level10 / alert ID `1795562413.2404187` 한 건을 수집했다.

| 항목 | 실측 |
|---|---|
| EVE 원문 | LF 포함1,301B, LF 제외1,300B |
| Manager 선택 원문 행 | 3,435B |
| Manager `full_log` UTF-8 | 1,304B |
| EVE top-level `flow_id` 토큰 | `1632104176930560` |
| Manager `full_log`의 해당 토큰 | `1.63210417693056e+15` |
| 같은 토큰 밖의 UTF-8 prefix/suffix | 정확히 일치 |
| JSON 숫자의 비교 | binary float를 사용하지 않은 Decimal에서 동일 정수 |
| Manager `data.flow_id` | 문자열 `1632104176930560.000000`, 같은 정확한 정수 |
| 최초 엄격 비교 | **FAIL — 원문 UTF-8 불일치**. 최초 수집·결합 보고서는 BLOCKED로 보존 |

EVE의 LF 제외 SHA256은 `d127f06ed926ffc3c68baa73006207bb21c99fd832b3d296d63096bca98eed5b`, Manager `full_log` SHA256은 `b4431f6a958bdb1315c7b3cf729936bbd89cac020291c9db9d0cdc904cf4626f`다. 값이 동등해도 두 원문이 동일하다는 판정을 내리지 않는다.

Root의 실제 Manager 수집 보고서 SHA는 `e8d1e1b32a84744028bf867df9fca97a53a85216ecc5109a43581bb9aed0e04e`, 독립 로컬 표현 진단은 `83e8f300243818fa9727008fb22b1ce2c855eb8682835da5a4e4bf9cfbae7c23`이다. 원시 문자열과 PCAP은 [선별 실측 증거](../../evidence/EV-E2E-005/metadata.md)에서 각각 보존·참조한다.

## Root Cause

직접 확인된 원인은 **관측된 두 JSON 문자열의 top-level 숫자 표현 차이**다. 어느 Agent/Manager 내부 함수나 전송 구간에서 재직렬화됐는지는 **NOT VERIFIED**다. 이 한 사건에서 숫자값이 정확하다는 결과를 모든 flow ID의 정밀도 보존으로 일반화하지 않는다.

## Proposed Change / Requirement Impact

현재 단계에서는 운영 설정을 바꾸지 않는다. 별도 한정 진단으로 다음을 검증할 수 있다.

1. 원본 EVE와 Manager 행을 각각 원래 바이트·SHA·위치로 보존한다.
2. 중복 JSON key, 비유한 수, 부정확한 정수 변환을 거부한다. 정확한 top-level `flow_id` 토큰 하나의 표현 차이만 허용하고 다른 모든 바이트가 같은지 검사한다.
3. Manager→Indexer·Dashboard API에서는 실제 Manager `full_log` 문자열과 문서 ID를 정확히 대조한다.
4. 결과에 `raw_utf8_equal=false`, 엄격한 원문 일치 **FAIL**, 같은 이벤트 식별의 한정 결과를 따로 기록한다.

이 진단은 `event.original` 요구 충족·전체 SIEM·E2E·Release PASS를 대신하지 않는다. 후속 구현은 원본 EVE 수집 경로와 실제 `event.original` 매핑·저장·재조회 경계를 확인해야 한다. `full_log`를 원본 EVE로 재명명하거나 JSON을 다시 직렬화해 원본으로 주장하지 않는다.

## Security / Migration / Test Impact

VMware4VM·3zone, 주소, 무L3 passive sensor, Default Deny와 고정 버전을 유지한다. 재송출·이벤트 주입·Agent/Manager 재설정·서비스 재시작은 이 진단에 필요하지 않다. 별도 원문 SHA 보존만으로 상위 설계의 `event.original` 의무를 면제하지 않는다.

아키텍처 변경: 없음. 이 관측·한정 진단 자체에 새 ADR은 필요하지 않다. 후속 매핑·수집 구현을 바꾸는 경우에는 해당 설계 영향과 검증·원복을 먼저 문서화한다. 이 문서는 그러한 변경을 승인하지 않는다.

Gate: **원문 동일성 FAIL / event.original 실제 인수 BLOCKED / 전체 SIEM·E2E·Final Release BLOCKED**. 같은 이벤트의 제한된 전달 관측은 별도 증거 범위로만 보고한다.
