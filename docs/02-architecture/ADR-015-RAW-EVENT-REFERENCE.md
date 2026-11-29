# ADR-015 — 원문 record 해시 문자열과 기존 증거 manifest

Date: 2026-11-25 (Asia/Seoul)  
Status: **ACCEPTED — 안 A의 데이터 계약 결정**  
Decision authority: 현재 대화 사용자의 명시적 답변 **“A안 승인: keyword 해시 + manifest (권고)”**.  
Approval receipt observed: 2026-11-25 00:21:35 UTC / 한국09:21:35. 이는 에이전트의 수신 후 확인 시각이며 원 메시지의 정밀한 전송 시각을 추정하지 않는다.  
Proposal history: [ADR 후보015](ADR-CANDIDATE-015-RAW-EVENT-REFERENCE.md), SHA `382d7b1f54ef003ba592e2c6f2b69b1ab7a057a35a766a53ca6a462999044525`. 후보 원문은 DRAFT 이력으로 보존한다.  
Issue: [DESIGN-ISSUE-006](DESIGN-ISSUE-006-RAW-EVENT-REFERENCE-WIRE-SHAPE.md).  
Implementation / actual storage / query acceptance: **BLOCKED — 개별 구현·검증 필요**.

## 승인 결정과 우선순위

`aegis.raw_event_ref`의 wire 타입은 **keyword 문자열**이다. 새로 생성하는 정규화 이벤트의 값은 정확히 `sha256:`와 입력 record 전체 bytes의 소문자 SHA256 64hex를 연결한71 ASCII bytes다.

원문 위치·byte offset·길이·관측 파일 identity와 보관 사본의 위치는 기존 evidence 방식의 **별도 manifest**에서 이 digest 키로 연결한다. 같은 bytes가 여러 번 관측되면 하나의 내용 key 아래 여러 관측을 유지한다. hash를 사건 ID나 발생 횟수 대신 사용하지 않는다.

이 결정은 Schema05의 keyword/MUST 표와 객체 예시 사이의 충돌을 해소한다. 44절의 구조화 정보는 wire 필드에 넣는 객체가 아니라 manifest의 참조 metadata로 정합화한다. 기존 `pcap:path#pkt` 예시는 원본 record hash로 간주하지 않는다. PCAP 전체 SHA·packet reference는 별도 근거다. 이 좁은 범위에서 이전 스키마의 상충 표현과 DESIGN-ISSUE-006의 미결정 상태를 대체한다.

## 원문과 hash 범위

- digest는 실제 reader 입력 **한 record 전체 bytes**를 대상으로 한다. UTF-8·앞뒤 공백·LF/CRLF/EOF framing과 숫자 표기를 포함한다. `strip()`·JSON 재직렬화·정규화 뒤의 값으로 원 ref를 만들지 않는다.
- `event.original`은 승인된 최초 원문 보존 의무를 그대로 따른다. wire ref나 manifest가 존재한다는 이유로 생략하지 않는다. 원래 LF 포함/미포함 등 실제 framing을 명시하고 서로 다른 bytes의 hash를 혼용하지 않는다.
- reader가 본 로컬 입력, retained artifact, 알려진 upstream reference를 구분한다. 현재 host의 offset/inode를 과거 guest 값으로 소급하지 않는다. 미관측·미검증 값은 그대로 남긴다.
- artifact가 여러 record를 포함하면 전체 artifact hash와 해당 record의 offset/length/hash를 각각 검증한다. 같은 사건의 EVE와 Manager 행은 다른 원문·다른 hash일 수 있다.
- [DESIGN-ISSUE-005](DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 EVE/Manager UTF-8 FAIL은 이 결정으로 해소되지 않는다. Manager full_log를 최초 EVE로 재명명하지 않는다.

## 승인된 데이터 분류와 접근 통제 유지

원문 보존·반출은 기존 [보안정책](06_AI_SECURITY_POLICY.md)·Schema45–46절·구현계획38절의 PII 예외를 따른다. RESTRICTED secret은 원문 저장 금지·DROP/HASH를 우선 적용한다. CONFIDENTIAL PII는 승인된 마스킹 표현의 별도 hash·policy 참조를 기록하고 원래 bytes와 같다고 주장하지 않는다. wire digest의 형식 승인은 원문 열람·저장 권한이나 DLP·마스킹 완료가 아니다.

기본 UI/API/AI 출력에 원문을 자동 추가하지 않는다. 내부 manifest도 승인된 저장 root·접근 통제·보존 정책 안에서만 읽고 쓴다. 입력 source_path를 원격 fetch·shell 명령·무제한 파일 열기 지시로 해석하지 않는다.

## 구현·마이그레이션·원복

새 service·DB·VM·CIDR·port는 추가하지 않는다. VMware4VM·3zone, passive 무L3 sensor와 고정 Suricata/Snort/DAQ/Wazuh 버전은 유지한다. 기존 evidence 파일·manifest 방식 안에서 adapter와 보관·resolver를 구현한다.

기존 raw_event_ref 문자열·원문·manifest·mapping을 읽기 전용으로 확인한 뒤 새 규약을 적용한다. 원문이 없는 legacy 값에서 record hash·원천 위치를 발명하지 않는다. 기존 index·증거·로그를 제자리 덮어쓰기·삭제하거나 Manager/EVE에 재송출하지 않는다. 실패 시 신규 adapter/write 경로만 중단하고 검토된 직전 코드·read 경로로 되돌리며 실패 receipt·신규 보관 사본도 보존한다.

구현 검증은 원문 bytes/SHA roundtrip, 다른 framing·변조·잘못된 digest·허용 경로 밖 접근 거절, 동일 내용의 복수 관측, 원천/사본 참조 구분, 접근/PII 통제와 실제 ECS 저장·재조회·소비자 회귀를 각각 포함해야 한다. 이전 reader59개 로컬 회귀가 이 전체 인수를 대신하지 않는다.

## 현재 판정

wire 타입 **결정 완료**. Source-of-truth 충돌은 이 결정 범위에서 해소됐다. 구현·보관/resolver·실제 ECS 저장·재조회는 별도 검증 전 **BLOCKED**다. 전체 SIEM/E2E/Release와 기존 원문 FAIL·정식 gate 원장은 변경하지 않는다.
