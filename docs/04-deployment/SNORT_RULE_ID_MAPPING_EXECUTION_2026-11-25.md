# Snort rule ID 매핑 실행 — 2026-11-25

## Phase Result

Phase: 기존 Snort parser의 compound/scalar rule ID 해석·일치 검증

Status: PASS

Scope: [EV-REPO-018](../../evidence/EV-REPO-018/metadata.md)의 동결 코드·로컬 회귀 한정. 실제 웹 PCAP의 새 native 대조·전체 SIEM/E2E 인수는 별도다.

### Completed

- native `rule=gid:sid:rev`의 세 decimal component를 uint32로 해석한다. 함께 제공된 scalar ID는 독립적으로 유효하고 compound와 일치해야 한다. 잘못된 타입·범위 초과·표현 충돌을 다른 표현으로 가리지 않는다.
- `rule`이 없는 legacy profile은 명시된 SID를 요구한다. 키가 없는 gid/rev의 기존 기본값1만 호환 규약으로 유지하며, 이를 native 관측 값으로 주장하지 않는다.
- 명시된 wire zero·builtin ID는 보존하고 custom SID 대역을 모든 event의 ingest filter로 사용하지 않는다. ID 구문·일치는 구성된 signature의 유효성이나 실제 rule load/detection의 단독 증거가 아니다.
- 원문·SHA·offset·시각·출처 및 기본 원문 비노출을 유지한다. 오류 record는 기존 private callback으로 진단하고 다음 정상 record로 복구한다. 영속 DLQ 구현으로 확대하지 않는다.

### Runtime Values

Root의 실제 로컬 시험은2026-11-25 02:04:05–02:04:15 UTC(한국11:04)에 실행됐다. native Snort 실행이 아니라 Python parser·소비자 회귀다. 승인 VMware/passive 구조·주소·고정 보안 제품 버전은 이 변경에서 유지했다.

기존 [EV-SNORT-006](../../evidence/EV-SNORT-006/metadata.md)의6행에는 원래부터 scalar gid/sid/rev와 compound rule이 함께 있었고 서로 일치했다. 기존 parser가 그6행의 SID를0으로 읽었다고 주장하지 않는다. 원본은 합성 PCAP의 역사 native 출력이며, compound-only 처리는 구성된 SYNTHETIC 입력으로 별도 시험했다.

### Tests

전용92개와 선택 소비자140개가 각각 **PASS /0 FAIL /0 ERROR /0 SKIP**였다. JUnit `(classname,name)`의 중복 없는 총232개이며, 이전 [source 시각·IP140개](../../evidence/EV-REPO-017/metadata.md)를 다시 더하지 않는다. 두 실행의18개 source/hash map은 실행 전후와 현재 값이 같았다. 해당 제품·전용 test의 Ruff도 PASS다.

회귀는 compound-only/scalar-only·일치/충돌·부분 scalar, 누락 SID·잘못된 타입·uint32 경계·명시 zero, 원문·진단·복구와 역사6행의 하위 호환을 검사했다. 소비자 실행의 in-process TestClient GET5회·mock provider를 실제 모델·VM·native IDS 호출로 세지 않는다. 호출 수0은 검토된 시험 경로 기준이며 OS 네트워크 감시의 측정값이 아니다. Starlette/httpx deprecation 경고1건은 원문 로그에 보존했다.

### Evidence

[EV-REPO-018](../../evidence/EV-REPO-018/metadata.md)은 원본 JUnit·실행 영수증·stdout/stderr·시험 소스 사본·고정 Snort source 문맥·232개 closure·Ruff 관측 전사를 보존한다. Manifest SHA는 `6682f14f72552d7109706a0a0229c32636a03df1325f1dcf6899c31f174c2acd`다. 원본6행의 전체 로그나 PCAP을 새 dataset으로 중복 복사하지 않았다.

### Issues

- 이 로컬 ID 수정은 실제 웹 PCAP의 normal/SQL 탐지 결과나 엔진 동등성의 증거를 대신하지 않는다. 후속 대조의 정확한 profile·rule·PCAP·native 출력과 운영 보존/정리를 별도로 확인한다.
- 기존 protocol/signature 기본값·공통 모델·5-parser·영속 DLQ·실제 저장/조회 인수는 남아 있다.
- [DESIGN-ISSUE-007](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)의 ECS 시간 권위는 SOURCE-OF-TRUTH CONFLICT / BLOCKED다. 이전017의 source 시각 검증과 이번 ID 검증으로 그 결정을 대신하지 않는다.
- [EVE→Manager 원문 UTF-8 FAIL](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)과 전체 SIEM/E2E/Release BLOCKED는 유지한다.

### Changes

기존 `analyzer/parsers/snort_parser.py`의 ID 추출을 신규 `snort_identity.py`로 연결하고 전용 `tests/test_snort_identity.py`를 추가했다. 이 로컬 변경에서는 룰·Lua·VM·주소·서비스·방화벽·정식 gate 원장·기존 봉인 증거를 수정하지 않았다. 별도 native 작업은 해당 실행 기록에서 구분한다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d` 유지.

### Gate

Gate: Snort source ID 및 선택 소비자 로컬 회귀  
Result: PASS —92+140=232개 범위  
Gate: 전체 SIEM/E2E/Release  
Result: BLOCKED

정식 원장9개 최소조건 PASS/5개 BLOCKED와 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`는 그대로다.

### Next Phase

후속 작업으로 보존된 실제 웹 PCAP의 normal/SQL 사례를 고정 Snort에서 대조하는 검증을 진행한다. 이 문서는 해당 실행 결과를 추정하지 않으며, 실제 출력·ID/packet/time·원문·룰과 운영 보존/정리 증거가 확보된 조건만 별도 인수한다. **IMPLEMENTATION IN PROGRESS**.
