# 원천 시각·IP 엄격 검증 실행 — 2026-11-25

## Phase Result

Phase: 기존 EVE/Snort 파일 parser의 source timestamp·필수 network IP 검증

Status: PASS

Scope: 아래 동결 코드·로컬 회귀. 전체 공통 모델·5-parser·ECS writer·배포된 IDS/SIEM의 인수가 아니다. 승인 VMware 구조·주소·고정 보안 제품 버전을 유지했다.

### Completed

- 누락되거나 잘못된 원천 시각을 현재시각으로 바꾸던 처리를 제거했다. 명시 offset이 있는 지원 ISO 입력을 UTC로 변환하며 naive·잘못된 날짜·정밀도 초과·알 수 없는 negative-zero offset을 거부한다.
- native Snort의 정수 `seconds`와 표시된 6자리 microseconds로 원래 packet epoch를 복원한다. 표시 달력은 timezone 설정에 따라 달라질 수 있으므로 형식·범위만 검사하며, 연도·timezone을 추정하지 않는다. 현재시각 ±10분 필터는 이 offline source parser에 적용하지 않는다.
- 필수 source/destination IP는 명시된 IPv4/IPv6 literal만 받는다. 누락값을 `0.0.0.0`으로 만들지 않으며 명시된 unspecified 주소는 보존한다. CIDR·hostname·zone ID·잘못된 타입은 거부한다. EVE 별칭은 primary 부재 때만 사용하고, 둘 다 있으면 유효성·동등성을 확인한다.
- 잘못된 입력의 전체 원문·SHA·길이·offset을 기존 private 오류 callback으로 보존하고 다음 정상 기록으로 복구한다. 기본 로그·alert 출력에 새로운 원문을 노출하지 않는다. 영속 DLQ를 구현했다고 주장하지 않는다.

### Runtime Values

로컬 `.venv` Python3.13.14, 기존 Ruff0.16.4를 사용했다. 신규 설치·업그레이드·VM/service 설정 변경은 없었다. 최종 source SHA는 helper `dc8f5395ff127e1539995e2ba04bcf802d6f1ff32bb43559d37448d7a148541f`, EVE `251dbf13ad48beed3e576c7b301665b35ddc6049cddaeaaff3a4fa1f060abb91`, Snort `e96ab0e1a537abca181e7540c6339f88022eed8ccd83c8406cb91c3fe1ed0e04`이다.

보존 EVE의 source 시각은 `2026-11-24T23:20:13.448538Z`다. 과거 native Snort 출력은 SYNTHETIC PCAP을 실제 엔진으로 처리한 결과이며, 첫 record의 `seconds=1600000080`과 분수초를 `2020-09-13T12:28:00.030000Z`로 복원했다. 이번에 엔진을 새로 실행한 것이 아니다. 원래 JSON에 출처 선언이 없으므로 두 기록 모두 기존 parser 분류 UNKNOWN을 유지하며, 파일 위치만으로 RUNTIME을 부여하지 않는다.

### Tests

- 보존된 수정 전 parser 소스를 실제 Python으로 실행한 합성 probe11개에서 strict 목표 기준 FAIL을 확인했다. 누락/오류 시각·IP·naive 입력을 받거나 native2020 시각을 실행 시각으로 대체했다. 기존 봉인 증거를 수정하지 않았다.
- 최종 전용 회귀 **80 PASS /0 FAIL /0 ERROR /0 SKIP**와 기존 소비자5파일 **60 PASS /0 FAIL /0 ERROR /0 SKIP**를 순서대로 실행했다. 두 suite는 중복 없는 총140개다. 각 실행 전후19개 source/dependency/evidence SHA는 동일했다.
- ISO offset·microsecond·시간 범위 초과, Snort UTC/지역 표시와 epoch 분리·타입/범위, IPv4/v6·별칭·unspecified literal, 오류 원문/offset 보존·복구·기본 로그 비노출과 두 역사 원문의 해시를 검사했다.
- 기존 missing-timestamp ID 시험은 정상 시각의 안정 ID 시험과 missing-time 거부 시험으로 분리했다. 손상 로그의 IP 누락 행은 정상 경보로 세지 않고 원문 진단을 확인한다. 이전 기대2개를1개로 바꾼 이유를 source 계약과 연결한다.
- 초기80+60 통과 뒤 helper lint 세 항목을 정리하고 최종80+60을 다시 통과했다. 이를280개로 합산하지 않는다. 최종 제품3파일·신규 test의 Ruff도 통과했다.
- 소비자 시험에는 in-process TestClient GET5회와 mock/capturing provider가 포함된다. 실제 모델·게스트·native IDS·SIEM 호출0은 검토된 시험 경로 기준이며 OS 네트워크 모니터의 측정값이 아니다.
- 소비자 실행의 Starlette/httpx deprecation 경고1건은 원문에 보존했다. 관련 라이브러리를 자동 업그레이드하지 않았다.

### Evidence

[EV-REPO-017](../../evidence/EV-REPO-017/metadata.md)에 최종 JUnit·receipt·source snapshots·수정 전 실패와 고정 Snort 소스 근거를 연결한다. private `runtime/strict-coordinates-2026-11-25/`의 `legacy-probe-01.json`, `narrow02.*`, `consumers02.*`, 각 receipt·preimages·변경 diff를 보존한다. 이전 [원문 보존59개](../../evidence/EV-REPO-015/metadata.md)·[보관43개](../../evidence/EV-REPO-016/metadata.md)는 각각 그때의 범위로 유지한다.

### Issues

- [DESIGN-ISSUE-007](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md): 승인 문서의 ECS `@timestamp` 발생/수집 시각 설명이 상충한다. 실제 writer/time-window mapping은 SOURCE-OF-TRUTH CONFLICT / BLOCKED다. 이번 기존 `NormalizedAlert` source parser 수정은 그 결정을 대신하지 않는다.
- Snort 기본 Lua의 fields에는 `seconds`가 없다. 그 yearless-only 기록은 현재연도로 보충하지 않고 거부한다. logger 구성 변경·native 재배포는 이번에 수행하지 않았다.
- native 지원 표시는 `MM/DD-HH:MM:SS.ffffff`다. 다른 year 표기·epoch-only 입력과 timezone-naive ISO는 지원 인수가 아니다. 입력의 실제 기원을 parser가 인증하지도 않는다.
- 기존 protocol/SID/signature 기본값, native Snort `rule` 복합 ID 매핑, 전역 모델 timestamp default와 승인 공통 모델/5-parser는 남아 있다. 이 결과를 전체 네트워크 tuple·native alert 정규화 완료로 확대하지 않는다.
- [EVE→Manager 원문 UTF-8 FAIL](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md), 실제 ECS 저장/조회·GUI·조사/튜닝·전체 SIEM/E2E/Release BLOCKED는 유지한다.

### Changes

제품은 `analyzer/parsers/coordinates.py`와 기존 EVE/Snort parser만 변경했다. 신규 전용 test와 기존 두 test의 엄격한 기대값·문서를 갱신했다. model·rule·Lua·서비스·주소·원본 PCAP·봉인 증거·정식 gate 원장은 변경하지 않았다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`, 기존 작업 변경 보존.

### Gate

로컬 source 시각·필수 IP 및 선택 소비자 회귀: PASS. 이전 원문 일치: FAIL 유지. 실제 ECS 저장/시간 의미·전체 SIEM/E2E/Release: BLOCKED. 정식 원장9개 최소조건 PASS/5개 BLOCKED와 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`는 그대로다.

### Next Phase

native Snort 복합 rule ID와 나머지 source 기본값을 검토하고, 같은 실측 웹 PCAP의 고정 Snort 검증·실제 GUI·조사/튜닝을 이어 간다. ECS writer는 시각 권위와 기존 저장 경계의 결정·인수 후 연결한다. **IMPLEMENTATION IN PROGRESS**.
