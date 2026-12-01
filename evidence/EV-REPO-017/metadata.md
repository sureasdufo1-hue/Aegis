# EV-REPO-017 — source 시각·필수 IP 검증

Evidence ID: EV-REPO-017  
Requirement: AGENTS9·17·18·24·28; 원천 시각/주소를 발명하지 않고 잘못된 입력의 원문·참조를 보존한다.  
Design: [LLD parser/Normalizer](../../docs/03-design/08_LOW_LEVEL_DESIGN.md), [구현계획](../../docs/04-deployment/10_IMPLEMENTATION_PLAN.md), [ADR-015](../../docs/02-architecture/ADR-015-RAW-EVENT-REFERENCE.md). 승인 VMware/passive/고정 버전 유지.  
Implementation Phase: 기존 EVE/Snort 파일 parser의 source 좌표 검증.  
Test: 최종 narrow02 80 + consumers02 60 = 서로 다른140개, 실패/오류/skip0. 최초01의 같은140개와 과거 reader59·archive43은 합산하지 않는다.  
Scenario: 구성된 SYNTHETIC 입력·mock provider·in-process route와 기존 역사 EVE/합성 PCAP 기반 native Snort 출력의 읽기 전용 로컬 처리.  
Timestamp: 최종 narrow 2026-11-25T01:37:29.316519+00:00–01:37:30.504013+00:00; consumers 01:37:36.930672+00:00–01:37:39.097028+00:00. source event 시각과 이번 processing 시각을 구분한다.  
Component: `analyzer/parsers/coordinates.py`, 기존 EVE/Snort parser·선택 소비자. 새 IDS/VM/SIEM 실행이 아니다.  
Expected: 유효한 source 시각/주소만 정규화, 누락·오류·손실 변환은 거부하고 다음 유효 record를 계속 처리.  
Actual: 최종140/0/0/0, 전후19source SHA 동일. native 지원 형태는 정수 packet seconds+정확6자리 fraction에서 UTC를 얻고 local calendar를 UTC로 추정하지 않는다.  
Result: PASS — 이 source parser 및 로컬 회귀 범위만. 실제 ECS 시간 계약·writer·저장/재조회와 전체 SIEM/E2E/Release는 BLOCKED.  
PCAP: 새 캡처·송출·재생 없음. 기존 [실측 EVE](../EV-E2E-005/metadata.md)와 [합성 PCAP의 역사 native Snort](../EV-SNORT-006/metadata.md)를 여기 다시 복사하지 않는다.  
Rule / Incident / ATT&CK: 새 탐지·침해·기법 판정 없음.  
Git Commit: 새 stage/commit/push 없음. 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d 유지.

## Phase Result

Phase: Strict source timestamps and required network coordinates

Status: PASS — 최종 로컬 시험 범위

### Completed / Runtime Values / Tests

보존된 원본 parser 사본을 별도 Python 모듈로 읽어 합성11사례를 실행한 [legacy probe](legacy-probe-01.json)는 strict 목표11건 모두 FAIL이었다. missing/invalid timestamp와 native yearless timestamp에서 실행 시각을 사용하거나 naive 시각을 허용하고, missing IP에서 `0.0.0.0`을 만들거나 잘못된 IP를 허용하는 실제 동작을 기록했다. 실제 IDS·guest·모델을 실행한 결과가 아니며 이전 EV-REPO-015 증거 원문은 수정하지 않았다.

최종 [source 전용 JUnit](final/narrow02.xml) 80개와 [소비자 JUnit](final/consumers02.xml) 60개는 별도 파일 집합이다. [Root 읽기 전용 closure](parent-validation-closure.json)에서 identity 교집합0·고유140개와19개 source를 대조했다. 누락·잘못된 타입·naive/unknown offset·7자리 이상 fraction·UTC 범위 초과, IP/CIDR/zone·별칭 충돌을 거부한다. native seconds의 bool/float/string/범위 초과와 누락도 거부하고, 유효한 epoch2020을 현재2026으로 바꾸지 않는다. IPv6의 의미는 검증하되 입력 문자열은 유지하며 원문에 실제 있는 `0.0.0.0`/`::`는 누락 기본값과 구분한다.

stream 시험은 실패 record의 full bytes·SHA·길이·offset을 private 오류 callback에 유지하고 다음 정상 record를 처리하는지 확인한다. 기본 log와 alert dump에는 새 원문이 자동 노출되지 않는다. 이 callback은 영속 DLQ가 아니며 전체5-parser·공통 모델 구현을 뜻하지 않는다.

고정 Snort source에서 `seconds=tv_sec`, displayed fraction=`tv_usec`와 calendar의 localzone 선택을 확인한 문맥을 별도 연결한다. [고정 source 문맥](pinned-snort-time-source-context.json) 검토는 설치 runtime의 실제 logger TZ 설정이나 새 native 실행의 증거가 아니다. 지원되는 yearless calendar는 syntax/range만 검증하며 absolute UTC는 정수 epoch와 source microseconds에서 얻는다. 연도·logger timezone·현재시간을 추정하지 않는다. source logger에 seconds가 없는 native record는 원문과 오류를 보존하며 거부한다.

source에 담긴 역사 EVE는 실제 Lab 관측이다. EV-SNORT-006 원문은 native 엔진이 합성 PCAP을 처리한 출력이다. 현재 두 파일을 읽었다고 새 native 실행·실제 공격·RUNTIME 출처를 인정하지 않는다. 두 원문의 현 JSON에 명시된 출처가 없어 기존 parser 판정은 UNKNOWN으로 유지된다. local offset0/FD identity를 원래 guest 값으로 소급하지 않는다.

### Evidence / Changes

[실행 기록](../../docs/04-deployment/STRICT_SOURCE_COORDINATES_EXECUTION_2026-11-25.md)과 현재3product+3test 동결 사본, 최종80/60의 실제 receipt/JUnit/stdout/stderr, 최초01 이력과 legacy11FAIL, source hash 참조 및 실행 분류를 보존한다. Ruff 결과는 Parent 실제 tool 출력의 전사 영수증이며 새 lint 실행으로 꾸미지 않는다. Starlette/httpx deprecation 경고1건을 보존하고 패키지를 업그레이드하지 않았다.

최종 consumer source에는 in-process TestClient GET5회와 mock/capturing AI provider가 있다. 초기/최종 두 consumer 실행의 source 산술은10회이며 server access-log counter가 아니다. 실제 외부/native IDS·VM·Wazuh/Indexer·모델 요청0은 검토된 호출 경로·대역에 근거하고 OS 네트워크 감시나 sandbox 증명은 아니다.

### Issues / Git / Gate / Next Phase

[DESIGN-ISSUE-007](../../docs/02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)의 `@timestamp` 발생/수집/색인 의미 충돌은 향후 ECS writer와 역사 입력 시간창의 별도 BLOCKED다. 이번에는 기존 `NormalizedAlert.timestamp`의 source 값만 검증하고 전체 ECS wire 의미를 결정하지 않았다. 전역 model default·전체 도메인·5-parser/Normalizer·영속 DLQ·실제 index 저장/재조회는 인수하지 않는다.

원래 [EVE→Manager 원문 UTF-8 FAIL](../EV-E2E-005/correlation-and-representation-selected.json)을 유지한다. 로컬 source 좌표·reader 회귀로 실제 SIEM 원문보존이나 새 GUI·조사·튜닝을 승격하지 않는다. 정식 원장 SHA82e249…/9개 최소조건 PASS·5개 BLOCKED도 그대로다.

Branch main, 새 commit/SHA 없음. 다음은 이 시간 계약의 승인 결정과 남은 실제 데이터 경로 인수다. 독립적인 source ID·실측 웹 PCAP의 Snort 검증은 계속 진행할 수 있으며, ECS 시간 계약이 결정되기 전에는 해당 writer·역사 시간창 인수만 BLOCKED로 유지한다. 공개발행 2026-11-25T01:47:31.211358+00:00; 발행 작업의 새 test·제품 import·native·guest·모델 실행은0이다.
