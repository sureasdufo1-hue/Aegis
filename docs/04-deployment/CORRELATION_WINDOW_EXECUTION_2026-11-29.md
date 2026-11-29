# 승인 15분 상관창·CLI 출처 분리 반영

2026-11-29 KST. [EV-REPO-033](../../evidence/EV-REPO-033/metadata.md). 승인 구현계획의15분 교차 상관·LLD의900초 정의와 기존 코드의30/60분 차이를 수정했다. VMware·모델·제품 버전·스키마·판정/조치 승인 경계는 유지한다.

## 원인과 구현

기존 CorrelationEngine 기본값은30분, analyzer CLI·incident HTTP API·dashboard telemetry의 명시 호출은60분이었다. 현재 관제의15분 조회창은 이 상관 엔진 창의 증거가 아니다. 구현계획·LLD·시험계획의900초 정의는 일치했고 이를30/60분으로 바꾸는 승인 ADR은 없었다.

기본15분을 한 상수로 정의하고 세 호출이 이를 사용하게 했다. 같은 source 세션에서 가장 최신 event timestamp를 끝점으로 잡아900초를 포함하고901초 이상 지난 단계를 제외한다. 도착 순서가 역전돼도 근접 사건을 유지하며 만료된 과거 이벤트가 창을 되돌려 이전 단계를 부활시키지 못하게 했다. wall clock·수신 시각으로 원 사건 시각을 바꾸지 않는다.

CLI는 기존에 모든 출처를 하나의 engine에 넣었다. 같은 IP의 합성 scan과 미확인/선언 RUNTIME web가 다단계 후보로 섞일 수 있었다. 기존 API·telemetry처럼 SYNTHETIC/UNKNOWN/RUNTIME 각각의 세션으로 분리하고 출력에 출처·runtime_verified=False를 표시했다. 원 alert·기존 보관 receipt를 변경하지 않는다. RUNTIME 선언도 원천 실측 승인을 뜻하지 않는다.

인시던트 생성 조건·원 스키마·공격 단계 분류·24시간 batch 정책은 유지한다. 무해한9020001/9020010/100103은 공격 단계에서 계속 제외한다. 901초 후 한 개의 비critical 단계만 남으면 기존 조건상 인시던트를 만들지 않는다. 후보를 항상 만들도록 조건을 바꿔 경계 시험을 통과시키지 않았다. 결과는 UNRESOLVED/SUSPICIOUS_ATTEMPT이며 실행·침해 증거로 승격하지 않는다.

## 구현 묶음 후 확인

최종8개 영향 시험 파일은138 passed·0 failure·0 skip였다. 원30분 설정 유지를 기대한 기존 consumer assertion과 provenance 없는 선택 보관 fixture를 바로잡았다. 첫 실패 XML은 각각 보존했고 최종 결과로 덮어쓰지 않았다. 기존 httpx/Starlette 경고1개는 남겼으며 버전/설치를 바꾸지 않았다.

main.py의 다른 기존 host/보관 변경은 작업 트리에 보존하고 이번 창·출처·표시 변경만 stage했다. exact staged CLI bytes를 별도로 로드해 같은15개 entrypoint 회귀가 통과함을 확인했다. 이15개는 위138개와 중첩된다. 선택 보관 fixture의 보완과 그 기능 전체 전달/인수는 구분한다. 새 두 시험과 관련 consumer 파일 lint는 통과했다. engine/telemetry lint는0개, main의기존3개·app의기존9개는 전후 동일하며 새 지적0이다.

## 표준 콘솔 반영과 기존 업무 보존

같은 표준 private 설정·8878 loopback에서 기동 중인 정확한 소유 PID25928의 명령·생성 시각·listener를 대조해 해당 프로세스만 종료하고 표준 CLI로 재기동했다. 후행 listener는14668이었다. VM·Wazuh·IDS 서비스·망·reader 권한/검토 기간·모델은 변경하지 않았다.

02:10:10Z의 실제 bootstrap·자산 보고서·업무 조회가 HTTP200이었다. bootstrap은 이전과 같고 모델 NOT_REQUESTED/started=false였다. 기존22개 journal 전체 bytes/SHA `b57942e5ec3310dd0c0cba444130342ea5df6029a91dda8dbeec9730c8f57f85`가 같았다. 자산 보고서82539B/SHA `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`도 그대로였다. 이는 현재 reader 조회·실제 자동 상관 인시던트 발생을 확인한 결과가 아니다.

기존 과거 원장·FAIL·증거는 보존했다. [Core 후행 대응](../05-testing/CORE_ACCEPTANCE_RECONCILIATION_2026-11-29.md)은 진단 튜닝의 실제 Git 전달·auth r3 반영으로 해소된 옛 사유와 아직 남은 필수 조사 집합/전체 E2E를 분리한다.

## Phase Result

Phase: 승인 상관창·CLI 출처 분리의 소스/표준 실행 반영  
Status: PASS — 로컬 합성 경계/출처 및 위 재기동 보존 범위만.

### Completed

- 엔진 기본값과 CLI·기존 API·telemetry의15분 창, 역순/만료 입력 및 출처 분리를 정합화했다.
- 기존 자료·업무·모델 비활성과 자산 보고서 보존을 확인했다.

### Runtime Values

- 표준 host127.0.0.1:8878, 관측 당시 PID14668. 모델 NOT_REQUESTED/started=false.
- reader는 기존 `.2026.11.28/.29`, 검토 종료2026-11-30T00:00:00Z 그대로다.

### Tests

- 최종138 passed/skip0, exact staged CLI15개 중첩 통과, 기존 실패 XML·경고 보존.
- 실제 bootstrap/업무/보고서 HTTP200, 기존22 records/82539B 보고서 bytes 일치.

### Evidence

- EV-REPO-033의 공개 요약·stage 소스 해시. 사본·XML·원 JSON은 private 보존.

### Issues

- 현재 관제의 자동 상관→통합 인시던트·점수→AI·정량 지연은 미인수다.
- TC-CORR-004 전체/TC-E2E-001–007·조사 필수집합·Release를 이 결과로 대체하지 않는다.

### Changes

- 기존 engine·세 호출·CLI 출처별 세션/표시, 전용 회귀·기존 consumer 기대값과 후행 대응 기록.

### Git

Branch: main  
Commit: 이 문서·EV-REPO-033을 포함한 상관창 수정 commit  
SHA: Git의 해당 commit 및 exact source-hashes.json으로 확인  
Push: 없음. 무관한 기존 변경은 작업 트리에 보존한다.

### Gate

Gate: 정식 원장14개  
Result:10 PASS/4 BLOCKED 불변. 이번 결과를 전체 CORR·E2E/Release PASS로 승격하지 않는다.

### Next Phase

실제 AI 호출 경로의 보호와 검토된 조사 지식의 다음 업무 재사용을 이어간다. 필수 조사 집합의 명시 매핑과 남은 전체 기능은 기존 증거·소스를 재사용해 닫으며 이미 확인한 PCAP·원문 저장 인수를 반복 선행하지 않는다.
