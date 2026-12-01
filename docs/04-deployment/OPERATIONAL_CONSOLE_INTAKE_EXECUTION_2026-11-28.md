# 현재 수신 관측의 관제 화면·조사 접수 실행 기록

2026-11-28 KST. [후속 전달 계획](OPERATIONAL_SOC_INTELLIGENCE_DELIVERY_PLAN_2026-11-28.md)의 묶음A 가운데 현재 수신 metadata 조회와 한 관측의 로컬 조사·보고서 연결을 구현하고 확인했다. [접수 계약](../03-design/CURRENT_OBSERVATION_INTAKE_2026-11-28.md), [명시적 reader 범위 검토](OPERATIONAL_READER_SCOPE_REVIEW_2026-11-28.md), [표준 실행 경로](STANDARD_EXECUTION_AND_DEPLOYMENT.md)를 따른다. 증거 묶음은 [EV-INTEL-017](../../evidence/EV-INTEL-017/metadata.md)이다.

아래 PASS는 해당 기능·한 건의 실측 경로에 한정한다. 미검토 수신 기록을 승인된 실측 경보나 침해 사건으로 인수하지 않았으며 전체 프로젝트 완성·정식 gate 통과를 뜻하지 않는다. 기존 9 PASS / 5 BLOCKED, 이전 FAIL과 원천 미확인 기록은 유지한다.

## 구현 범위

- 표준 host launcher의 선택적인 Indexer reader 설정을 명시적 로컬 구성·파일 SHA·CA/leaf pin·검토 종료 시각으로 연결했다. 기존 `VerifiedWazuhReader`/`LiveConsoleAdapter`의 권한·조회 계약을 재사용한다. reader 구성 실패나 만료는 해당 기능의 UNAVAILABLE이며 수집 로그·보존 사건·기존 업무의 기동 조건으로 삼지 않는다.
- 현재 관제 목록은 같은 조회창의 미검토 수신 metadata와 규칙별·Agent별 그래프를 보여준다. 승인 경보·보존 사건과 출처·집계를 분리한다. 관측에 합성 표식이 없다는 사실도 실측 출처 승인으로 해석하지 않는다.
- 새 `observation` 업무는 index/document/Manager event ID에 결속한 서버 측 선택 자료만 받는다. `origin=unverified`, `source_origin=NOT_VERIFIED`, `source_review=NOT_VERIFIED`, `counts_as_accepted_alert=false`, `incident_verdict=UNRESOLVED`, `signals=[]`를 유지한다. HTTP 요청으로 원천 facts·확정 신호·승인 권한을 삽입할 수 없다.
- 기존 WorkStore schema1·이력·락·중복 방지·수정 충돌 처리를 사용한다. 같은 신원·metadata의 재조회 시 수신 관측 시각만 달라졌다고 새 업무를 만들지 않는다. 접수 당시 metadata는 원천 만료 후에도 업무·보고서에 남는다. 기존 case의 실측 접수 조건을 완화하지 않았다.
- 관측 보고서는 원 신원·원 로그 시각·접수 관측 시각·원천 미검토·침해 미확인 상태를 표시한다. 원 사건/AI 보고서는 없으며 질문은 NOT_SUPPORTED다. 기존 사건·자산·AI 생성기를 관측 업무에서 호출하지 않는다.

VMware4역할·3zone·무L3 패시브 Sensor, Suricata8.0.6, Snort3.12.2.0/libDAQ3.0.27, Wazuh4.14.7, ATT&CK19.2와 승인 Qwen/Ollama 기준은 변경하지 않았다. 새 모델 호출·조치 생성은0이다.

## 실제 reader 적용과 권한 경계

2026-11-28T14:03:45Z의 적용 기록은 기존 reader role에 정확한 `wazuh-alerts-4.x-2026.11.28` index permission entry 하나만 추가했음을 보여준다. 기존 .24/.25·.26 permission, role mapping, 계정·자격, cluster/tenant 권한은 유지했다. 새 entry는 기존6조건 DLS·CORE23 scalar leaf FLS·GET/Search만 사용한다. wildcard·다음 날짜·raw 필드·새 원천·쓰기 권한을 부여하지 않았다. 적용 후 canonical role SHA-256은 `f5878e830539c660176bb126586ee9f937e7d966ee43fc4bc4da6781889ccab4`다.

| 확인 | 실제 결과 | 범위 |
|---|---|---|
| TLS CA·hostname·leaf | PASS | 해당 Indexer 읽기 요청에서 pin 검증 |
| FLS 비공개 필드 강제 요청 | PASS | 해당 `_source` 응답이 비어 있음; 원문 전체를 제품에 반환하지 않음 |
| DLS 타 원천 문서 | PASS | 별도 확인한 Victim 문서를 reader GET으로 읽으면404 |
| 관리 security·cluster 조회 | PASS | 각각403 |
| 다음 날짜 index | PASS | .29 조회403; 자동 권한 확대 없음 |
| 기존 role mapping·과거 grant | PASS | 적용 전후 유지; 이번 새 entry만 추가 |

위 읽기 확인의 데이터 write는0이다. role entry 적용은 명시적으로 검토한 관리 변경1건이며 읽기 시험과 구분한다. 애플리케이션 reader는 .28의 최근15분·최대100행·5초 요청 간격·freshness60초만 사용한다. 일일 검토 종료는 `2026-11-29T00:00:00Z`이며 그 시각을 실제로 경과시킨 확인은 아직 NOT VERIFIED다.

## 한 관측의 실제 UI → 업무 → 보고서

실제 정상 웹 통신에서 수신한 Suricata `2034636` rev2의 정보성 Python HTTP server banner가 Wazuh `100100`, Sensor Agent001의 metadata로 표시됐다. 이 기록은 공격 성공·SQL 실행·침해를 증명하지 않는다. 해당 원천 EVE alert line SHA-256은 `74ef807741533aa7855c1b65c4ecb02ef1e73d8ca3f208ec5c4d8755b3e696cb`다.

| 경로 | 관측 결과 |
|---|---|
| 원 이벤트·Manager 시각 | 각각 `2026-11-28T14:05:20.203592Z`, `2026-11-28T14:05:21.978Z` |
| main8878 화면 | `2026-11-28T23:08:57+09:00`에 현재 수신1행, 동일 조회의 규칙·Agent 그래프 각각1 확인 |
| 명시적 UI 접수 | `2026-11-28T14:09:12.134759Z`에 업무 `50b41d07-a8ae-4058-805e-4ccac64b38cb`, revision1 생성 |
| 결속 관측 | `obs-01fd838a23f342fa9d15c14dbd1ba872d33d6200121627729b521e4e3db59739` |
| 재접수 | 같은 업무·같은 entry 반환; journal 추가는 총1record, 기존 record 보존 |
| UI 보고서 다운로드 | 4175B, API 보고서 UTF-8와 byte 동일 |
| 접수 권한 | unverified / NOT_VERIFIED / accepted=false / UNRESOLVED; 모델0·조치0 |

다운로드 보고서 SHA-256은 `98e7e2395bb8f047d237a76bb8eaaf7cff70eddb48f2357d9ddba16206da69ab`다. 이는 해당 시점의 보고서 bytes를 식별하며 현재 상태 문구까지 영구히 같다는 뜻이 아니다.

### 실제60초 만료 후 업무 보존

후속 조회 receipt의 관측 시각은 `2026-11-28T14:10:51.261341Z`, 만료는 `14:11:51.200000Z`다. 새 overview 조회 없이 `14:11:51.285829Z`에 같은 업무를 읽었을 때 source binding은 UNAVAILABLE로 바뀌었고 revision1·원 metadata·보고서 접근은 유지됐다. 이 범위는 PASS다.

만료 후 보고서 SHA-256은 `5b596b37982b7b1d05bd34a5fcac76e39bbffffbf57852e966d79b0f2a7506ac`다. source binding과 현재 조사 권고 문구의 변경을 포함하므로 다운로드 당시 SHA와 다르며 원 metadata나 journal revision이 바뀌었다는 뜻이 아니다.

`2026-11-28T23:12:37+09:00`의 브라우저 후행 확인에서는 현재 목록·그래프가 비워졌고, 명시적 재조회 후 같은1행·규칙1·Agent1·시간별 합1로 복귀했다. browser console error는0이다. 이 실제 표시·명시적 갱신 범위도 PASS다. `14:15:30.678789Z`에는 만료한 관측의 새 POST가503으로 거부되고 기존 업무 entry가 같음을 실제 확인했다. 이 거부는 기대한 만료 동작이며 기능 FAIL이 아니다. 일일 검토 종료 경과는 별도 실측하지 않았으므로 NOT VERIFIED로 남긴다.

## 기존 자료 보존과 실패 이력

공개 전 별도 포트와 기존8878의 사례·자산 응답을 대조했다. 사례47015B의 SHA-256 `d561e4d85d447c7de9346a77e645fd0137d6080f4c7789bfb5c976ea8c9f8704`, 자산1943B의 SHA-256 `802edc9cedeebcc439de6495b7a70dd427cc11c4213f5caaa5c79e8db70886bf`가 각각 byte 동일했다. 후속 work helper02는 전체 원장을 검증하고 기존 record prefix 동일·추가1record만 확인했다.

`2026-11-28T14:13:14.782264Z`의 최종 보존 대조에서도 사례·자산 응답과 기존 journal prefix는 유지됐다. 선행 고정10파일 중 예상 변경인 app·live adapter·work journal3개를 제외한7파일(정식 gate·승인 모델 lock·기존 사건/자산 AI 검토·직전 콘솔 설정·EV-WAZUH-011 metadata/summary)의 SHA가 동일했다. Wazuh Manager/Indexer/Dashboard의 기존 container ID·image도 동일했다. 이 고정 범위를 넘어 모든 private 파일을 재검증했다고 주장하지 않는다. SSH 세션 exit0, 임시8879 종료, 표준8878 유지로 운영을 정리했다.

private helper의 초기 FAIL도 삭제하지 않았다.

1. reader 적용 helper01은 index-name key가 관측 settings로 바뀐 선행 자료를 guard가 거부해 client 구성 전에 중단됐다. security mutation0·data write0이다. 수정 후 별도 intent·결과로 한 entry 적용을 확인했다.
2. work helper01은 중복·보고서 assertion 통과 후 존재하지 않는 `WorkStore._load` 메서드를 호출해 후처리에서 실패했다. 이 helper의 새 업무 생성은0이며 helper02로 원장·보고서 결과를 별도로 확인했다.
3. evidence export helper01은 잘못 쓴 codec 이름 `utf8-sig`로 출력 생성 전에 중단됐다. 원본/실패 기록을 남기고 `utf-8-sig`로 수정해 metadata manifest를 생성했다. 서비스·원천·업무 변경은 없었다.

## 구현 묶음 후 필요한 검사

| 보존 결과 | 판정과 한계 |
|---|---|
| 첫 묶음 시험 | 360 passed / 2 failed / 1 skipped. 두 FAIL은 report Markdown escaping을 반영하지 않은 기대값이며 원 출력 유지 |
| 수정 영향 시험02 | 48 passed. escaping 기대값을 고친 영향 범위 재확인; 첫 묶음 전체가 재통과했다고 표기하지 않음 |
| UI 경계 시험03 | 55 passed. UI/API 경계 회귀 범위이며 실제 브라우저 상태의 대체 근거가 아님 |
| 신규·work lint03 | All checks passed |
| legacy lint 비교01 | app의 기존 I001/F401/BLE001/FURB162/S110, console_live의 기존 BLE001/S110 유지; 새 finding0. 저장소 전체 lint clean을 뜻하지 않음 |

위 단위·UI 경계 시험은 합성 fixture를 사용한다. 실제 reader·화면·업무·다운로드 결과는 앞 절의 별도 실측으로만 뒷받침한다. 건너뛴1항목을 통과로 바꾸지 않았으며 기존 FAIL·정식 gate를 소급 수정하지 않았다.

## 증거 고정

아래는 운영자 private 영역에 보존한 선택 영수증의 SHA-256이다. 공개 문서에는 원문·credential·운영자 private 경로를 복사하지 않았다.

| 영수증 이름 | SHA-256 |
|---|---|
| reader-apply-result-01.private.json | `1b40d6be3828160f59e99f8ba423d38876ad0848e3ef22553df7a8438ce7aa0f` |
| native-reader-validation-01.private.json | `27d4a4f516f0935520ad20edc6e22c2ba23623144e7e2ef5dca890ade28a893c` |
| native-work-flow-02.private.json | `5345bf87161cdc3c379e3d47e2d51497641cd0f3defe786a4911f0bd5ceaad4c` |
| native-expiry-01.private.json | `2d6d4746f9221adeef7cffd2e088f73fbcd4131c7a0880ea709bd5cafe0b94cc` |
| prepublication-preservation-01.private.json | `c548d6602a1474d758b91ea64a58d1c80d462fb80d034c0af345f00dc31e76bb` |
| bundle-tests-01.txt | `c9bf4c1fcab852af948b1e219931499e205f167e76ef7ad788ce5f33a23f56ff` |
| affected-tests-02.txt | `f88206ea4f8efe334b2a76ff869747ffeb9186b7e8296a2cab644d16040731f6` |
| ui-boundary-tests-03.txt | `5df264d9b550e30f6a1555dd014b3f3f614e8f54b760f662a736d1df7a552b7e` |
| new-and-work-lint-03.txt | `a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0` |
| legacy-lint-comparison-01.private.json | `d251d7444c73907dfb8db201240fe8f83e9fa48b1d124cd545f9d177904edf8e` |
| final-preservation-01.private.json | `8630aeb92551870f1d86c9e02f72af462b45809c2f36bbc794e9052592ab9712` |
| reader-apply-attempt-01-failure.private.json | `e665868708253d3c012c773838c3bf782c73dbb6891ac4b4fc166f45c05e368e` |
| work-helper-attempt-01-failure.private.json | `a0094fffb33093794bc55ee95c62937bd3f26ab27746d5dc91e3871ddec9e8b8` |

## 표준 운영과 원복

계속 사용할 진입점은 [표준 host 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 `scripts/run_soc_console.py`, localhost8878이다. 현재 reader는 운영자가 검토한 private 구성의 정확한 날짜·권한·종료 시각만 사용한다. 사례·AI 이력이나 새 모델 기동을 현재 조회의 선행 조건으로 추가하지 않는다.

문제가 생기면 먼저 optional reader 구성을 해제하고 보존 업무·수집 로그를 유지한다. .28의 추가 entry를 제거할 때는 현재 role hash가 이번 적용 결과와 일치하는지 확인한 다음 그 entry만 제거한다. role/user/mapping 전체를 과거 사본으로 덮어쓰지 않는다. launcher 원복은 정확한 소유 PID·명령·listener 확인 후 직전 실행기로 되돌리고 같은 private 자료를 사용한다. journal·원천·실패 영수증·VM·volume을 삭제하지 않는다. 실제 원복 실행은 이번 확인 범위에 없으며 NOT VERIFIED다.

## Phase Result

Phase: 묶음A — 현재 metadata 조회·한 관측의 조사 접수와 보고서 연결  
Status: PASS — 명시한 reader 경계와 실제1건의 UI·업무·다운로드·만료 후 보존 범위만.

### Completed

- 선택 reader를 표준 host 경로에 연결하고 현재 metadata 목록·동일 창 그래프·명시적 조사 접수·보존 보고서를 구현했다.
- 실제1관측을 미검토 상태로 접수해 중복 방지와60초 만료 후 업무·metadata·보고서 보존을 확인했다.
- 실제 브라우저 만료 시 목록·그래프 비움, 명시적 재조회 복귀, 고정 범위의 최종 보존을 확인했다.

### Runtime Values

- main localhost8878; .28 최근15분/최대100행; freshness60초; reader 검토 종료 `2026-11-29T00:00:00Z`.
- 실제 수신1행·그래프1건씩·신규 업무1record·revision1·다운로드4175B. 승인 경보 집계0, 모델0, 조치0.

### Tests

- 첫 묶음360 PASS/2 FAIL/1 skip를 보존했다. 수정 영향48 PASS, UI 경계55 PASS, 신규·work lint 통과. legacy 새 finding0.
- 실제 TLS/FLS/DLS/관리·다음 날짜 거부, UI 접수·동일 보고서 다운로드, 실제 원천 만료 후 업무 접근을 한정 확인했다.

### Evidence

- EV-INTEL-017 및 위 선택 영수증·보고서 SHA. 민감 원문과 credentials는 private 보존 범위를 유지했다.

### Issues

- 일일 검토 종료의 실제 경과와 원복 실행은 NOT VERIFIED다. 최종 보존은 명시한 파일·응답·journal·container 범위만 확인했다.
- 첫 묶음2 FAIL·1 skip 및 초기 helper FAIL은 그대로 남긴다. 광범위 재실행 결과나 release PASS가 아니다.

### Changes

- reader 선택 구성, 현재 metadata projection·화면, observation 업무 접수·보고서와 관련 시험. 이 후행 기록 단계에서는 이 문서만 추가했다.

### Git

Branch: main  
Commit/SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`  
새 stage/commit/push 없음.

### Gate

Gate: 이번 기능 한정 확인; 정식 gate 원장은 변경하지 않음.  
Result: 기존9 PASS / 5 BLOCKED 유지. 전체 프로젝트 IMPLEMENTATION IN PROGRESS.

### Next Phase

이번 확인 범위와 미확인 경계를 유지하면서 묶음B의 자산 인텔리전스·명시적인 승인 모델 브리핑 연결로 진행한다. 과거 원문 저장/재조회 인수나 일일 만료 시각 대기를 독립 구현의 선행 작업으로 추가하지 않는다.
