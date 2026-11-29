# 현재 수신 관측의 900초 상관 후보 연결

2026-11-29 KST. [설계](../03-design/CURRENT_CORRELATION_2026-11-29.md)·[EV-INTEL-035](../../evidence/EV-INTEL-035/metadata.md). 승인 VMware 구조·고정 IDS/SIEM/모델 버전·패시브 센서와 무L3 monitor를 유지했다. **소프트웨어 영향 검사와 실제 빈 조회·UI·만료/새로고침만 한정 PASS**이며 실제 두 단계 양성 상관·새 조사 접수는 미실행이다.

## 구현과 검사

기존 reader의 완결 metadata를 기존900초 CorrelationEngine에 연결하고 출처 UNKNOWN/SYNTHETIC·소스/목적 주소별로 분리했다. 원천 발생 시각을 사용하며 Manager 시각으로 대신하지 않는다. 단계에 기여한 원관측 ID만 후보 구성원으로 연결한다. 진단·무해 SYN/POST 빈도를 공격 단계로 승격하지 않고 원천 검토·침해 판정·자동 접수/조치를 생성하지 않는다.

`/api/console/overview.current_correlation`와 기존 “함께 살펴볼 관측” → 구성원 → 개별 관측 → 명시 조사 접수를 연결했다. 별도 네트워크 조회·새 endpoint·저장소·모델 호출은 없다. 만료·실패·reader 변경 시 후보를 비우며 optional projection 오류가 기존 수신 기록을 숨기지 않는다. 기존 수신 ID/context SHA와 승인 경보 집계·등록 업무는 유지한다.

| 검사 | 결과와 범위 |
|---|---|
| 최초 `impact-01.xml` | 121 PASS / 11 FAIL. 새 shell이 기존 빈 승인창 fixture를 승인1건으로 가정한 오류이며 원 결과를 보존했다. |
| `shell-fix-02.xml` | 22 PASS. optional 후보가 없는 기존 admission 정책의 기준 ID/집계와 전후 불변을 비교하고 기존 독립 승인1건 양성 대조도 유지했다. |
| 최종 `impact-02.xml` | **134 PASS / FAIL0**. 899/900/901초·출처/목적 분리·nullable metadata·기한/실패·UI click/명시 context 조회·기존 업무/집계 보존의 합성 영향 검사다. 앞선 수와 합산하지 않는다. |
| 정적 검사 | 변경 Python4파일 Ruff0·JavaScript 구문검사 exit0. 최초 import/dict 형식 지적은 정렬/형식 수정으로 처리했다. 전체 저장소 검사 통과를 뜻하지 않는다. |

검토 중 metadata LOW/INFO를 MEDIUM으로 높이는 기존 기본값 전이를 제거하고 실제 제공 값의 순위 또는 null을 보존했다. 조회 중 reader 기한이 끝나도 같은 응답에 rows가 남는 경로도 수정했다. `test_deadline_crossed_during_reader_query_clears_rows_in_same_api_response` 등 API4개를 포함해 확인했다. 기존 정규 alert 경로·AI·모델은 바꾸지 않았다.

## 실제 조회와 화면

private `before.private.json`(07:12:45.635822Z)·`after.private.json`(07:14:28.720124Z)의 실제 HTTP3경로를 대조했다. 후행 overview에서 reader와 상관 projection 모두 CONNECTED, 수신0·후보0·제외0·model_calls0·actions_created0이다. 이 관측은 전체 SIEM 무경보·안전·공격 부재를 뜻하지 않는다.

실제 브라우저 `#overview`에서 원천 NOT_VERIFIED·침해 UNRESOLVED·출처 분리·빈 후보의 한계와, 기존60초 유효시간 경과 후 “수신 자료 만료”를 확인했다. 이후 명시 새로고침도 확인했다. [공개 화면](../../evidence/EV-INTEL-035/screenshot.jpg)은 확인한71338B 이미지 한 장만 사용하며 잘못된 clip/viewport 두 장은 공개하지 않았다. 실제 구성원·접수의 양성 UI는 이번 운영 조회가0건이므로 미인수다.

## 보존과 표준 전환

전후 보호11파일의 bytes/SHA가 정확히 같다. 기존 웹 업무 API48216B와 기존 인증 AI API10766B도 전체 bytes/SHA가 같다. 업무·AI 검토·이전 FAIL·모델 lock·정식 원장을 유지했다. 새 관측 접수·업무 개정·AI 생성·조치·규칙 배포·VM/트래픽 실행은 이번 기능 전달에서0이다.

기존 콘솔21228에 Ctrl+C를 보냈으나 child가 남아 새 시작은 bind10048로 실패했다. 이를 성공으로 처리하지 않았다. 소유 process의 CIM 생성 정보·command line을 확인하고 정확한21228을 종료·확인한 뒤 같은 설정으로 표준 loopback8878/PID19708을 기동했다. 모델은 NOT_REQUESTED이며11434 listener0이다. 저장 파일·기존 이력을 바꾸지 않았다. 이 전환은 소유 콘솔만의 작업이며 IDS/SIEM 재시작이 아니다.

복구 기준은 private 실행 폴더의 `backups/ui`·`backups/backend` 사전 사본과 app의 변경 전 Git 원본을 구분한다. backend 사전 사본은 engine·console_live 두 파일이며, `dashboard/app.py`는 commit `3c99e3fdf99b2f418456838272520522f48d52fc`의 tracked source가 원복 기준이다. app 사전 파일 사본을 만들었다고 주장하지 않는다. 원복은 해당 사본·Git 원본·핀을 확인해 변경 source를 복원하고 영향 검사 후 같은 trusted CLI/설정으로 콘솔을 전환하는 별도 작업이다. 실제 원복 실행은 미인수다. HTTP에서 source/path/명령/모델을 지정하는 경로는 없다.

## Phase Result

Phase: 현재 reader metadata →900초 상관 후보 →구성원/기존 명시 조사 접수 UI  
Status: PASS —134개 합성 영향 검사와 실제 빈 조회/UI·만료/새로고침·보존 범위만.

### Completed
- 기존 상관 엔진·같은 reader 응답·기존 접수 흐름 연결, 출처/시각/판정/승인 경계 유지.

### Runtime Values
- 실제 reader/correlation CONNECTED·rows0/candidates0, model/action0. 표준8878/PID19708·model NOT_REQUESTED·11434 listener0.

### Tests
- 최초121 PASS/11 FAIL 보존 →shell22 PASS →최종134 PASS, 중복 합산 금지. Ruff/JS 한정 검사 통과.

### Evidence
- EV-INTEL-035의 선택 요약·artifact manifest·화면과 private 전후 HTTP3경로·보호11파일·UI 연결/만료 기록.

### Issues
- 실제 두 단계 양성 상관·구성원 접수·AI/조치·전체 ANALYSIS/TUNE/E2E/Release 미인수. 실제 원복 미실행.

### Changes
- CorrelationEngine metadata 경로·current_correlation·reader adapter/API·기존 UI/영향 회귀·문서. 새 모델/인프라·원천 승인 없음.

### Git
Branch: main  
Commit: 이 문서를 포함한 전달 commit; SHA는 Git 이력 참조. 문서 작성 단계에서 stage/commit 실행 없음.

### Gate
Gate: 위 기능 전달 한정 PASS. 공식 원장 **10 PASS / 4 BLOCKED**, SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7` 유지.  
Result: PASS —위 기능 전달 한정. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS.

### Next Phase
보존된 승인 입력 또는 별도 승인된 최소 Lab 관측으로 실제 양성 후보의 원천 시각·출처·구성원 연결을 확인한다. 원관측의 조사 접수·근거 있는 분석을 기존 흐름에서 마감하며, 새 AI 형식 수정·재호출 루프나 원문 저장 인수로 돌아가지 않는다.
