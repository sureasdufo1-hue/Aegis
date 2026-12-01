# 조사 업무 → 후속 조사·개선 검토 연결

2026-11-27 KST. 사용자의 다음 작업 지시에 따라 [업무 인계 설계](../03-design/INVESTIGATION_HANDOFF_2026-11-27.md)를 적용했다. 기존 업무·인텔리전스·검토된 후보·원 조사/보고서를 연결하며 새로운 후보 저장소나 검증 도구를 만들지 않았다.

## Phase Result

Phase: 업무별 후속 조사·미적용 제안·향후 재시험 기준·명시적 다음 작업 기록.
Status: PASS — 아래 구현과 실제 보존 자료의 로컬 업무 흐름 한정.

### Completed

선택 업무에 ‘다음 조사와 개선 검토’ 패널을 추가했다. 명시적 조회로 같은 원 사건의 기존 조사 제안과 미적용 개선안을 읽고, 향후 정상/양성 대조 기준을 확인한다. 자산은 명시적으로 연결된 SOC 사건만 열 수 있다. 미확인/합성 자료나 변경·조회 불가 원천에는 원천 재확인 단계를 제시하고 개선 효과를 확정하지 않는다.

단계별 ‘다음 작업에 입력’은 기존 미저장 메모에 문구와 업무/개정/단계 참조를 추가한다. 기존 문구·기록자·사유·상태를 덮지 않고 별도 업무 저장이 필요하다. 중복 입력·길이 초과·다른 업무/개정의 늦은 응답·저장 경합을 다룬다. 원 조사·기존 후보 검토 링크는 해당 canonical 대상과 출처를 유지한다.

기존 검토된 후보 등록은 web-sql-20261125·diagnostic-20261124 계약 그대로다. 새 웹 사건과 Debian 자산은 NOT_SUPPORTED이며 다른 사건의 ACCEPT를 빌리지 않는다. 후보 저장소가 미설정된 지원 사건은 UNAVAILABLE/수 미확인으로 표현한다. 현재 실행기에서 과거 후보 저장소를 자동 탐색하거나 재설정하지 않았다.

업무 보고서에는 후속 조사와 미적용 제안·향후 기준을 원 보고서 앞의 별도 부록으로 포함한다. 원 보고서 bytes와 해시는 유지한다. 재시험은 PLANNING_ONLY/results_available=false로 표시한다. 실제 룰/설정 변경·재시험 실행·모델 생성·AI 검토·조치 승인·지식 등록은 없다.

### Runtime Values

실제 콘솔: http://127.0.0.1:8878/#work. 소유한 loopback 앱만 확인 후 교체했고 최종 실행 PID7372는 기존 private journal의2업무를 읽어 시작했다. VM·네트워크·IDS/SIEM·모델 서비스는 변경/재시작하지 않았다.

| 대상 | 자료/후속 패널 | 실제 기록 변화 |
|---|---|---|
| web-sql-20261126-01 | 보존 실측, 해당 사건 조사2단계·미적용 제안·향후 기준, 후보 등록 NOT_SUPPORTED | 업무 개정4/CLOSED와 원 판정 그대로 |
| assessment-debian-1ec96d5f | 출처 미확인, SOURCE_REVIEW 단계, 개선/재시험 결과 없음 | 다음 작업 메모1회 저장, 개정2→3/WAITING |

총2업무/7개정이다. 이전6개정의 내용이 그대로이며 두 중요도/노출은 UNKNOWN이다. 기록자는 ‘Codex 위임 조사 기록’/LOCAL_SELF_REPORTED이고 메모는 향후 출처 확인 작업이다. 실제 출처 확인을 실행했거나 위험이 해소됐다는 기록이 아니다.

VMware Workstation4VM/3zone/무L3 패시브 Sensor, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2, Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K를 유지했다.

### Tests

구현 묶음 후9개 시험 파일의 **110PASS/0FAIL/0SKIP**를 첫 실행에서 확인했다. 이 중 신규 기능은38개다. 합성 fixture의 source/authority/API/UI 경계를 검사한 값이며 실제 탐지 성공 수가 아니다. 과거 Windows symlink SKIP/FAIL은 INTEL005에 그대로 남고 변경하지 않은 store 시험을 재실행하거나 PASS로 바꾸지 않았다.

같은 사건/개정/원천·출처/참조, callback 도중 원천 변경, 미확인 자산, 다른 사건 ACCEPT 거부, GET 무변경, 원 보고서 suffix, 미저장 메모 보존·중복/길이 제한·늦은 응답과 기존 업무/화면 경로를 확인했다. Python/Node 구문과 대상6개 Python 파일의 Ruff는 통과했다. app.py 전체 Ruff의 기존23건은 사본과 동일하며 이번에 새로 발생한 진단은 없다. 이를 전체 lint PASS로 표현하지 않는다. 기존 Starlette/httpx 경고 때문에 패키지를 바꾸지 않았다.

### Evidence

[EV-INTEL-006](../../evidence/EV-INTEL-006/metadata.md)에 실제 화면·명시적1회 저장·보고서/재접속·110검사·보존 관측을 연결했다. 브라우저 쓰기는 Debian 업무 메모 POST1건이며 후보·원 판정·AI 검토·모델·운영 조치 쓰기는 없다.

전용 브라우저의 요청은 GET22/POST1로 모두200이었다. 재접속 후 개정3과 메모가 같았고 보고서 다운로드/API의38,814B·SHA가 일치했다. 모바일390px에서 문서375px, 후속 패널 client/scroll342px로 가로 넘침이 없었다. favicon404와 앱 오류를 구분했고 최종 재접속의 앱 오류/경고는0이었다. 확인 브라우저는 종료하고 앱을 유지했다. 별도 최종 GET4건은 이 브라우저 원장과 구분한다.

별도 최종 GET4건과 journal 대조에서 웹 업무4개정 전체 및 Debian 이전2개정을 보존했고 추가 개정1개만 확인했다. 메모는 기존 내용과 단계 참조를 포함하며 WAITING/UNKNOWN/UNKNOWN을 유지한다. GET 전후 journal SHA도 같았다.

원 사건 BENIGN/분류null, 원 사건 보고서 SHA `be6458e94dffffb94ba2b75f3abee9ca72855f14d06851e5f41581d9261eabf0`, 기존 자산 AI 보고서4,158B/SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`가 같았다. 새 Debian 업무 보고서 SHA는 `fd1065d40239c7c44561a6c9a27dd9f8a1ecf7695e24ab7fa631cb128d349200`이며 후속 부록과 결과 없는 계획을 포함한다.

### Issues

현재 Wazuh 수집은 NOT VERIFIED이고 현재 경보0건이나 연결 정상으로 판단하지 않는다. 새 웹/자산의 검토된 후보 등록 경로는 이번에 확장하지 않았다. 실제 룰 튜닝·정상/양성 재시험·생산자 원천의 실측성·인증된 다중 사용자 협업·전체 Release는 이 한정 인수에 포함하지 않는다.

### Changes

새 순수 handoff projection·읽기 전용 API와 UI/업무 보고서를 연결했다. WorkStore/journal 구조·기존 source/쓰기 검증기·원 판정/AI/후보 계약·룰·조치는 유지한다. 현재 API guard와 CSP를 사용하고 추가 HTTP 입력이나 실행 기능을 만들지 않았다.

변경 전8파일과 보호 pin6개를 보존했다. 독립 관측에서8사본·6pin·INTEL005의15개 artifact가 같고 기존 app 함수/클래스151개 AST가 유지됨을 확인했다. 과거177개 artifact의 검사를 반복하지 않았다. 변경 전 journal은 별도 private 사본으로 확보했다. 원복은 선택 코드 사본과 소유 앱 설정을 검토해 되돌리며 기존 업무/후속 메모·sealed 증거를 삭제하지 않는다.

### Git

Branch: main. Commit: 신규 없음. SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 dirty 작업 보존, stage/commit/push 없음.

### Gate

Gate: 업무 후속 조사 projection·명시적 로컬 메모 저장·기존 원 보고서 보존. Result: PASS. 이전 FAIL·정식 gate9PASS/5BLOCKED는 그대로다. 전체 프로젝트: IMPLEMENTATION IN PROGRESS.

### Next Phase

이 작업에서 연결한 조사 단계·원 검토 근거를 사용해 사건별 개선안을 구체화한다. 검토된 후보 등록 범위를 넓힐 경우 해당 사건의 실제 초안/최신 검토/플레이북을 결속하고, 실제 룰 적용과 정상·양성 재시험은 별도 변경 작업으로 수행한다.
