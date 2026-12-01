# 일일 조회 안내와 실제 웹 로그의 조사 접수

2026-11-29 KST. [표준 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)과 [서비스 관측 계약](../03-design/SERVICE_OBSERVATION_INTAKE_2026-11-29.md)에 따라 구현했다. 증거 묶음은 [EV-INTEL-020](../../evidence/EV-INTEL-020/metadata.md)이다. PASS는 이 문서에 적힌 소프트웨어 영향 검사와 실제 한 기록의 사용 흐름에 한정한다. 전체 SIEM/E2E/Release는 미인수이며 정식 원장은 기존9 PASS / 5 BLOCKED를 유지한다.

## 구현 결과

- 기존 대시보드의 운영 현황에 reader 검토 종료·정확한 조회 index·마지막 성공 조회·선택된 최근 Manager 시각·자료 만료를 연결했다. 실제 화면은 UTC 11월28일 index와 KST 11월29일을 구분했고 검토 종료는11월29일09:00 KST였다. 자동 날짜/권한 확대나 기한 연장은 없다.
- 기존 수집 로그에 Agent002/journald/decoder soc-lab-python-http/규칙100130의 GET·HEAD metadata만 별도 접수하도록 연결했다. Manager ID 기반 identity를 사용하며 URL·원문·본문은 내보내지 않는다. index/document_id와 원천 발생 시각은 null, Agent IP는 별도 필드다.
- 기존 WorkStore·통합 자산 후보·관련 과거 사례·AI 입력 준비·보고서를 재사용했다. 서비스와 Sensor의 TTL·조회 잠금을 분리했다. 미검토 접수·로컬 AI 검토·원 판정·조치 승인을 합치지 않는다.

## 실제 한 기록

승인 Lab Attacker10.77.20.20에서 Victim10.77.30.20:80으로 무해 HEAD 요청1회를 실행해 HTTP200/본문0B를 관측했다. 요청 시각은2026-11-28T15:42:36.816240Z다. Victim 웹 서비스는 기존 PID952·같은 boot로 실행 중이었다. 선택 journal의 MESSAGE와 Manager full_log의 해당 메시지, 메서드·응답 코드·Agent/source metadata를 대조했다. 이 대조 원문은 private 사본에만 보존했다.

| 항목 | 실제 결과 |
|---|---|
| Manager 이벤트 | 1795880558.117903 |
| Manager 수신 시각 | 2026-11-28T15:42:38.316000Z |
| Agent / 규칙 | 002/soc-victim ·100130/level3 |
| 관측 ID | obs-98377ff1f719eadbe3c30af281cd845b35f18a3520ac661761b4c6029cb44885 |
| 조사 업무 | 0fc17d18-2fc9-4631-9c6a-00c0edaff58e · revision1 |
| 맥락 SHA-256 | 1b75e7f85b0a1295208a028bc6a0fc056140c8d8721a63097a2440010190f2e1 |
| 판정 경계 | NOT_VERIFIED · accepted=false · UNRESOLVED |

CUA의 실제 수집 화면에서 HEAD/200 행을 선택하고 로컬 자기기재로 업무를 저장했다. 자산 카드 연결은 Agent 등록 주소에 따른 soc-victim 후보와 과거3사례이며 현재 신원·취약점 영향 증명이 아니다. 원천/현재 영향/Indexer 문서·서비스 처리 결과의 부족도 화면에서 구분했다. 모델은 실행하지 않았으며 서비스 AI 초안의 실제 생성 품질은 NOT VERIFIED다.

같은 기록의 재조회·중복 POST는 동일 업무/revision1/context를 반환했다. 최초 브라우저 다운로드 보고서8096B는 API UTF-8 bytes와 같았고 SHA-256은 `2ae3633448bd111d9f0a2a92ffb590e115cc2adc54d2f1e16ef023710e330737`이다.

실제 cache 만료2026-11-28T15:44:56.722051Z 이후 새 접수는503으로 거부됐다. 저장 업무의 원 맥락/revision1은 같았고 source binding은 UNAVAILABLE로 표시됐다. 만료 상태를 반영한 보고서는8105B, SHA-256 `e05fb7a7515f29c063811fa638e3fbe357872b1293a0fbaee53e0b62edadbe43`다. 두 보고서의 차이는 현재 원천 결속 표시이며 업무 원문 변경이 아니다.

## 검사와 실패 보존

| 검사 | 결과와 범위 |
|---|---|
| 최초 소프트웨어 묶음 | 260통과/2실패. 수집기의 새 scalar 선택을 금지한 기존 정적 단언과 Windows cp949 기본 읽기를 수정 |
| 수정 후 영향 묶음 | 262통과/0실패. 합성 fixture·API/domain/cache/기존 영향 범위 |
| 추가 UI 첫 묶음 | 32통과/1실패. 기존 reader 시험과 새 UI 시험의 합이며 expire-saved fixture 초기화 누락 |
| UI 수정 후 | 새 UI15통과. PARTIAL 수집의 접수 거부 회귀 포함 |
| 마지막 잠금 분리 | 관련 API10통과. 서비스 읽기 busy 중 Sensor cache 독립, 서비스 ID의 타 원천 대체 거부 |
| 구문·lint | JS2파일 구문 exit0, 선택 Python clean. app의 기존 Ruff9개는 전후 code/message 다중집합 동일·신규0 |

시험 수는 실행 묶음별 결과이며 중복을 합산해 전체 검증 수로 주장하지 않는다. 소프트웨어 fixture 결과를 실제 로그/모델 실측과 구분한다. 최초 SSH 준비에서는 비대화식 stdin EOF로 빈 암호가 전달돼 Gateway 접속1회가 실패했다. 이후 getpass의 비표시 입력으로 바로잡았고 실제 HEAD는 총1회였다. 원래 실패 기록을 보존했다. 이 실패를 실제 인증 탐지 사례의 인수 증거로 사용하지 않는다.

## 표준 반영과 보존

모델 옵션 없는 표준8878 실행으로 반영했고 마지막 PID9348을 관측했다. preview8879는 정확한 소유 명령/PID를 대조해 중지했고 SSH 세션 종료를 확인했다. 마지막 listener는127.0.0.1:8878 한 개,11434 listener0·Ollama process0이었다. Wazuh/Agent/VM 서비스·규칙·등록·네트워크/버전은 변경하지 않았다.

기존 WorkStore13개 records가 정확히 유지되고 실제 신규 업무1record만 추가돼14개가 됐다. 기존 private 설정·B초안/상태/검토·C후보5파일은 SHA가 같았다. 기존 B/C 업무 보고서14933B도 SHA `6be6554f5196ded53daa66e371f423f16a7b6f976ccd42819515cdba71269b45`를 유지했다. 모델 lock·정식 원장·이전 FAIL은 보존했다. 실제 main 화면에서 새 업무를 다시 열고 원천 미확인·메서드/상태·Agent 주소의 분리를 확인했다.

## Phase Result

Phase: 일일 읽기 운영 안내·실제 서비스 관측의 조사 연결  
Status: PASS — 위 한정 구현/실측 범위만.

Completed: 정확한 날짜/기한 안내, 웹 관측 접수·자산 후보·보고서·중복·실제 TTL 거부·표준 재실행 보존.  
Runtime Values: 표준8878 PID9348, Victim 웹 PID952, Manager100130/Agent002, reader UTC .28/검토09:00 KST. 이는 기록 시점 값이다.  
Tests: 위 묶음별 결과와 실제 CUA/API·한 HEAD/journal/Manager 대조.  
Evidence: EV-INTEL-020 및 접근 제한된 runtime/service-observation-2026-11-29 원본·소스 복구 사본.  
Issues: 실제 인증 실패/정상 사례·현재 자산 영향·서비스 AI native 생성 품질·다음 날짜 reader 운영·전체 release는 미인수. 공개 Manager metadata를 Indexer 원문 재조회로 바꾸지 않는다.  
Changes: 수집 프로젝션·cache callback·운영 안내·기존 조사 UI/인텔리전스/AI 입력의 서비스 분기·관련 시험/문서.  
Git: main, HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.  
Gate: 기존9 PASS/5 BLOCKED 유지. IMPLEMENTATION IN PROGRESS.  
Next Phase: 기존 Victim 인증 수집 경로에서 현재 잠금/차단 조건을 확인하고 실제 정상/단일 실패를 설명하는 조사 흐름을 연결한다. 자산 영향 보강은 확인 가능한 Victim/Sensor부터 병행한다.
