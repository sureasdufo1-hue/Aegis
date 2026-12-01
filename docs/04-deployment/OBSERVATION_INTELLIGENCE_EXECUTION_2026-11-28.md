# 보존 관측 인텔리전스·실제 AI 조사 실행

2026-11-28 KST. [묶음A 관측 접수](OPERATIONAL_CONSOLE_INTAKE_EXECUTION_2026-11-28.md)에 이어 [보존 관측 인텔리전스 계약](../03-design/RETAINED_OBSERVATION_INTELLIGENCE_2026-11-28.md)의 묶음B를 구현하고 대표 관측1건을 실제 모델 생성·로컬 검토·질문 업무·보고서·모델 없는 재시작까지 연결했다. 증거 묶음은 [EV-INTEL-018](../../evidence/EV-INTEL-018/metadata.md)이다.

PASS는 아래 실제1건과 명시한 회귀·보존 범위에 한정한다. 원천 실측 승인·침해 판정·범용 AI 정확도·전체 SIEM/E2E/Release 인수가 아니다. 정식 gate는 기존9 PASS / 5 BLOCKED이며 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다. 이전 FAIL을 새 성공으로 덮어쓰지 않았다.

## 선택 관측과 인텔리전스

대상 업무는 `50b41d07-a8ae-4058-805e-4ccac64b38cb`, 관측은 `obs-01fd838a23f342fa9d15c14dbd1ba872d33d6200121627729b521e4e3db59739`다. 접수 당시 source context SHA-256은 `8fdc896bd3da6ceddb45c3afc1de04d74ac127a61dce6687ed17ddae11c9b6dc`다.

이 관측은 정상 웹 통신에서 수신한 Python HTTP banner 정보성 탐지 metadata다. 원천은 NOT_VERIFIED, origin은 unverified, 승인 경보 집계는 false, 실제 침해는 UNRESOLVED를 유지했다. 모델이 PCAP·HTTP본문·URI·서버/DB 원문을 새로 분석한 사례로 표현하지 않는다.

| 실제 선택 자료 | 결과와 의미 |
|---|---|
| O1 | 접수 당시 Sensor Agent001/Wazuh100100/Suricata2034636 rev2 metadata |
| A1 | 등록 SOC 주소 binding에 일치한 soc-victim 후보1개. 현재 자산 신원 증명이 아님 |
| R1–R3 | web-sql-20261126-01, web-sql-20261124, diagnostic-20261124의 과거 참고3건 |
| CVE·KEV | 선택 soc-victim 자료에 명시 CVE 없음; VULNERABILITY·KEV는 SOURCE_NOT_PROVIDED. 안전 판정 아님 |
| 검토 지식 | 관측 SID에 일치하는 유효 지식0개, NO_APPLICABLE_REVIEWED_KNOWLEDGE. 다른 과거 교훈을 강제로 연결하지 않음 |

자산 후보는 `REGISTERED_SOC_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY_PROOF`로 표시했다. IP만 같은 Debian/patch 원천을 병합하지 않았다. 과거 사례의 verdict는 카드의 당시 참고이며 현재 침해나 모델의 새 관측으로 이전하지 않았다. 모델 입력에서도 과거 verdict·승인 필드는 제외했다.

인텔리전스 context SHA-256은 `a794217238c37aba3e594528bb64ed4bfdff123aa25e097dfb00ed47762e3650`이다. 업무 revision1→2, source binding UNAVAILABLE, 재시작 후에도 같은 보존 근거의 hash를 유지했다. 현재 조회 TTL·메모·업무 상태가 보존 분석을 새 원천으로 바꾸지 않았다.

## 실제 모델 생성1회

신뢰된 CLI의 명시적 모델 옵션으로 기존 승인 모델·runtime·파일 pin·자원·소유권 확인 경로를 사용했다. HTTP가 모델이나 endpoint·경로를 고르거나 서버를 시작하지 않았다.

| 관측 항목 | 실제 값 |
|---|---|
| 모델 / runtime | qwen2.5:7b-instruct-q4_K_M / Ollama0.33.3 |
| context | 8192, stream=false |
| native generate | 1회; max budget1; 추가 다운로드0; 자동 재시도0 |
| 생성 HTTP | 200, 경과131.7초 |
| provider 기록 | model_executed=true, is_mock=false, fallback_used=false |
| token 기록 | prompt1546, output317; provider latency 약129.7초 |
| 초안 생성 시각 | 2026-11-28T14:48:46.379745Z |
| 생성 후 상태 | 잔여 generate0, generation_available=false |

실제 초안 SHA-256은 `7cfd4dbef6503c4369febca1dda0fa03bd48e748f1976010c63bbab6c85addf0`, input SHA-256은 `db3cc6fd0a78f1c81054868c98b295b83f5665cd01fdb0ebbc95394e4671466e`, runtime proof SHA-256은 `1defee1dc3f0380904b70867b053971cbdc0499f17f9ecf0d318fb8f170ec268`이다.

출력은 한국어 관측 요약·조사 질문2개·미확인 사항2개였다. 요약 인용은 O1, 질문 인용은 각각 O1+A1과 O1+R1이었다. 새 지식 D나 KEV K를 실제로 모델에 전달했다고 표시하지 않았다. 생성 계약과 실제 출력·검토 흐름의 확인이며 근거 밖 판단을 자동 승인하는 정확도 평가가 아니다.

## 로컬 검토·질문 답변·보고서

CUA 화면에서 같은 초안에 ACCEPT와 사유·별도 수정 요약을 기록했다. 검토는 `principal_trust=LOCAL_SELF_REPORTED`, `scope=INVESTIGATION_DRAFT_REVIEW_ONLY`다. 검토 ID는 `39616627-95e5-4823-a229-f6d05e67f37c`, review entry SHA-256은 `ad1c89fcee0d00cac5c1709f11d818c4ca06d53d0d52b4ba26ab942fb40e4a92`다.

원 모델 초안은 변경하지 않았고129자의 수정 요약을 별도 검토 필드에 보존했다. ACCEPT는 해당 초안의 로컬 검토이며 원천 승인·인증된 사람 승인·현재 침해 판정·운영 조치 승인이 아니다.

같은 초안/입력/검토에 결속된 질문2개에 UNKNOWN 답변을 명시적으로 저장해 업무 revision1→2가 됐다. checklist는 AVAILABLE이지만 basis scope는 RETAINED_OBSERVATION_AI_REVIEW_ONLY이며 원 source binding은 UNAVAILABLE 그대로다. 질문 답변을 PASS나 새 서버/DB 실행 증거로 승격하지 않았다.

브라우저에서 받은 보고서는13395B이며 API의 UTF-8와 동일했다. SHA-256은 `1fcf50376611397d982db8a741ccc0766ed7783d9e18e5addb9e00f9d0402119`다. 보고서에서 접수 metadata·주소 후보·과거 사례·미확인 사항·모델 원문·별도 검토·질문 답변을 구분했다. 모델0·조치0이던 묶음A 기록을 변경하지 않고 이번 신규 native generate1회를 별도로 남겼다. 생성 조치와 승인 요청은0이다.

## 소유 모델 종료와 모델 없는 복원

소유 모델 PID는25236이었다. 세션 기록은 `2026-11-28T23:44:41.94618+09:00` 시작, `23:51:15.911563+09:00` 종료이며 `listeners_after=[]`, cache 보존을 확인했다. native session receipt의 PASS scope는 OWNED_RUNTIME_LIFETIME_ONLY_NOT_OUTPUT_SEMANTIC_REVIEW다.

소유 모델 프로세스의 종료 code는1이며 외부 PTY/shell에서도 exit1을 관측했다. 이를 CLI exit0·무조건 정상 종료로 기록하지 않는다. 이번 한정 정리 확인은 소유 서버 종료·listener 없음·cache 보존의 증거이며, 외부 shell의 성공 종료나 모델 출력 의미 검토를 증명하는 값은 아니다.

새 모델 없는8879 프로세스에서 cache를 읽어 같은 초안 SHA·ACCEPT·질문 UNKNOWN2개·revision2·동일 보고서를 복원했다. bootstrap은 NOT_REQUESTED, model_started=false, ai_generation_enabled=false, runtime_verified=false였다. 과거 model_executed/proof가 있다는 이유로 현재 서버가 실행 중이라고 표시하지 않았다.

후속 표준8878은 모델 옵션 없이 실행한 PID23816이다. API6개와 CUA 조사 화면에서 같은 초안·검토·revision2·질문2개·보고서·인텔리전스 hash를 다시 확인했다. 11434/8879 listener0, Ollama process0이며 현재 generation_available=false다. 사용자 탭에는 해당 조사 화면을 유지했다. 이 범위는 실제 재시작·보존 읽기 PASS이며 새 모델 기동 또는 추가 추론 PASS가 아니다.

## 구현 묶음 검사와 수정 이력

| 보존 결과 | 범위와 처리 |
|---|---|
| 첫 묶음 | 132 passed / 66 failed. JS 경계64개와 allowlist 연결2개 실패를 원 출력에 보존 |
| 수정 영향 시험01 | 109 passed. boundary/UI/API 영향 범위 재확인 |
| cache·CLI 시험02 | 24 passed. 보존 읽기·별도 lifetime 등 영향 범위 재확인 |
| 신규 파일 Ruff | All checks passed |
| app 기존 lint | 9개 기존 finding 유지. 저장소 전체 lint clean을 주장하지 않음 |

109와24는 시험 집합이 겹칠 수 있어 합산한 신규 통과 수를 만들지 않는다. 첫 묶음198개 전체가 최종 재통과했다고 표기하지 않는다. 합성 fixture 검사를 실제 모델/브라우저 결과와 구분한다.

독립 검토에서 확인한 다음 두 오류도 고쳤고 관련 합성 회귀를 남겼다.

- **검토 지식의 LF 손실:** metadata용 제어문자 거부를 검토 Markdown chunk에 그대로 사용해 적격 문서의 줄바꿈 때문에 지식이 누락될 수 있었다. 검토 문서 chunk의 LF 보존과 실제 관측 SID 일치 조건을 함께 확인했다. 이번 실제 SID에는 일치 지식이 없으므로 이 수정으로 지식이 사용됐다고 주장하지 않는다.
- **다른 CLI의 실패 pointer와 기존 메모리:** 별도 CLI가 최신 상태를 FAILED로 바꾼 뒤 모델 없는 reader가 이전 ACCEPTED draft를 메모리에서 재사용할 수 있었다. 최신 pointer를 확인해 이전 성공을 현재 결과로 내보내지 않도록 수정했다. 원 draft snapshot은 삭제하지 않는다. 이 회귀는 별도 CLI 실패를 구성한 합성 시험이며 이번 실제 성공 생성1회를 실패 기록으로 바꾸지 않는다.

## 보존과 남은 한계

`2026-11-28T14:54:22.139207Z`의 최종 선택 보존 기록에서 원 journal12records가 동일했고, 이번 질문 답 저장1record만 추가됐다. 다른 업무2개의 이력은 동일하며 대상 관측의 기존 revision1도 보존됐다. 정식 gate, 승인 모델 lock, 기존 사건·자산 AI review, EV-INTEL-017 metadata/summary의 SHA도 동일했다. 묶음B의 reader 설정·role 변경0, 아키텍처·모델 버전 변경0, stage/commit/push0이다.

이 기록은 선택한 파일·journal·현재 업무 흐름의 확인이다. 다른 legacy 원 조사/AI 보고서 전체 bytes의 최종 대조는 이 문서 작성 시점 NOT VERIFIED이며 선택 보존 결과로 확대하지 않는다. 과거 FAIL·최종 release gate를 갱신하지 않는다. 한 관측의 한국어 생성과 로컬 검토는 다른 공격·자산·CVE에 대한 정확도나 현재 영향 증명으로 일반화하지 않는다.

## 선택 영수증 고정

전체 native 요청/응답·원 review journal·private 경로 설정은 운영자 private 영역에 보존한다. 아래 표에는 선택 영수증 이름과 SHA를 남겼다. [선별 초안과 별도 검토](../../evidence/EV-INTEL-018/briefing-reviewed.json)에는 이 Lab의 모델 작성 문장과 로컬 검토만 공개하며 credentials·전체 원천 로그·전체 native 응답·설정은 복사하지 않았다.

| 영수증 이름 | SHA-256 |
|---|---|
| intelligence-before.private.json | `cac5b24c68c8d63a3b9ed8842ce924f863a6cb1fcf97da861b97efeed8eb9fb0` |
| generation-receipt-01.private.json | `e68cca1894386a2c87288dfa916bd847737b1d222939402dbc489f0b3f0c5ae6` |
| generation-01.private.json | `416876ccb6811bf003ff2b3725e8421084826ea153ebda2165efa7d3d9ce24f2` |
| review-report-receipt.private.json | `23306ae7177a77ebb77e02c4b2b4ab18e035821b32750e56877f8e8e082b22bc` |
| native-session-receipt-01.private.json | `4cd211d94b8c737c3aacb52b78d91596383dfcc6e2a580f65cb0e4b456fccdda` |
| restored-bootstrap.private.json | `74a0ca49f117a0c69bdcdfdd527a980f7cf04dfb47ed3f7f2e27edaee73a729d` |
| standard-bootstrap.private.json | `8377196de20ec400fb785fe6f51956f272e364b8b3b8c03d98e562aae9fb20c4` |
| standard-briefing.private.json | `918f0cd42d1758d37bd3abd598bdec070674cf3533319717571bb76f1602ab97` |
| standard-questions.private.json | `3c7706696adc1c50561a2d4e0d0728549b026d75fdc97ce0a9de0aecb989e267` |
| standard-report.private.json | `ba6f899796589da5053ac62e01c21cdb920dab173a82d3e2b38ba2122ba38055` |
| tests-initial.private.txt | `95ff7c85066cfa33244434ac95e279df9918694c22da52775a19f80a80fa89f3` |
| tests-affected-01.private.txt | `aaf93d57fb2b383dd11ed9acbb85e3b39b2c8b8641206993bcea4824a1b6a393` |
| tests-affected-02.private.txt | `0e0f6cfbf5a61136937c6b1759252948168ef96bb11677a0c979b4cd5bf08b22` |
| lint-final.private.txt | `a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0` |
| preservation-final.private.json | `d9743de216ddb12ab8503bd0c3a7b718232f6c809aee3076edf6b5f37aba3873` |

## 운영과 원복

[표준 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 `scripts/run_soc_console.py`/localhost8878과 선택 observation cache를 사용한다. 현재 최종 상태는 모델 옵션 없는 보존 읽기다. 새 native 생성이 필요하면 운영자가 별도 `--model-config`와 유한 예산을 명시해야 하며 HTTP가 모델을 시작하지 않는다.

AI에 문제가 생기면 provider와 선택 cache 기능을 해제해 Core·기존 업무를 유지한다. callback/예산·소유 서버를 정리하고 소유권·listener를 확인하며, 불확실한 종료를 성공으로 바꾸지 않는다. 직전 launcher로 복귀할 때도 같은 private journal/cache/review를 보존한다. reader 권한·VM·IDS·Wazuh 버전을 변경하거나 모델/원천/이전 실패 자료를 삭제하는 방식으로 원복하지 않는다. 전체 과거 배포로 되돌리는 원복 실행은 이번 실측 범위에 없다.

## Phase Result

Phase: 묶음B — 보존 관측의 인텔리전스·실제 모델·검토·질문·보고서 연결  
Status: PASS — 실제 관측1건의 명시한 생성/로컬 검토/업무/보존 읽기 및 영향 검사 범위만.

### Completed

- 원천 미검토 관측에 등록 자산 후보1·과거 참고3·CVE/KEV 미제공·일치 지식0을 구분해 연결했다.
- native 생성1회 후 원 초안을 보존하며 별도 ACCEPT/수정 요약·UNKNOWN 질문2개·revision2·동일 다운로드 보고서로 연결했다.
- 소유 모델 종료와 모델 없는 새 프로세스/표준8878의 동일 자료 복원을 확인했다.

### Runtime Values

- 승인 Qwen2.5 7B Q4_K_M / Ollama0.33.3 / 8192 context. 실제 generate1, prompt1546/output317, HTTP200/131.7초.
- 모델 소유 PID25236 종료·listener 없음. 현재 표준8878 PID23816, model NOT_REQUESTED/started=false, generation_available=false.
- source NOT_VERIFIED, accepted=false, source binding UNAVAILABLE, incident UNRESOLVED. 새 조치/승인 요청0.

### Tests

- 첫132 PASS/66 FAIL 보존. 수정 영향109 PASS와 cache/CLI24 PASS를 별도 기록하며 중복 합산하지 않았다.
- 새 파일 Ruff 통과, app 기존 finding9 유지. 실제 CUA 검토·질문 저장·13395B 다운로드와 API byte 동일, 모델 없는 복원 확인.

### Evidence

- EV-INTEL-018, 위 선택 영수증·source/input/draft/runtime/review/report hash. 원문·민감 설정은 private 보존.

### Issues

- 외부 PTY/shell exit1과 모델 종료 code1을 보존한다. CLI exit0을 주장하지 않으며 runtime PASS scope를 한정한다.
- 다른 legacy 원 보고서 전체 byte 대조·전체 원복·범용 AI 정확도·현재 자산 영향/침해는 NOT VERIFIED다.

### Changes

- 관측 인텔리전스·입력/출력 계약·보존 cache/review·retained 체크리스트·보고서·CLI 모델 lifetime·UI와 관련 시험/설계. 이 후행 기록 단계에서는 이 문서만 추가했다.

### Git

Branch: main  
Commit/SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`  
새 stage/commit/push 없음.

### Gate

Gate: 대표 보존 관측의 AI 조사 연결 기능 한정 확인; 정식 원장 변경 없음.  
Result: 기존9 PASS / 5 BLOCKED 유지. 전체 프로젝트 IMPLEMENTATION IN PROGRESS.

### Next Phase

보존 관측의 다음 조사 질문과 미확인 자산 영향 근거를 실제 조사 작업에 사용하고 필요한 개선 후보로 연결한다. 신규 도구·원문 재조회 인수를 선행 조건으로 추가하거나 이번1건으로 미확인 영향을 확정하지 않는다.
