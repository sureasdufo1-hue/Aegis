# 관측 V2 질문 계약과 수집 조회 이력

2026-11-29 KST. [EV-INTEL-034](../../evidence/EV-INTEL-034/metadata.md)의 실행 기록이다. 승인 VMware·Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/8192와 제품 pin을 유지한다. 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.

## 구현 범위

- 새 비인증 명시 GENERATE만 `OBS_SOURCE_GROUNDING_V2`를 선택한다. 요약·미확인 선택 ID는 제공한 원천 문장으로 해석하고, 두 질문·이유는 모델이 작성한다. 앱이 거절된 질문을 고정 문장으로 수리하지 않는다.
- V2는 자료 표현→확인 동사→허용 한국어 질문형 종결의 schema와 후검증을 맞춘다. 신뢰된 실제 metadata의 근거 ID·주소 필드 역할·대상을 결속하고, 자료 시각·과거/수집 시점 참고·읽기 전용 범위를 검사한다. 화면용 역할 단어의 반복 자체를 신원 증명으로 취급하지 않는다.
- 실패 진단은 두 질문 slot과32개 고정 사유 enum만 기록한다. 원문·계정·동적 예외를 넣지 않으며 실패를 다른 성공 초안으로 대체하지 않는다.
- V2의 실제 전송에 필요한 O1/선택 참고와 등록된 검토 지식을 포함하고 나머지 근거는 준비본에 보존한다. `input_reference_scope`의 포함/생략 ID를 화면·보고서에서 구분한다. 전송 포함은 모델 인용·기여·원천 승인이 아니다.
- 기존 순수 prepare 기본값·V1·인증 정책은 유지한다. canonical 초안의 context/model 정책 marker가 일치할 때만 원 정책으로 재구성한다. 기존 V1 ACCEPT 질문의 개선 후보 결속을 유지하고 새 생성 실패 시 옛 ACCEPT로 자동 복귀하지 않는다.
- 조회 이력은 process 메모리의 마지막 시도·성공·실패와 고정 오류 코드다. 현재 실패·만료는 현재 수신 자료를 비우며 과거 성공을 현재 연결로 승격하지 않는다. 이력은 source 재구성·초기화·process 종료 때 초기화되며 영속 운영 감사가 아니다.

## 확인된 소프트웨어 검사

private 작업 폴더는 `runtime/observation-question-contract-2026-11-29`다. 다음 검사 범위는 겹치므로 건수를 합산하지 않는다. 소프트웨어 통과는 실제 모델 품질·GPU 성능·15초 SLA를 대신하지 않는다.

| 검사 | 실제 결과·범위 |
|---|---|
| bundle01 | 295 passed, 실패0/skip0,41.50초. import 순서·동일 의미 `re.I`·주석 정리 전 묶음 |
| reader02 | 100 passed. 실패 시각 미확보 뒤 성공할 때 이력의 실패 시각/코드 쌍이 어긋나는 경계 수정 후 |
| bounded03 | 154 passed / setup ERROR2. 과대한·잘못된 Unicode pytest parameter ID 오류를 보존 |
| completion04 | 짧은 parameter ID로 수정 후9 passed. 입력 경계 검사를 약화하지 않음 |
| JSON-wire05 | 최종171 passed / 경고2,16.08초 |
| Korean-wire06 / Korean-role07 | 중간192 passed / FAIL3 / 경고2,16.90초 보존; 보완 후197 passed / 경고2,14.89초 |
| field-role08 / reference-role09 | 각각201 passed / 경고2,15.88초;210 passed / 경고2,19.25초 |
| candidate-binding10 | 마지막 G 실행 전217 passed / 경고2,16.41초. reader02의100 passed와 별도 범위 |
| staged collect-only | 커밋 대상만 수출한 사본에서 관련9개 파일의212개 테스트 수집 성공. 실행 통과 건수가 아니며 다시 합산하지 않음 |

새 reader 회귀가 import하는 기존 `test_console_live.py`도 전달에 포함했다. JS 문법·코드/JSON whitespace 검사는 통과했다. 새 코드 lint 항목은 정리했지만 `console_live.py`의 기존12개 항목은 그대로이며 전체 lint clean으로 보고하지 않는다.

## 실제 V2 요청과 이전 FAIL

기존 미검토 SSH SYN 빈도 업무 `cca10089-ae1e-4bf5-952e-7e2be0123455` 개정2가 대상이다. 문법/언어·필드·근거 결속의 구체적 변경마다 별도 최대1회 intent로 A~G 총7회를 수동 실행했다. 자동 재시도·다운로드·GPU/호스트 설정 변경·원문 복원은0이다. 이전 intent·실패를 덮어쓰지 않으며 인증 실패나 브루트포스 시험으로 해석하지 않는다. 이 묶음의 CPU 재시도는 종료한다.

| 요청 | 관측된 시간·전송량 | 결과 |
|---|---|---|
| A | native142232.8444ms; prompt1282/38874.876ms; eval640/98716.045ms; body8545B(legacy10004B) | **FAIL**: `OBSERVATION_BRIEFING_NATIVE_INCOMPLETE`. 정확한 done_reason 미보존이며640토큰 관측만으로 종료 원인을 확정하지 않음 |
| B | 93/60 길이 제한 조정 후 native75935.3532ms; prompt1337/41194.866ms; eval200/30730.388ms; body8821B | **FAIL**: done=true/stop이나 `GENERIC_OUTPUT_OR_TRANSPORT_INVALID`로 거절. 응답664B 원문은 미보존하여 정확한 하위 원인 미확인 |
| C | JSON 안전 문자 조건 보완 후 native81714.8936ms; load4124.9086ms; prompt1337/42604.318ms; eval225/34968.364ms; body8965B(legacy10004B) | **FAIL**: done=true/stop, 응답801B(크기만 보존). `CONTEXT_QUESTION/QUESTION_TEXT_INVALID`로 거절. 한국어 복합 검사 중 길이/한글/CJK/안전문자 중 어떤 조건인지는 원문 미보존으로 미확인 |
| D | native88539.2271ms; load4516.8474ms; prompt1446/44947.242ms; eval264/39041.665ms; body9763B; 응답722B | **FAIL**: `CONTEXT_QUESTION/CANDIDATE_ROLE_INVALID` |
| E | native91440.6086ms; load4338.098ms; prompt1446/45060.588ms; eval281/42028.865ms; body9812B; 응답803B | **FAIL**: `EVIDENCE_QUESTION/UNREFERENCED_ALIAS` |
| F | native89787.6804ms; load3717.0709ms; prompt1586/47095.072ms; eval250/38958.155ms; body10680B; 응답672B | **FAIL**: `CONTEXT_QUESTION/EVIDENCE_ROLE_INVALID` |
| G | native90364.1159ms; load3758.314ms; prompt1586/48853.34ms; eval246/37737.776ms; body10680B; 응답599B | **FAIL**: `CONTEXT_QUESTION/UNREFERENCED_ALIAS` |

A~G FAIL과 head 사본을 보존한다. D~G는 모두 done=true/stop이지만 질문 검증에서 거절됐다. 완료 metadata는 done·유한 done_reason enum·byte count만 추가하며 응답 원문은 저장·복원하지 않는다. 따라서 고정 진단을 넘어 정확히 어떤 실패 문안이 생성됐는지는 단정하지 않는다. 모델·런타임·8192 문맥·640토큰 한도는 유지한다. 전 요청의 native 시간은15초를 초과했고 수용된 새 초안은 없다.

[EV-INTEL-033](../../evidence/EV-INTEL-033/metadata.md)의 실제 완료 후 거절·native120652.4443ms FAIL을 보존한다. 당시 compact schema에는 `\?$`가 이미 있었고, 정확한 실패 하위 조건은 원문 비저장으로 미확인이었다. 이전 FAILED head의 사전 사본은 이번 작업 폴더의 `cache-before-native`에 보존한다.

[고정 모델 성능 검토](FIXED_MODEL_PERFORMANCE_REVIEW_2026-11-29.md)의 iGPU 비교와 [ADR 후보021](../02-architecture/ADR-CANDIDATE-021-BOUNDED-VULKAN-TRIAL.md)은 **미적용·미승인**이다. F/G body10680B는 legacy10004B보다 크다. 입력·출력도 바뀌었으므로 지연 차이나 compact 명칭을 최적화 성공으로 해석하지 않는다.

## 운영 확인의 한계

앞선 표준 콘솔 PID24396의 실제 overview GET `2026-11-29T05:02:09.569849Z`는 CONNECTED·query_history SUCCEEDED였다. 브라우저 `dashboard#overview`의14:08:44 KST 화면에서 마지막 성공/시도·실패 없음·process 초기화 설명을 확인했다. 최종 코드 반영은 같은 설정·loopback8878의 소유 콘솔만 PID24396→21228로 재시작했다. `final-readback.private.json`의05:58:29.934641Z 결과도 reader CONNECTED·query_history SUCCEEDED, 모델 NOT_REQUESTED/model_started=false다. 최종 브라우저 재조회14:58:57 KST에서 성공 이력·실패 관측 없음·초기화 안내를 확인했고, 조사 업무에서 원천 NOT_VERIFIED/판정 UNRESOLVED·Snort 별도 참고·이전 생성 실패/현재 초안 없음을 확인했다. 브라우저에서 새 모델 요청·업무 저장은 하지 않았다.

이력의 성공/실패·만료·초기화 경계는 합성 회귀로 확인했다. **실제 reader 연결 단절은 주입하지 않았다.** process 이력의 false 권한 표식과 원천 NOT_VERIFIED·승인 경보 제외·침해 UNRESOLVED·AI 검토/조치 승인 분리를 유지한다. 최종 보호 파일11개·기존 불변 cache9개·G 실행 source9개가 byte/hash 일치했고, 기존 인증 ACCEPT의 input/draft와 자산 기존 보고서82539B도 불변이다. 대상 새 생성은 UNAVAILABLE/`OBSERVATION_PREVIOUS_GENERATION_FAILED`/draft 없음이며11434 listener0이다. PCAP·공격·서비스 설정 변경은0, 공식 원장도 불변이다. 이 보존 확인을 질문 품질 성공으로 해석하지 않는다.

## Phase Result

Phase: V2 질문·근거 전송 계약과 process 수집 조회 이력.
Status: **FAIL — A~G 실제 출력 미수용·15초 초과**.

### Completed

- 정책별 cache/feedback/화면·보고서 연결, V2 전송 범위 공개, 고정 실패 진단, process 조회 이력 구현.

### Runtime Values

- 고정 모델/0.33.3/8192·640토큰·CPU. 수동 요청7회 모두 FAIL, 자동0. 최종 콘솔 PID21228/model NOT_REQUESTED,11434 listener0.

### Tests

- 최종 질문/결속217 passed와 reader100 passed는 별도 범위다. 중간 FAIL3·setup ERROR2를 포함한 전 결과를 보존하며 합산하지 않는다.

### Evidence

- EV-INTEL-034의 [선택 결과](../../evidence/EV-INTEL-034/summary.json)·[소스 해시](../../evidence/EV-INTEL-034/source-hashes.json)·[private 영수증 해시](../../evidence/EV-INTEL-034/private-artifact-manifest.json), private XML/log·7개 제한 실행 intent/result·수치/완료 영수증·FAIL/head 사본·현재 조회/UI 관측. EV-INTEL-033 FAIL 유지.

### Issues

- 실제 V2 유용한 질문과15초 목표 미달. 원문 미보존에 따른 정확한 실패 문안·reader 실제 단절/복구·GPU 효과는 미확인.

### Changes

- V2 소비자와 process 조회 이력을 추가했다. 모델·VMware·원천/판정/조치 권한 변경0.

### Git

Branch: main. Commit: 이 문서를 포함한 전달 commit. SHA: Git 이력 참조.

### Gate

공식 **10 PASS / 4 BLOCKED 유지**. 이번 native 품질/SLA FAIL과 현재 reader 조회 성공은 별도 범위다.

### Next Phase

CPU 재시도는 종료한다. 원문·수신 재인수로 확장하지 않고 Core 사건 조사와 AI의 실제 유용성을 높이는 작업에 집중한다.
