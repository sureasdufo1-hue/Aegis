# 진단 요약의 판정 주체 정합화·재검증

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**. 이번 진단 한 사례의 **근거 문장 선택·귀속 표현·표시·보존 범위는 PASS**다. 자유 요약 정확도와 전체 AI/Release를 인수하지 않는다. 이전 FAIL은 그대로 보존했다.

## Phase Result

Phase: 진단 이벤트·분류 오류·후속 사례 검토의 판정 주체 구분.
Status: PASS

Scope: `diagnostic-20261124`의 보존 근거에 한정한 `reviewed-ko-v6-diagnostic-source-selection`. 모델이 새 판단을 작성하는 기능의 PASS가 아니다.

### Completed

원 보존 사례의 자유문 판정 사유에도 “EVE 세 건을 … 분류한 오류”라는 모호한 표현이 있었다. [AI002](../../evidence/EV-AI-002/metadata.md)의 모델이 이를 다시 요약하며 유효한 진단 이벤트 자체가 오류처럼 읽히는 문제가 생겼다. 원 source·판정·analystnull·지식2문서·이전 FAIL은 수정하지 않았다.

진단 **모델 입력만** 자유문 사유 대신 기존 `BENIGN`/`FALSE_POSITIVE`, `FOLLOW_UP_CASE_REVIEW`, analystnull과 세 역할로 전달한다. 제외한 원 review는 `source_review_sha256`, 전체 사실은 `source_facts_sha256`으로 연결한다. 웹은 v4 입력을 유지한다. 실제 웹 canonical 입력 SHA `43e0d720dbb0219ccea3876cb085417cfbcac6604775356c2a044ea6d7523b04`가 이전과 같으며 새 웹 추론은0이다.

두 실제 실패 뒤 [최종 계약](../ai/DIAGNOSTIC_SUMMARY_ATTRIBUTION_V5.md)은 진단 요약을 **원 근거에서 검토한 서술문1개의 선택**으로 좁혔다. native schema enum과 수신 후 정확한 문장 일치·역할 검사로 제한하며 응답을 교체·번역·수리하지 않는다. 모델은 다른 사실·가설·미확인·다음 조사도 기존 허용 문장에서 선택한다. 위험null·ATT&CK/조치 빈 배열·partial 상태는 유지한다.

`summary_generation_mode=EXACT_REVIEWED_ATTRIBUTION_SELECTION`과 화면의 **입력 근거에서 선택한 진단 요약** 표시를 추가했다. 하나의 후보가 고정된 선택이므로 자유 생성의 추론력·한국어 정확도를 입증했다고 주장하지 않는다.

### Runtime Values

Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3·context8,192·승인 전체 SHA를 유지했다. 설치/추가 다운로드·모델/VMware/IDS/SIEM 버전 변경·자동 retry/fallback은0이다. 코드 보완 후 명시적으로 실행한 진단 요청은 총3회이며 각 최대300초다.

| 실행 | 실측 | 판정 |
|---|---|---|
| v5 | done/stop·492토큰. 요약 뒤에 JSON 밖의 중복 행이 생겨 strict JSON 검사/API503으로 거절 | FAIL — 그대로 보존 |
| v5.1 | done/stop·452토큰. JSON은 유효하나 표제 누락·literal `\\n`·혼합 문자 “후속 사例检讨”로 수신 후 검사/API503 거절 | FAIL — 그대로 보존 |
| v6 | HTTP200·done/stop·494토큰·provider191.495초. 아래 근거 서술문 선택과 원문 일치·귀속 대조 | PASS — 근거 문장 선택 범위만 |

v5의 native 줄바꿈 pattern 적용 뒤 잘못된 JSON이 관측돼 이를 제거했다. v5.1의 자유문도 거절됐으므로 v6에서는 native JSON enum을 사용한다. 같은 입력을 자동 반복해 성공만 골라 기록한 것이 아니며, 각 코드/입력/응답/실패와 실행 시점 source를 별도로 보존한다.

최종 실제 응답:

> 탐지 기록: Suricata의 ICMP 진단 이벤트는 유효한 진단 탐지입니다.  
> 분류 오류: 정상 진단에 부여된 Wazuh 정찰 분류가 오탐입니다.  
> 판정 주체: 후속 사례 검토가 해당 분류를 FALSE_POSITIVE로 판단했습니다. 트래픽의 기존 판정은 BENIGN입니다.

원 source와 등록 진단 지식을 대조해 유효한 탐지와 잘못된 정찰 분류를 분리하고, 오탐 판정이 후속 사례 검토의 결과임을 확인했다. Wazuh가 스스로 오탐을 판정했다거나 이름 미확인 사람이 판정했다고 쓰지 않는다. 현재 서비스/튜닝·PCAP 내용 안전성·ATT&CK를 새로 단정하지 않았다.

### Tests

- 첫 변경 관련8파일162회귀 PASS(12.01초). v5.1 영향59검사에서58PASS/버전 기대값1FAIL을 보존했고, 기대값 정정 후 해당1검사를 통과했다. 최종 v6 묶음은 **9파일191PASS(9.83초)**다. 중복 집합이므로 합산하지 않는다. 기존 Starlette/httpx 경고1개가 있다.
- 최종 수정2소스·관련3테스트의 선택 Ruff PASS. 기존 API fixture는 기본 Ruff PASS. 첫 확대 lint의 기존 one-line E701과 과거 실패 로그도 보존했고 전체 repo lint PASS는 주장하지 않는다.
- 각 소유 서버에서 실제 실행 파일·manifest/config/전체4layer SHA·cache·loopback PID/시작·server0.33.3/tag/digest를 결속했다. `input_sha256`은 canonical provider 인자 JSON이며 HTTP wire SHA가 아니다. 응답 사본도 decoded JSON 재직렬화로 구분한다.
- 최종 실제 응답과 선택 후보가 정확히 같고 source review/facts SHA·선택 문장·근거 ID가 원 사례에 결속됨을 별도 대조했다. 실제 local API에서 Codex 위임 검토의 ACCEPT를 저장하고 별도 journal 인스턴스로 재조회했다. 원 모델 출력·원 case/intelligence/14단계/보고서·원 analystnull은 변하지 않았고 조치·지식 승격0이다. 새 검토는 새 draft SHA에 연결되며 AI002의 REJECT를 덮어쓰지 않는다.
- 실제 Chrome headless에서 새 진단 초안의 세 절·근거 선택 표시·기존 로컬 채택을 확인했다. [화면](../../evidence/EV-AI-003/diagnostic-source-selection.png)을 보존했다. 브라우저에서 생성 POST를 보내지 않았다. 현재 UI 전체/접근성 인수로 확대하지 않는다.

### Evidence

[EV-AI-003](../../evidence/EV-AI-003/metadata.md)의 선택 관측·artifact manifest에 연결한다. private 경로는 `runtime/diagnostic-ai-attribution-2026-11-26/`(v5), 같은 이름의 `-corrective/`(v5.1), `-extractive/`(v6)다. 각 native 요청/응답·receipt·full-pin 결과·source-case·실행 source snapshot·JUnit과 최종 review/journal 사본을 구분한다. 이전 AI002 artifact manifest와 원 진단 응답 SHA가 변경되지 않았음을 별도로 확인한다.

### Issues

자유문 진단 요약의 v4/v5/v5.1 FAIL은 유지한다. v6의 한 후보 선택 성공을 자유 생성 정확도로 바꾸지 않는다. 실제 인간 인증/전체 ACL·상시 모델 readiness·전체 AI·Core의 남은 gate·Release는 미인수다. 원 사건의 사람 분석가 신원은 계속 NOT VERIFIED다. 검토자는 `Codex 근거 검토(사용자 위임)`·LOCAL_SELF_REPORTED이다.

### Changes

변경 전 private 사본과 v5/v5.1 실행 source를 보존했다. 진단 전용 입력·출력 계약과 선택 방식 표시만 보완했다. 원문·실측 지식·승인 ADR/lock·VMware·주소·IDS/SIEM 서비스·규칙은 변경하지 않았다. 실패한 이 작업의 미리보기 PID19164/30448만 명령/리스너 신원을 확인한 후 종료했다. 이전8870 미리보기는 유지했다.

최종 소유 모델 서버 PID12348을 종료했고11434 LISTEN0을 확인했다. 새127.0.0.1:8871 미리보기 PID1608은 이 진단 한 사례의 보존 초안만 제공하며 상시 모델 기동이 아니다. 모델 cache는 보존한다. [새 진단 검토 화면](http://127.0.0.1:8871/#investigation)에서 보존된 실측의 정상 ICMP 사례를 선택한다. 소유 headless 브라우저는 확인 후 닫았다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경 보존. raw 모델 응답·journal·runtime 로그·weight는 Git에 추가하지 않았다.

### Gate

Gate: 진단 한 사례의 source-selected 요약 귀속 표현·원문/FAIL 보존. Result: PASS.

이전 FAIL과 전체 AI/Release BLOCKED·정식 원장9개 최소 PASS/5개 BLOCKED를 유지한다. 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, 승인 model lock SHA `bebc54253818cb7116d48d5206113138b5973f7e7cf9d91c7c6fed3ea5d18ba8`는 그대로다.

### Next Phase

검토된 사건의 교훈을 플레이북/조사 조건의 개선 후보로 연결할 수 있다. 진단의 자유 생성 품질을 주장하려면 별도 명시 범위와 실측이 필요하다. 이를 현재 Core 작업이나 원문/튜닝 인수의 공통 선행조건으로 확대하지 않는다.
