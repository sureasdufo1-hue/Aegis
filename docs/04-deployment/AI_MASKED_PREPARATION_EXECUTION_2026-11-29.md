# AI 입력 마스킹 준비·명시 지식 선택의 실제 실행

2026-11-29 KST. [ADR-020](../02-architecture/ADR-020-AI-INSPECTION-POLICY.md)의 허용된 텍스트 마스킹을 기존 세 브리핑 경로에 연결했다. [EV-INTEL-032](../../evidence/EV-INTEL-032/metadata.md)는 한정된 검사·전달 결과와 별도 의미 품질 실패를 함께 연결한다. 승인 VMware 구조·Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3·8192 문맥과 제품 고정 버전은 유지했다.

## 구현한 기능과 경계

`masked_preparation.py`가 원천 복사본의 허용 문장만 토큰화한다. 사건·자산·근거 ID, 원천/근거 SHA, 주소·시각·SID·CVE·실행 정보 결속은 바꾸지 않는다. 표시용 참조의 PII는 새 기록에서 마스킹하지만 실제 요청 PII 분모에 추가하지 않는다. 최종 system·해석한 prompt·format의 실제 위치를 기준으로5건 이상 PII와 Secret를 전송 전에 거부한다.

실제 마스킹이 있으면 같은 복사본에서 선택지·스키마·출력 검증 문맥을 다시 만들고 새 prepared fingerprint를 계산한다. 논리 projection SHA는 주석 삽입 전 범위이며 전체 HTTP body/wire SHA가 아니다. 무PII 입력은 기존 객체·문구·요청·해시를 유지하는 경로다. 마스킹 metadata·실제 발급 토큰 집합·재구성한 projection SHA를 함께 검증한다.

토큰맵은 생성 준비 중 암호화된 메모리에만 두고 성공·거부·오류에서 정리한다. 자동 원문 복원은 없다. 원문 대신 digest-only 요청/응답 영수증을 남기며 과거 봉인 raw 영수증·입력/초안/검토·FAIL을 수정하지 않는다. 출력의 미발급/잘못된 토큰과 민감·위험 문구도 첫 기록·반환 전에 검사한다. 이는 Presidio NER·의미 검증 전체·인라인 Gateway 완성 선언이 아니다.

세 서비스는 실제 최종 payload 사전검사를 cache head 변경 전에 수행한다. 입력 거부는 NOT_DISPATCHED·모델 실행false·예산 소모0과 기존 초안/검토 보존으로 구분한다. 전송 후 출력 거부는 실제 dispatch와 완료/신원 확인 범위에 맞게 기록하며 과거 ACCEPT로 자동 복귀시키지 않는다.

## 구현 묶음의 확인과 실패 보존

| 기록 | 결과·해석 |
|---|---|
| 묶음02 | 497 PASS / 7 FAIL. 새 fixture7건의 실패를 원본 XML/log로 보존했다. |
| 좁은 수정 확인 | 서비스7건·지식 선택9건·자산24건 통과. 앞 묶음과 중복이므로 합산하지 않는다. |
| 선택 stage 사본05 | 신규6파일을 포함한85건 통과. 별도 실행 기록이며 전체 프로젝트 시험 수가 아니다. |
| HTTP 근거 guard06 | 영향60건 통과. 실제 새 모델 추론 횟수로 집계하지 않는다. |
| 최종 stage 사본07 | 근거 guard를 포함한 신규6파일86건 통과. 앞 실행과 합산하지 않는다. |

위 소프트웨어 회귀는 합성 fixture·기존 보존 자료를 이용했다. native 모델·새 사건 원천·VM/탐지/전체 Gateway의 인수로 바꾸지 않는다. 원 실패 기록과 후속 결과는 접근 제한된 `runtime/ai-masked-preparation-2026-11-29/`에 분리 보존한다.

## 실제 고정 모델1회와 의미 품질 FAIL

UTC2026-11-29T03:35:46.719418+00:00에 시작한 소유 runtime에서 합성 관측 fixture의 제조한 이메일을 사용해 실제 모델 요청1회를 수행했다. 이는 실측 사건이 아니라 **합성 입력에 대한 실제 모델 실행**이다. 설치·다운로드·자동 재시도·추가 추론·운영 업무/검토 변경은0이다.

실제 전송의 prompt와 enum에 PII2위치가 있었고 발급 토큰은1개였다. 새 입력 SHA는 `d110d6bb3e3f9eee66ae1c322b7df7c32b225367d5bc9c15d422e88d82e2cd31`, 출력 SHA는 `53c5401230981cd3fc1166f8648221ebafd7a23686635416beeb82efb7738c42`다. 완료 응답에 발급 토큰이 남았고 원 합성 이메일은 없었다. provider 지연은95189.3905ms이며15초 SLA 통과가 아니다.

private `result.private.json`의 기존 PASS는 **검사·토큰 유지·구조 범위만**이다. 후속 원문 읽기에서 TCP banner 관측을 “HTTP 요청을 보냈습니다”로 바꾼 근거 없는 요약을 발견했다. **SUMMARY QUALITY = FAIL**로 별도 보존하며 원 native/기존 영수증을 성공 의미로 덮어쓰지 않는다. 이 출력은 실제 사건의 정탐·침해나 모델의 일반 정확도 증거가 아니다.

후속 validator에 `OBSERVATION_HTTP_REQUEST_NOT_PROVIDED` 거부 조건을 추가했다. 보존한 실제 native의 문구가 같은 prepared 입력에서 이 사유로 거부됨을 재현했다. 이 재현은 추가 모델 실행0이며 실패 출력을 새로 생성하거나 고친 결과가 아니다. 수정된 validator의 영향 회귀60건·최종 사본86건과 실제 출력 품질 실패를 별개로 읽는다. 최종 encoder에서 재구성한 마스킹 요청의 실제 body bytes/SHA도 native request 영수증과 같았다.

소유 모델 서버의 관측 PID20148은 종료됐고 종료 영수증의 exit1·cache 보존·listeners=[]를 함께 보존했다. 프로세스가 사라진 사실을 일반적인 exit0 정상 종료로 표현하지 않는다. 표준 콘솔은 모델 비활성으로 제공한다. 이후 재기동 PID를 이 과거 관측값으로 대체하지 않는다.

## 실제 지식 선택·해제와 기존 조사 보존

브라우저에서 인증 업무 `2e236805-04ad-450c-94fb-2759323cb68b`에 등록된 D1을 명시 선택했다. 이전 cache 입력과 달라졌음을 표시했고 과거 초안/검토를 새 입력의 결과로 사용하지 않았다. 표준 콘솔 재기동 뒤에도 같은 선택이 남았으며 명시 해제 후 NOT_SELECTED와 과거 ACCEPTED 상태가 복원됐다.

복원된 과거 입력 SHA는 `50ce2619dd5e7285072ad72dacd005229ac0339720887bcb35715c20dd61a370`, 초안 SHA는 `5b382fd6a2421c744751d53501adf425841f79fd5b3ffe80af219971bcefd7a1`이다. 별도 sidecar1파일은 해제 상태로 남는다. 보고서는 선택 상태를 별도 주석으로 기록하며 원천·판정·AI 검토·운영 승인을 합치지 않는다.

UTC03:39:51.005589+00:00의 최종 보존 기록에서 기존 보호 파일11개·업무8개·journal을 유지했고 자산 보고서82,539B/SHA `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`가 같았다. 이 선택 흐름의 새 운영 모델 요청·원천/조치 변경은0이다. **선택한 새 D1을 포함한 운영 AI 출력은 아직 생성하지 않았다.**

지식 선택은 읽기 전용 참고의 명시 연결이다. 지식 문안 APPROVED·Codex LOCAL_SELF_REPORTED와 원천 NOT_VERIFIED·침해 UNRESOLVED·조치 승인0을 구분한다. 등록 기간과 적용 범위는 [별도 검토 기록](../ai/OBSERVATION_KNOWLEDGE_REVIEW_2026-11-29.md)을 따르며 자동 갱신·과거 AI 재승격은 없다.

## Phase Result

Phase: 실제 PII MASK 준비·고정 모델1회·명시 지식 선택/해제의 기존 조사 연결.  
Status: **FAIL — 새 native 요약의 근거 품질**. 검사·구조·선택/보존 확인 결과와 구분한다.

### Completed

- 세 준비 경로의 허용 텍스트 마스킹·새 fingerprint/선택지 결속·토큰 검증·cache 전 검사.
- 명시 지식 선택/해제·분리 보고서 주석과 실제 선택의 재시작 보존.

### Runtime Values

- 승인 모델/0.33.3/8192·native1회·PII2위치/1토큰·95189.3905ms.
- 최종 표준 콘솔127.0.0.1:8878/PID19708·모델 비활성.03:43:53Z에 기존8업무/11파일/82539B 자산 보고서와 old ACCEPT를 재확인했다.

### Tests

- 묶음/좁은/최종 사본86/guard60·합성 입력 native1회·브라우저 선택/해제·보존 SHA. 서로 합산하지 않는다.
- 정상 구조 검사와 실제 요약 품질 FAIL, 최종 guard의 같은 보존 출력 거부를 구분한다.

### Evidence

- EV-INTEL-032 공개 요약·검사된 합성 출력·소스 해시. private 영수증·실패 XML/log·선택/해제/보존 기록은 보존한다.

### Issues

- SUMMARY QUALITY FAIL·95초 지연·새 D1 운영 출력 미생성.
- NER/의미 검증 전체·JWT/전체 Gateway·복원 권한·15초 SLA·Release 미인수.

### Changes

- 마스킹 준비·모델 입력/검증 결속·고정 publication 선택 UI/API/CAS 저장과 근거 없는 HTTP 요청 단정의 저장 전 거부.

### Git

Branch: main  
Commit: 이 문서와 EV-INTEL-032를 포함한 기능 commit  
SHA: Git의 해당 commit 및 source-hashes.json 참조  
Push: 없음. 무관한 기존 변경·봉인 원본·과거 FAIL을 보존한다.

### Gate

Gate: 정식 원장14개  
Result:10 PASS/4 BLOCKED 유지. 전체 프로젝트 IMPLEMENTATION IN PROGRESS.

### Next Phase

보존 실패의 원천 근거 제약과 지연을 개선하고 필요한 실제 출력만 확인한다. 새 원문 저장·재조회 인수를 선행 작업으로 확장하지 않는다.
