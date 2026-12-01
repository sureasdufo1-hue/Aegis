# 보존 사례의 한국어 AI 초안·로컬 검토 계약

Date: 2026-11-26, Asia/Seoul. 범위는 `web-sql-20261125`와 `diagnostic-20261124`의 검토된 과거 실측이다. 이 문서는 구현 계약이며 실제 출력 품질·브라우저·전체 AI 기능의 PASS 증거가 아니다. 실행·의미 검토 결과는 [한국어 초안·검토 실행 기록](../04-deployment/KOREAN_AI_DRAFT_REVIEW_EXECUTION_2026-11-26.md)에서 별도로 판정한다.

[승인 ADR-019](../02-architecture/ADR-019-MODEL-RUNTIME-ACTIVATION.md)와 [승인 모델·runtime lock](approved-model-runtime-lock.json)의 Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3·context8,192 및 전체 SHA를 유지한다. VMware 구조·Suricata/Snort/Wazuh 고정 버전·원문·시각·공통 이벤트 계약은 변경하지 않는다. 이전 실제 초안의 오판·timeout 기록도 수정하거나 소급 PASS로 바꾸지 않는다.

## 입력과 한국어 출력

기존 사건 resolver가 원 source·사례·근거 연결을 재검증한 뒤, 사건별 검토 지식과 허용 facts만 준비한다. 원 PCAP 본문·payload·자격증명은 자동 전달하지 않는다. `reviewed-ko-v4`는 다음 경계를 native JSON schema와 수신 후 검사에 함께 적용한다.

| 출력 | 허용 범위 |
|---|---|
| `summary` | 모델이 새로 쓰는 한국어12~240자. 짧은 요약도 의미적 진실성을 보장하지 않으므로 분석가 검토가 필요하다. |
| `observed_facts` | 허용한 원천 한국어 문장에서1~2개를 정확히 선택한다. 선택 문장의 모든 근거 ID를 함께 포함한다. |
| `hypotheses` | 제공한 가설 후보에서0~1개를 정확히 선택한다. 새 사건 판정으로 사용하지 않는다. |
| `unknowns` | 제공한 미확인 문장에서1~2개를 정확히 선택한다. |
| `recommended_investigations` | 제공한 읽기 전용 조사 후보에서1개를 정확히 선택한다. 자동 수행하지 않는다. |
| `analysis_status` | `partial`. 조사 완료·사건 해결을 뜻하지 않는다. |
| `risk_assessment` | `null`. 근거 없는 위험 점수·안전성을 부여하지 않는다. |
| `attack_mapping`, `knowledge_refs`, `recommended_actions` | 빈 배열. 두 사건에서 공식 행위 매핑·모델 인용·대응 조치를 새로 만들지 않는다. |

긴 hash를 포함한 사실을 모델이 반복 생성하도록 요구하지 않고, 선택 가능한 source 문장과 근거를 결속한다. 원 사건 카드의 사실·판정은 이 입력 정리로 덮어쓰지 않는다. 허용 문장·언어·형식·근거 조건을 벗어난 출력은 거절하며 문장을 삭제·수리하거나 Mock으로 대체해 채택하지 않는다. 한국어 문자 검사와 참조 일치는 요약의 의미적 지지를 증명하는 검사가 아니다.

웹의 기존 BENIGN은 승인된 무해 HEAD 표식 시험의 판정이다. 의도한 표식 탐지를 분류 오탐으로 바꾸거나 SQL 실행·침해 성공으로 해석하지 않는다. 진단의 FALSE_POSITIVE는 정상 ICMP를 잘못 분류했던 것에 대한 기존 사례 검토 결과이며, Wazuh가 스스로 오탐을 판정했다는 뜻이 아니다. PCAP 크기/hash만으로 내용에 이상이 없다고 단정하지 않는다. 현재 배포·튜닝 효과·유출·공식 ATT&CK는 이 자료로 새로 검증하지 않는다.

`model_info.knowledge_input_refs`는 서버가 입력에 연결한 문서의 `chunk_id`, `document_title`, `file_path`, `sha256`, `source_version`을 기록한다. 화면에서는 이를 **입력으로 전달한 검토 지식**으로 표시하며 모델이 생성한 인용이나 문서를 정확히 이해한 증거로 표시하지 않는다. `file_path`는 화면에 노출하지 않는다.

## 사례 API와 요청 경계

| 경로 | 역할 |
|---|---|
| `GET /api/console/cases/{case_id}/ai-analysis` | 현재 process에 보존된 정확한 초안과 이 초안의 최근 검토를 조회한다. 모델을 재생성하거나 readiness를 조회하지 않는다. |
| `POST /api/console/cases/{case_id}/ai-analysis` | 명시적으로 선택한 승인 provider로 새 초안1건을 생성한다. 같은 사례의 진행 중 요청은409로 거절한다. |
| `POST /api/console/cases/{case_id}/ai-analysis/review` | 현재 초안에 채택·기각·사유·별도 수정 요약을 기록한다. 모델을 호출하지 않는다. |

두 POST는 numeric loopback URL과 loopback peer, 요청 URL과 정확히 같은 `Origin`, `X-Aegis-Review: local`, `Content-Type: application/json`을 요구한다. 예를 들어 실제 로컬 server의 `http://127.0.0.1:<port>`에서 연 화면을 사용한다. 이 경계는 외부 origin의 단순 form 요청을 허용하지 않기 위한 로컬 사용 제한이며 사용자 신원을 인증하는 체계가 아니다. HTTP caller는 모델·prompt·journal 경로를 선택하거나 review body에 별도 근거·provider 신원을 주입할 수 없다.

생성/조회 응답의 `ai_draft`는 `case_id`, `source_origin=HISTORICAL_MEASURED`, 실제 모델 실행 metadata, `input_sha256`, `runtime_identity`, 원 `analysis`, `draft_sha256`, `review`, `review_status`, `review_writable`을 구분한다. 원 `status=DRAFT_NOT_REVIEWED`와 `analysis.model_info.review_status=NOT_REVIEWED`는 보존한다. 표시용 `review_status`만 최근 로컬 검토에 따라 `NOT_REVIEWED`, `ACCEPTED`, `REJECTED`로 계산한다. `actions_created=0`, `approval_requests=[]`, `global_gates=BLOCKED`는 검토 뒤에도 유지한다.

`input_sha256`은 canonical provider 입력 인자 JSON의 SHA다. provider가 뒤에 붙인 schema/guide나 HTTP wire bytes의 SHA를 뜻하지 않는다. `draft_sha256`은 원 초안의 canonical JSON에 결속하며 최상위 `review`, `review_status`, `review_writable`, `draft_sha256` 표시 필드만 hash 계산에서 제외한다. 서버는 사례·입력 SHA·provider 객체·recorded runtime proof epoch와 원 초안 hash를 재검사한다. 입력/provider/proof가 바뀌거나 캐시가 변조되면 오래된 초안을 폐기한다. 조회는 기록된 신원 epoch의 역사 초안이며 현재 서버 가동의 증거가 아니다.

## 채택·기각과 journal

검토 body는 아래 필드만 허용한다. 정의되지 않은 필드는 거절한다.

| 필드 | 계약 |
|---|---|
| `draft_sha256` | 현재 화면에 표시된 정확한64자리 소문자 SHA256 |
| `decision` | `ACCEPT` 또는 `REJECT` |
| `reviewer` | 직접 입력한 표시명,1~80자 |
| `reason` | 필수 검토 사유,1~2,000자 |
| `corrected_summary` | 선택한 검토자 수정 요약, 최대1,000자 또는 null |
| `previous_review_id` | 같은 사례·초안의 최근 검토 ID. 최초는 null, 추가 기록에는 현재 ID |

서버가 `input_sha256`, `runtime_proof_sha256`, UUIDv4 `review_id`, 순번과 UTC `recorded_at_utc`를 추가한다. 수정 요약은 검토자 의견으로 따로 보존하며 모델 원문을 바꾸지 않는다. `principal_trust=LOCAL_SELF_REPORTED`, `scope=INVESTIGATION_DRAFT_REVIEW_ONLY`로 기록하므로 표시명 입력이나 Codex의 위임 검토를 사람의 인증·전자서명으로 해석하지 않는다.

trusted local launcher만 기존 private local directory의 명시적 절대 경로로 `CaseAIReviewStore`를 구성한 뒤 `configure_case_ai_reviews()`에 연결할 수 있다. 기본값은 미연결/읽기 전용이며 import나 HTTP 요청이 journal 경로를 자동 구성하지 않는다. launcher가 Windows ACL·local volume을 확인해야 하며 POSIX mode만으로 Windows 접근통제를 증명하지 않는다.

journal은128건·512KiB 한도로 strict JSON, 순서·이전 검토 ID·hash 연결을 확인한다. 일반 동시 갱신은 exclusive lock과 atomic replace로 보호한다. 비정상 경로/reparse·변조·크기 초과·민감정보 입력·오래된 revision은 거절한다. hash 연결은 관리자가 파일을 다시 쓰는 공격을 막는 서명이 아니다. 원 초안은 현재 process의 cache이며 journal만으로 재시작 뒤 초안이 자동 복원되지는 않는다. 새 생성이나 cache 변경을 이전 검토의 자동 승계로 처리하지 않는다.

## 화면과 실패 상태

기존 사건 근거 정리와 별도로 AI 초안·입력 지식·원문 참조·로컬 검토 영역을 표시한다. 사례를 열 때 저장된 초안만 GET하며 **AI 초안 생성** 버튼을 눌렀을 때만 POST한다. 채택/기각과 사유를 선택한 뒤 **검토 저장**으로 기록한다. 새 생성·저장 중 중복 요청을 막고, 사례 전환 뒤 늦은 응답이 다른 사례를 덮어쓰지 않게 한다. 모든 모델/검토 문장은 안전한 DOM text로 표시하고 명령·HTML·외부 링크로 실행하지 않는다.

- GET404: 보존된 유효 초안 없음. 생성으로 자동 fallback하지 않는다.
- POST409: 같은 사례 생성이 진행 중이거나 초안/검토 revision이 변경됨. 저장된 초안을 다시 조회하고 검토하며 자동 재시도하지 않는다.
- 403: 로컬 same-origin 요청 조건 불충족. 422: 검토 body의 형식·길이 조건 불충족.
- 503: 승인 모델/출력 또는 journal을 확인하지 못함. 기존 사건 근거는 유지하고 실패를 숨기지 않는다.
- timeout: 서버에서 모델 요청이 계속 처리됐을 수 있다. 완성 결과나 모델 미실행으로 추정하지 않고 자동 요청을 반복하지 않는다.

로컬 채택은 조사 초안에 대한 의견이다. 원 사건 판정·ATT&CK·규칙·서비스·knowledge 승격·차단/격리·정식 gate를 변경하지 않는다. 전체 AI/브라우저/운영 인수 여부는 실제 실행 기록에서 별도 증거로 판정한다.
