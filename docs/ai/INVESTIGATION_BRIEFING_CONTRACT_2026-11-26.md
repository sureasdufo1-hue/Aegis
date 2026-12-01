# 근거를 인용하는 한국어 AI 조사 브리핑

Date: 2026-11-26 KST. 사용자 승인 후속 기능이다. 기존 공통 사건 카드·관련 사건·초안 검토·보고서를 재사용한다. VMware·고정 IDS/SIEM 버전·승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192는 유지한다.

## 입력과 근거

기존 resolver가 제공하는 선택 사건과 같은 snapshot의 관련 후보를 사용한다. AI 입력은 실제 engine/SID 교집합이 있는 SAME_BEHAVIOR 후보 최대3개로 좁힌다. 주소만 같은 후보는 기존 관련 사건 화면에 유지한다. 동일 규칙도 동일 공격이나 주체라는 뜻이 아니다. 원천 시각·기존 판정·분류 판정·판정 주체와 미확인 내용을 구분한다.

검토 지식은 기존 고정 publication의 `retained-case-analysis` 전역 참고 scope를 사용한다. 기존 keyword retriever의 후보 최대8개에서 관측 engine/SID가 명시된 승인 `사실·교훈` 문서로 관련성을 확인한 뒤, 해당 문서의 원래 `한계·읽기 전용 다음 조사` fragment만 최대2개 인용·전달한다. 과거 사례의 판정/메서드/packet 번호가 있는 사실 절은 모델에 전달하지 않는다. 제목·범위뿐인 발췌와 다른 행동의 지식은 제외한다. SID 뒤 한글 조사는 허용하되 더 긴 ASCII ID를 같은 SID로 취급하지 않는다. 문서 bytes·SHA·30일 유효기간을 기존 store가 확인한다. 과거 두 사례의 `prepare_reviewed_case`와 exact-case 접근 정책·catalog 원문은 수정하지 않는다.

E1은 현재 사례의 기존 검토 사유와 판정 주체를 포함한다. 원천 artifact에 결속된 구분 사실을 우선해 최대4개/총1,000자로 선택하고 표시용 E1에도 기존 판정을 함께 둔다. 실제 요청 본문을 전달하지 않으므로 `http_request_data.provided=false`, method/uri=null로 명시한다. 이는 실제 요청 메서드의 추정값이 아니다.

이 전체 문맥은 UI·보고서·hash용 trusted 기준이다. **모델 입력은 별도 allowlist projection**으로 선택/관련 사건의 판정·분류·주체·검토 사유·제목을 제외한다. 관측 필드·실제 탐지 라벨(경보 서명)·미확인 사항·연관 관측·원 지식 한계만 보낸다. 탐지 라벨도 공격 실행이나 사건 판정의 증거로 승격하지 않는다. input hash는 전체 기준선과 실제 projected model context·system prompt·native schema를 함께 결속한다.

입력은 안전한 사례 필드와 짧은 발췌만 사용한다. 원 PCAP·payload·자격증명·private 경로를 전달하지 않는다. E1은 선택 사건, R1–R3는 관련 사건, K1–K2는 검토 지식을 가리킨다. 각 별칭은 실제 case/evidence/chunk ID와 SHA에 연결된다. E/R SHA는 안전한 문맥·원천 identity의 canonical digest, K SHA는 검토된 문서 전체 bytes의 digest다. 표시용 별칭을 원문 digest로 혼동하지 않는다.

## 생성과 출력

현재 버전은 `investigation-briefing-ko-v4`다. v1 인용 누락·v2 과거 사실 전이·v3 잘못된 BENIGN 주체 귀속과 비교 누락을 보존하고, 관측 요약/관련 비교/증거 확인을 native 역할별 객체로 나눴다. 기존 판정·주체는 코드가 보존해 별도로 표시하며 모델에게 재서술시키지 않는다. 모델의 문장은 자유 생성이며 과거 진단의 한 문장 선택 기능이나 고정 문장을 자유 생성으로 재표시하지 않는다.

| 필드 | 범위 |
|---|---|
| native summary | text는 한국어12–400자, evidence_refs=[E1] |
| native comparison_question | 한국어 질문·이유, 실제 관련 후보가 있으면 [E1,Rn], 없으면 [E1] |
| native evidence_question | 한국어 질문·이유, 실제 참고 지식이 있으면 [E1,Kn], 없으면 [E1] |
| unknowns | 미확인 사항1–2개 |

기존 API/UI의 summary/summary_refs/questions[비교,증거]/unknowns로는 정해진 필드 대응만 수행한다. 텍스트 수정·번역·누락 보충은 없으며 raw native JSON을 별도로 보존한다. `ROLE_STRUCTURED_GROUNDED_KOREAN_BRIEFING_DRAFT`와 adapter metadata로 역할 구조를 표시한다. summary의 영어 verdict 토큰·구체적인 한국어 최종 판정 서술은 거절한다. 참조는 역할별 실제 근거 enum으로 제한하며, 실제 문장의 지지는 별도 의미 검토 대상이다.

관련 사건과 검토 지식이 입력에 있으면 출력 전체에서 해당 R/K 근거를 각각 하나 이상 사용한다. 참조 존재·형식·한국어 검사는 의미적 지지를 보장하지 않으므로 실제 문장은 검토 대상으로 남긴다. 위험 점수·새 사건 판정·공식 ATT&CK·자동 조치·도구 호출을 생성하지 않는다.

기존 provider의 고정 loopback 전송과 실행 신원 확인을 사용하고 JSON schema·수신 후 검사를 함께 적용한다. 무효 출력은 수정·번역·Mock 대체·자동 재시도하지 않는다. dispatch 이후 timeout과 완성 응답 거절을 구분해 기록한다.

## API와 실행 수명

- `GET /api/console/cases/{case_id}/ai-briefing`: capability·현재 초안·최신 검토 조회. 모델 생성·서버 기동 없음.
- 같은 경로 `POST {}`: 명시적으로 선택한 사건의 브리핑1건 생성. 기존·신규 AI 경로가 공유하는 잠금으로 동시 모델 호출을 막는다.
- `POST .../ai-briefing/review`: 기존 검토 body로 채택/기각·필수 사유·선택 수정 의견 저장.

POST는 기존 numeric loopback peer/host·정확한 Origin·의도 헤더·JSON 조건을 유지한다. HTTP 요청은 모델/경로/저장소/프롬프트를 선택하거나 모델 서버를 기동하지 못한다. 신뢰된 CLI가 HTTP 제공 전에 기존 activation으로 소유 모델 서버를 시작하고 앱에는 이미 활성화된 provider만 전달한다. CLI 종료 시 소유 서버를 정리한다. `keep_alive=0`이며 설치·추가 다운로드·버전 변경은 없다.

UI는 명시적 생성 버튼과 긴 대기 상태를 제공하고 기존 사건 내용은 유지한다. 사건/범위 전환은 이전 요청을 취소하고 늦은 응답이 다른 사건을 덮지 못하게 한다. timeout 이후 실행0으로 가정하거나 자동으로 재생성하지 않는다.

## 검토와 보고서

기존 `CaseAIReviewStore`의 형식·hash 연결·크기/경로 보호를 재사용한다. 기본 허용 범위는 기존 두 사례 그대로다. 새 briefing launcher만 명시적 등록 case ID 집합과 별도 private journal을 전달한다. 기존 journal·초안·FAIL 기록은 변경하지 않는다.

초안은 입력·근거·모델 proof·원 출력 hash에 결속한다. 선택/관련 사건·지식이 바뀌면 이전 초안을 현재 결과로 사용하지 않는다. 검토 시 현재 초안과 revision을 대조하며 보고서도 같은 입력·초안·검토에 결속한다. 모델 session 반환 실패 전에는 초안을 게시하지 않는다.

채택은 조사 초안에 대한 로컬 의견이다. `LOCAL_SELF_REPORTED`를 유지하며 사람 인증·원 사건 판정 변경·조치 승인·지식 자동 승격을 뜻하지 않는다. 수정 요약은 검토자 의견으로 따로 표시한다. 보고서는 모델 원문, 인용, 실제 근거 ID·해시 범위와 최신 검토를 함께 내보낸다.

실행 결과는 [브리핑 구현 기록](../04-deployment/AI_INVESTIGATION_BRIEFING_EXECUTION_2026-11-26.md)에 별도로 기록한다. 원문 저장 인수를 이 기능의 선행 작업으로 사용하지 않는다.
