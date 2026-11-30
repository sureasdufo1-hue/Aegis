# 웹 보안 기본 대응 답변 틀

2026-12-01 사용자가 요청한 SQL 인젝션·XSS·CSRF 기본 답변을 기존 기능에 추가했다. 모델 가중치 학습이나 새 모델 설치가 아니라 버전이 있는 앱 작성 초안과 추론 시 참고 입력이다. 기존의 자유 질문 생성만으로 대응 내용을 채우던 방식을 보완한다. 승인 VMware·모델·고정 버전과 원 사건 판정은 유지한다.

## 내용과 출처

`analyzer/ai/security_response_templates.py`가 단일 원본이다. 세 유형 모두 판정 대상, 확인 사실 작성 기준, 미확인, 우선 조치 제안, 대응 방안, 시큐어코딩, 재검증과 예시를 갖는다. [현재 문안](../06-detection/knowledge/WEB_RESPONSE_TEMPLATE_DRAFTS_V1.md)은 이 원본의 읽기용 출력이다.

- SQLi: 값의 파라미터 바인딩, 동적 식별자 허용 목록, DB 최소 권한을 제시한다. 탐지 문자열·HTTP200을 SQL 실행 증거로 사용하지 않는다. [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- XSS: 출력 문맥별 인코딩, 안전한 DOM sink, HTML 허용 시 정화를 제시한다. CSP만으로 수정 성공이나 브라우저 실행 여부를 확정하지 않는다. [OWASP XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- CSRF: 인증 구조와 상태 변경 기능을 먼저 확인하고 서버 측 토큰 검증을 제시한다. Origin/Referer·SameSite는 추가 방어다. 네트워크 문자열이나 헤더 하나의 부재로 CSRF를 확정하지 않는다. [OWASP CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

## 기존 흐름 연결

1. Gateway chat의 마지막 user 메시지에서 명시한 주제만 참고 선택한다. 선택은 로그 탐지·판정이 아니다. 기존 출력 스키마·Canary·DLP·실제 모델 확인을 유지한다. 모델 입력에 조건부 참고를 제공하고 응답 뒤에는 전체 기본 초안을 **앱 작성 참고**로 별도 표시한다. 이 부록을 모델 생성문이나 실제 사건 사실이라고 표시하지 않는다. 잘못된 모델 사실을 서버가 조용히 고쳐 쓰지 않는다.
2. 등록 관측은 기존 Sensor/Manager 신원과 정확한 SID로만 연결한다. SQLi는 9010001/9010002, XSS는 9010010/9010011이다. Wazuh 100102라는 일반 규칙만으로 유형을 정하지 않는다. CSRF는 전용 IDS 규칙이 없으므로 참고 목록에서만 열 수 있다.
3. 관측 AI 준비에는 해당 초안의 버전·SHA·조건부 참고를 포함한다. 실제 wire에도 전달하며 입력 지문이 바뀌어 예전 초안을 새 입력의 결과로 재사용하지 않는다. 참고는 사건 근거 alias나 검토된 RAG publication으로 승격하지 않는다. 요약/질문의 기존 JSON 계약은 유지한다.
4. 조사 업무의 **후속 조사 열기 → 기본 대응 초안**에서 세 유형을 펼친다. 일치 SID는 해당 참고를 먼저 펼칠 뿐 사건 판정은 바꾸지 않는다. 기존 업무 부록에 세 초안과 출처·버전·SHA를 포함한다. 신규 저장소·자동 차단·탐지 규칙 변경은 없다.

## 검토·배포 경계

상태는 `DRAFT_REFERENCE`, `model_trained=false`, `operational_approval=false`, `applied=false`다. 실제 피해·현재 신원·실행 여부는 선택 사건의 별도 근거로만 판단한다. 기본 초안의 코드 예시는 실행하지 않으며 실제 프레임워크에 맞춘 적용은 별도 구현 작업이다. RAG 유효기간이나 분석가 채택을 임의 발급하지 않는다.

같은 묶음에서 제공된 SID·시각을 미제공이라고 부르던 안내를 정정하고, 보존 비교 질문의 단일 문장·반복 토큰 검사를 기존 경로에 보완했다. T1 질문 입력의 복사 가능한 목적문 목록은 단일 조사 기준 코드로 대체했다. 두 실제 모델 응답의 FAIL/REJECT는 그대로 보존하며, 새 초안이 포함된 모델 답변의 의미 품질은 아직 미검증이다.
