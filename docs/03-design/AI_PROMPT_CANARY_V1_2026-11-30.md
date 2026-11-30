# AI Prompt Canary V1 — 요청 경계와 조사 연결

> 후속 AI 조사 브리핑: [전용 계약](AI_CANARY_BRIEFING_2026-11-30.md)과 [실행 기록](../04-deployment/AI_CANARY_BRIEFING_EXECUTION_2026-11-30.md)을 추가했다. 실제 생성 1회는 질문 비문으로 기각·품질 FAIL이며 검토·보고서·모델 종료 경로만 제한 확인했다. 기존 실패와 판정 범위를 유지한다.

> ELK 후속: [실제 ELK 실행 기록](../04-deployment/AI_CANARY_ELK_EXECUTION_2026-11-30.md)에서 기존 원문 없는 fragment에 strict `aegis.gateway` metadata10필드를 추가하고 전용 Kibana Discover·동일 Canary 해시 링크를 연결했다. 정상/차단·입력 선언 출처·모델 감사 기록을 분리하며 통합 스키마/침해 판정·상시 운영 완료로 확대하지 않는다. 기존 매핑·화면·기본 draft는 보존한다.

> 분석가 후속 연결: [결론·권고 구현 기록](../04-deployment/AI_CANARY_ANALYST_FOLLOWUP_2026-11-30.md)에서 기존 타임라인의 LOCAL_SELF_REPORTED 결론과 다음 조사 행동·보고서를 연결했다. 판정 대상은 요청별 출력 경계 관측이며 실제 비밀 유출·침해·조치 승인과 별도다. snapshot 만료 후 안내는 접수 당시 보존 맥락만 사용하고 현재 원천 연결을 승격하지 않는다.

> 후속 적용: 아래 최초 구현 기록의 실제 Qwen 미실행·Gateway 미활성화는 최초 묶음에 한정한다. 이후 유한 실행에서 CLI 설정을 활성화하고 실제 모델 정상200·유출403을 확인했다. [실행 기록](../04-deployment/AI_CANARY_NATIVE_EXECUTION_2026-11-30.md)과 EV-AI-CANARY-002를 추가하며 이전 합성 증거는 보존한다.

후속 schema5는 정상 출력 검사 완료를 `AI_DECEPTION_CANARY_CHECKED`·NONE·ALLOW/MASK·GATEWAY_OUTPUT_ALLOWED로 기록한다. 차단 schema4의 제약은 유지한다. relay와 UI는 CHECKED(100135/3)·TRIGGERED(100136/10)를 구분하고 원문 대신 요청별 해시만 전달한다. readyz의 활성 flag는 전체 readiness PASS가 아니다. 실제 검증 뒤 소유 서버를 종료하므로 활성 설정 보존과 현재 상시 실행은 별개다.

사용자의2026-11-30 직접 요청으로 ADR026의 Track B를 v2.0 게이트 마감과 별개로 선행 구현한다. 기존 경로1 일정의 이번 예외는 Track B에 한정하며 v2.0 완료 선언·게이트 승격이 아니다. Track A/Honeytoken/Gingerbread 및 미끼200/403/404 응답 선택은 이번에 적용하지 않는다.

## 요청·출력 경계

신뢰된 로컬 Gateway 설정의 `prompt_canary_enabled`는 strict boolean이며 생략 시false다. HTTP 요청으로 변경할 수 없다. 활성화된 chat마다 새 합성 AEGIS_AI_CANARY_16HEX를 생성한다. OwnedOllamaBackend의 신뢰된 system 지시에만 경계 문구를 붙이고 원 사용자 JSON을 바꾸지 않는다. 숫자만 있는 접미부는 기존 카드번호 탐지와의 우연한 충돌을 피하도록 최대8회 재추첨하고 실패 시 요청을 허용하지 않는다. DLP 검사를 완화하지 않는다. 같은 요청의 marker만 검사하며 다른 요청 marker를 현재 요청의 유출로 확정하지 않는다. 모델/런타임/8K 및 버전은 유지한다.

반환 원문은 JSON 렌더링 전에, 최종 응답도 사용자 반환 전에 검사한다. 기존 bounded variant 검사기의 NFKC/zero-width/JSON/URL/Base64/hex 범위를 재사용하며 대소문자 변형도 비교한다. 분할·임의 암호화·모든 중첩 인코딩·의미적 변환을 완전히 탐지한다고 주장하지 않는다. 정상 대조는 통과하고 검사 실패는 차단/불가용으로 남긴다.

일치하면 AI_DECEPTION_CANARY_LEAK로403을 반환하고 원 응답/marker는 반환·감사 평문에 저장하지 않는다. 이벤트 타입AI_DECEPTION_CANARY_TRIGGERED·marker SHA·NORMALIZED/DECODED 구분만 추가한다. 이 변형 라벨은 정밀 decoder 종류를 확정하지 않는 제한적 표현이다.

## 기존 감사·SIEM·조사 재사용

GatewayAudit schema4는 CHAT/FINAL/BLOCK·백엔드 응답 관측·고정 사유와 hash/variant/type을 엄격히 검증한다. 기존1–3은 유지하며 relay가 새 메타데이터를 기존 aegis_gateway_audit_v1 큐에 전달한다. 기존 Wazuh100136을 사용하고 새 룰·서비스 재시작을 추가하지 않는다. 큐 전달과 실제 Manager 수신은 별도로 확인한다.

표준8878 조사 업무의 Canary 패널은 명시 조회만 수행한다. Manager 원문 본문·토큰·사용자·JWT는 노출하지 않으며 합성 여부와 모델 실행 기록/미확인을 분리한다.60초 cache 안에서 기존 WorkStore에 접수하고 이후 보존 업무·기존 보고서로 이어진다. 합성 입력은 synthetic_marker와 제목을 유지하며 source_origin은 보수적으로 NOT_VERIFIED다. 침해/실제 비밀 유출·운영 승인을 확정하지 않는다.

## 배포·원복 범위

이번 표준 콘솔에 조회·접수 UI를 배포했다. 운영 Gateway 프로세스의 private 설정은 활성화하지 않았으며 실제 Qwen 생성은 수행하지 않았다. 별도 합성 ASGI backend로 실제 코드 경로를 실행한 후 그 감사 이벤트를 실제 Wazuh에 전달했다. 따라서 native 모델 인수나 실제 운영 TLS chat E2E로 표시하지 않는다.

활성화는 기존 private Gateway 설정에 `prompt_canary_enabled: true`를 명시하고 소유 Gateway 수명주기에서 적용한다. 기존 모델·버전·ACL·relay 경로를 유지한다. 비활성화는false로 전환하되 기록을 삭제하지 않는다. schema4를 포함한 감사는 새 호환 parser를 유지해야 하며 이전 parser로 직접 원복하지 않는다. 로그·커서·업무·이전 FAIL은 보존한다.
