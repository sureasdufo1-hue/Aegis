# Dashboard provider 선택 계약

작성일: 2026-11-25, Asia/Seoul. 범위는 대시보드의 초기 provider 선택과 기존 명시적 선택 API다. [AI 결정 기록](01-architecture-decision.md)의 native Python·Mock 개발 경계와 [구현 계획](../04-deployment/10_IMPLEMENTATION_PLAN.md)의 AI 장애 시 Core SOC 독립 운영 원칙을 따른다. 모델 기준선의 문서 충돌을 이 수정으로 해결하거나 새 모델·버전을 승인하지 않는다.

`dashboard/app.py`를 import할 때 `LLM_PROVIDER`가 없거나 빈 값, `mock`, 알 수 없는 값이면 `MockLLMProvider`를 선택한다. Ollama 자동 탐색·health check를 하지 않으며 선택하지 않은 live 설정을 파싱하지 않는다. Mock health API의 `is_mock_provider=true`와 “Mock Baseline - 실제 LLM 아님” 표시는 유지한다. 이 표시는 합성 개발 결과를 실제 모델 인수로 사용할 수 있다는 뜻이 아니다.

`ollama`, `live`, `real`을 명시한 경우에만 기존 Ollama 생성 경로를 사용한다. 기존 endpoint/model/timeout/fallback 인자 처리와 기본값은 그대로다. 생성 자체가 모델 가용성·설치 digest·runtime 버전·추론 성공을 증명하지 않는다. 해당 명시적 기동 경로에서도 import 시 health check를 추가하지 않았다.

`/api/ai/provider/select`에서는 정확한 provider 이름 `ollama`, `live`, `real`을 모델 이름 별칭으로 오인하지 않는다. 이 세 이름은 요청한 model과 timeout을 유지한다. 기존 `provider_type`/`model_name` 필드와 `qwen`/`llama` 모델 별칭은 계속 지원한다. 명시 선택의 기존 health check와 503 처리, 실패 시 기존 provider 유지, Mock 복귀 동작을 유지한다.

회귀 시험은 실제 모듈 import와 실제 route/constructor를 실행하고, 모델 health check와 HTTP 연결을 시험용 함수로 대체한다. 승인·격리·audit 저장소는 임시 작업 디렉터리로 분리한다. 테스트 입력과 fake health 결과는 **SYNTHETIC**이며 로컬 시험 실행 기록과 구분한다. TestClient의 프로세스 내부 ASGI 제어용 socket은 모델·SIEM 서버에 대한 요청이나 실제 API 서버 배포가 아니다.

모델 digest/version의 실제 강제, live provider의 서버 측 인가, 실모델 추론, 실제 SIEM·외부 API 연결, RAG 전체 정책과 AI 전체 인수는 이 수정의 시험 범위 밖이며 **BLOCKED / NOT VERIFIED**다. [EV-REPO-012](../../evidence/EV-REPO-012/metadata.md)는 변경 전 실패와 수정 후 한정 로컬 회귀를 기록한다.
