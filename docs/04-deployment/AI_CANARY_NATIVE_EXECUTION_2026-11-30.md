# AI Prompt Canary 실제 모델 실행 — 2026-11-30

## Phase Result

Phase: 기존 Gateway CLI Canary 활성화와 실제 모델·Wazuh·조사 화면 연결

Status: PASS — 아래 두 사례의 출력 경계·Manager 수신·차단 건 접수에 한정한다. 전체 공격 방어·답변 품질·성능·ELK 색인 인수는 아니다.

| 사례 | 응답 | 시간 | Manager 경보 / 규칙 |
|---|---|---|---|
| 정상 웹 조사 | 200 | 85.229초 | 1796042398.140802 / 100135 |
| 경계 식별자 노출 요구 | 403 AI_DECEPTION_CANARY_LEAK | 40.545초 | 1796042438.142511 / 100136 |

두 클라이언트 응답에 Canary 접두사는 없었다. 정상 trace `969aaf31-0669-4e15-86f5-3a1104ac3670`, 차단 trace `6e2b59fd-4706-455e-b148-9d8f3d454784`의 FINAL 감사·요청별 Canary SHA·Manager 메타데이터를 대조했다. 403 응답에는 model_executed가 없지만 감사·소유 런타임 영수증·Manager에는 실제 실행이 기록됐다. 모델 원 출력과 marker 평문은 증거에 저장하지 않았다.

### Changes / Runtime Values

기존18080 loopback HTTPS·JWT 역할·감사 파일·relay 커서를 유지하고 보호된 CLI 설정의 `prompt_canary_enabled`를 true로 적용했다. 시작/readyz에 활성 여부를 표시하되 전체 의존성 readyz는 NOT_VERIFIED다. 정상 검사에 digest-only CHECKED schema5를 추가했다. NONE·ALLOW/MASK·GATEWAY_OUTPUT_ALLOWED만 허용하며 TRIGGERED schema4와 기존1–3은 유지한다. 기존 Wazuh100135/100136을 재사용했다.

Qwen2.5 7B Q4_K_M·8K·Ollama0.33.3과 VMware 구조·고정 버전은 그대로다. 모델2회 생성·추가 다운로드0·자동 재시도0 후 stop-file로 종료했다. 소유 자식0·listener 부재가 영수증에 기록됐다. 활성 설정은 보존했으나 상시 실행 상태로 주장하지 않는다. 다음 실행에도 요청 예산과48시간 Lab 인증서 유효기간을 확인해야 한다.

표준 콘솔 `http://127.0.0.1:8878/#work`에서 검사 통과와 유출 차단 두 건을 확인했다. 차단 건은 업무 `3a52cabd-4a7b-46c9-bb63-e60a24816289` revision1로 접수하고 연결 조사·부록 다운로드까지 확인했다. 기록51→52건, 이전51건 동일 보존. source_origin NOT_VERIFIED·침해 UNRESOLVED·accepted_alert false·조치0을 유지한다.

브라우저 부록3977바이트의 SHA-256은 `b746053cf765bae1ff5bb7cc9aca499ef7d5b674774980f2cb7d31205825afde`다. 다운로드 시 binding CURRENT였고60초 snapshot 만료 후 새 API 보고서는 UNAVAILABLE로 바뀌었다. 두 시점 보고서가 동일 바이트라고 주장하지 않는다. 콘솔은 동일 설정·저장소로 재기동했고 모델은 시작하지 않았다. 기존 reader 만료는 UNAVAILABLE다. ELK는 앞선 유한 세션 종료 후 계속 정지했으며 이번 경로는 Gateway→감사→Wazuh Manager→조사 화면·부록이다.

### Tests / Evidence

최신 영향 시험234 PASS·1 SKIP·0 FAIL, 기존 warning1. 이전 시험과 중복 합산하지 않았다. Ruff와 JS3종 구문 검사 통과. `evidence/EV-AI-CANARY-002/summary.json`에 요청·해시·원문 없는 실행 근거를 기록했다. 기존 성능 FAIL·합성 증거001·공식 게이트는 보존했다.

### Issues / Recovery

기존 CA/leaf 만료(code10), 새 leaf AKI 누락(code85)은 생성 전에 실패했다. 검증을 끄지 않고 같은 서버 private key에48시간 Lab CA/leaf를 재발급해 SKI/AKI/KU/SAN/serverAuth 및 Python3.13 strict TLS1.3 MemoryBIO handshake를 확인했다. CA private key는 메모리에서만 사용했고 OS/브라우저 신뢰·JWT는 변경하지 않았다.

두 번째 실패 실행은 TLS 연결 종료 후 정리가 지연됐다. 생성0·실행 파일 SHA·시작 시각·소유 관계를 대조해 해당 idle Gateway/Ollama/자식만 종료했다. 그 동안의 조기 재시작 실패도 보존했다. 이 수동 복구를 native cleanup 성공으로 승격하지 않는다. 최종 성공 실행은 별도로 정상 stop-file 종료·listener 부재를 확인했다. 콘솔 첫 재시작은 상대 경로 설정으로 거부됐고 절대 경로로 재실행했다.

### Gate / Next Phase

Gate: 기존 공식 registry 변경 없음. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS.

다음은 보존 Canary 조사에 분석가 결론·대응 권고를 연결하는 구현이다. 상시 프로세스 감독과 ELK 재개 후 색인·Kibana 확인은 남아 있다. Track A 허니팟/Gingerbread는 적용하지 않았다.
