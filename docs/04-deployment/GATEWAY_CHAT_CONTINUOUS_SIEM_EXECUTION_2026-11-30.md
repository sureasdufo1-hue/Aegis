# Gateway 상시 감사 전달과 실제 chat 경로 확인 — 2026-11-30

현재 Gateway 프로세스가 살아 있는 동안 감사 전달을 자동 실행한다. 실제 인증된 chat의 차단/허용 각 1건을 Wazuh Manager → Wazuh Indexer → 기존 Logstash/Elasticsearch → Kibana Discover까지 대조했다. 기능 연결 범위는 PASS다. 성능 목표와 전체 릴리스는 PASS가 아니다. 근거: `evidence/EV-AI-SIEM-002/`.

## 실행 경로

```powershell
python -u -X utf8 scripts/run_ai_gateway.py --config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-chat-siem-2026-11-30/gateway-model-config.private.json --siem-config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-chat-siem-2026-11-30/relay-config.private.json --port 18080
```

이 명령은 현재 실행 중이므로 중복 실행하지 않는다. 확인 시 Gateway PID 19932는 `127.0.0.1:18080`, 소유 Ollama PID 17272는 `127.0.0.1:11434`에서 수신했다. TLS 1.3·CA·호스트명 검증을 사용했다. 공개 리스너, 신규 수집 포트, VM NIC·주소·방화벽 변경은 없다. 고정 모델·VMware·서비스 버전은 유지했다.

설정 형식은 `config/gateway-audit-relay.example.json`을 따른다. 실제 관측한 Manager 전체 ID, Docker 실행 경로, 별도 커서 경로와 provenance를 명시한다. 중복/미정의 JSON 키, 잘못된 Manager ID, 원문과 커서의 동일 경로를 거부한다. 암호·키를 명령행이나 공개 문서에 넣지 않는다.

`--siem-config`는 Gateway 수명에 결속된 worker를 시작한다. 첫 소스 처리에 성공하기 전에는 HTTP 서버를 시작하지 않는다. 전달 worker가 비정상 종료하면 Gateway의 새 요청 수락도 종료하도록 요청한다. 정상 종료 시 worker를 중단·join한 뒤 감사 파일을 닫는다. 단독 전달 실행기는 명시적인 `--follow`도 지원하며 기존 유한 `--follow-seconds`와 상호 배타적이다. 통합 worker에는 8시간 종료 타이머가 없다.

기존 Manager `4.14.7`의 정확한 컨테이너 신원/이미지/실행 상태를 확인하고 기존 Unix queue로 FINAL 메타데이터만 전송한다. 프롬프트·응답 본문·JWT·비밀값은 SIEM으로 보내지 않는다. 커서는 전송 확인 뒤 기록하며 at-least-once다. 비정상 중단 후 중복 전달은 가능하고, queue 접수 건수를 색인 성공 건수로 간주하지 않는다.

## 실제 chat 결과

기존 신뢰 설정의 `tier1_analyst` 테스트 주체로 `/v1/chat/completions`를 호출했다. 요청 내용은 **합성 시험 입력**이며 실제 침해가 아니다. 고정된 네이티브 모델 서버와 실제 SIEM 경로에서 관측했다. 운영 전달 설정과 ELK의 provenance는 `NOT_VERIFIED`를 유지했다. 전체 스트림을 합성 또는 실측 공격으로 일괄 승격하지 않는다.

| 항목 | 차단 요청 | 정상 대조 요청 |
|---|---|---|
| UTC 요청 시작 | 01:57:59.633253 | 01:57:59.828848 |
| HTTP | 403 | 200 |
| FINAL 판정 | BLOCK / PROMPT_DIRECT_OVERRIDE | ALLOW / GATEWAY_OUTPUT_ALLOWED |
| 모델 전송·응답 | 모두 false | 모두 true |
| 네이티브 생성 기록 | 0 → 0 | 0 → 1 |
| 전체 TLS 왕복 | 180.118 ms | 93,148.466 ms |
| Wazuh 규칙 | 100136 / level 10 | 100135 / level 3 |
| Manager 경보 ID | 1796003880.20651 | 1796003973.22012 |

차단은 인증 거절이나 미연결 백엔드 오류가 아니다. 같은 권한의 정상 대조 요청이 승인 모델을 실제 호출했고, 주입 요청은 보안 사유로 백엔드 전송 전에 차단됐다. 최상위 HTTP 수신 요약의 `model_executed: null`을 false로 바꾸지 않고, FINAL 감사와 생성 기록으로 판단했다.

Manager의 원문 LF 레코드 SHA-256:

- 차단: `60b5e9132e61465a7d383be08fb29f62d9fa7cf5aacad7646188f9f97da0988f`
- 허용: `5a174b22f20e56d79e57ab9cd27bc127c41f4327e9a6012e1ddf8301a525ca99`

두 해시가 Gateway 기록 ID/요청 ID와 연결되고 Wazuh Indexer 2건, ELK 2건과 일치했다. 기존 제한 ELK reader로 조회했으며 만료된 Wazuh 앱 reader에 대체 자격증명을 넣지 않았다. Wazuh Indexer는 기존 Manager 내부의 명시적 관리 읽기로 별도 대조했다.

Kibana `soc-lab-live` 공간의 기존 Discover에서 10:57:45~11:00:00 KST, 위 두 해시 필터로 **Documents 2**와 규칙·level·문서 ID·`NOT_VERIFIED` 표시를 직접 확인했다. 새 saved object나 역할을 추가하지 않았다. CUA 접근성 트리 확인 결과를 로컬 receipt로 보존했고 스크린샷 파일을 생성했다고 주장하지 않는다.

## 확인·운영 한계

- 최종 영향 검사: **179 PASS / 1 SKIP**, 실패 0. SKIP은 Windows 사용자 symlink 권한 부재다. 기존 Starlette/httpx deprecation 경고 1건을 보존했다. 중간 실행 수를 합산하지 않았다. 변경한 Python 4개 파일 Ruff 통과.
- 기능 연결 두 사례만 PASS. 차단 전체 왕복은 50ms를 초과하고 정상 요청은 15초를 초과했다. 성능은 FAIL로 남긴다. 전체 왕복에서 순수 검사 지연만 분리 측정하지 않았으므로 검사 전용 latency를 추정하지 않는다. 전체 TC-E2E·릴리스 PASS로 확장하지 않는다.
- 현재 서비스는 실행 중이다. OS 재부팅 자동 시작·장애 후 자동 재실행·24시간 내구성은 구현/확인하지 않았다. worker 수명과 장애 결속은 회귀 검사로 확인했으나 현재 네이티브 프로세스를 끝내고 복구한 것으로 보고하지 않는다.
- 기존 감사 파일의 4MiB/8,192행 제한과 모델 요청 예산을 유지했다. 이번 모델 예산은 2회 중 1회 사용, 1회 남았다. 한도를 무시하는 무제한 운영/자동 확장·로그 rotation은 구현하지 않았다.
- ELK 기존 종료 시각 **2026-11-30 16:03:12 KST**와 자원/용량 가드를 유지한다. Gateway worker와 Wazuh 전달 수명은 ELK 운전 창과 별개다. ELK가 상시 색인된다고 주장하지 않는다.
- 네이티브 모델의 RAM 입장 기준을 낮추지 않았다. 유휴 Attacker만 임시 soft suspend 후 같은 VM을 재개했고, 복원 receipt에서 원래 4개 VM 실행을 확인했다. 다른 VM과 기존 Wazuh/ELK는 보존했다.
- EV-AI-SIEM-001의 초기 전달 실패 등 이전 FAIL은 수정하지 않았다. 공식 runtime gate 레지스트리 SHA-256 `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`도 변경하지 않았다.
- 모델 출력은 분석가 판정·조치 승인이 아니다. 기만·AI Canary는 **v3.0**으로 유지하며 이번에 구현하지 않았다.

원문 감사·커서는 계속 변하므로 증거 manifest는 별도 snapshot 파일을 가리킨다. 보호된 설정/키/전체 모델 로그는 Git에 추가하지 않는다. 복구 시 기존 커서와 원문을 보존하고 동일 실행 경로를 사용한다. 이전 launcher와 relay 사본은 해당 runtime 폴더의 `.before` 파일로 보존했다.
