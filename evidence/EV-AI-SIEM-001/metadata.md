# EV-AI-SIEM-001 — Gateway 최종 감사의 Wazuh·ELK 전달

Date: 2026-11-30 KST. Result: **PASS — 실제 서비스에서 발생한 합성 시험 입력2건의 최종 감사 연결만**.

Gateway TLS1.3/CA·hostname 검증 → 로컬 감사6행 → FINAL2행 → 기존 Manager queue → Wazuh100135/level3·100136/level10 → Wazuh Indexer2문서 → 기존 Logstash → ES2문서 → 실제 Kibana Discover Documents2를 확인했다. [선별 연결](summary.json)·[원본 해시 목록](artifact-manifest.json)·[실행 및 운영 절차](../../docs/04-deployment/GATEWAY_AUDIT_SIEM_EXECUTION_2026-11-30.md)를 참조한다.

동일 Gateway 감사 ID/요청 ID·원 LF행 SHA를 Manager의 metadata-only full_log와 대조했고, Manager 원 JSON행의 SHA/bytes가 ES의 source_record_sha256/bytes와 일치했다. Wazuh Indexer에서는 같은 Manager ID·rule·Gateway ID/hash를 확인했다. 읽기용 Indexer 확인은 Manager에 이미 구성된 관리자 자격의 명시된 내부 조회이며 앱 reader 권한 증명이나 fallback이 아니다. ES 확인은 기존 제한 reader를 사용했다. 새 계정·role·API key 생성0이다.

입력은 SYNTHETIC이며 실제 운영 공격·침해 판정이 아니다. ELK fragment의 선언 출처 NOT_VERIFIED·accepted=false를 유지했다. 원문 prompt/response/JWT/key/user/tenant는 relay 또는 공개 증거에 포함하지 않았다. Gateway의 상세 필드를 ES에 소급 추가하지 않았으며 기존 source-record hash로 연결한다.

최종 회귀114 PASS/1 SKIP, Ruff3파일 통과. 과거111/113 PASS를 더하지 않는다. native configuration 검사 exit0, 기존 Manager 프로세스 restart exit0, client.keys bytes 보존, 이후 Agent001/002 Active를 확인했다. 기본적으로 비활성인 선택 daemon 때문에 `wazuh-control status`가 exit1을 반환한 사실은 보존하며 필수 daemon의 각 running 행과 구분했다.

첫 follower 종료1·첫 Manager 조회0건을 보존했다. 최초 정확한 예외 원인은 미확인이다. 재개 후 같은 두 ID가 전달됐고 보완한 follower의4초 재개에서는 queue 제출0·exit0이었다. 중간 실패에는 중복 가능성이 있는 at-least-once 전달이며, cursor와 socket 제출은 단일 transaction이 아니다.

검증용 Gateway는 종료했고18080 listener 부재를 확인했다. 유한 relay도 종료했다. Wazuh·ELK는 기존 구성·볼륨·버전으로 유지했고 새 listener·컨테이너·VM·모델·자동 조치는 만들지 않았다. 규칙100137의 실제 경보 수신은 이번 인수 밖이다.

전체 TC-E2E-002·상시 수집·장애 무손실·50ms 성능은 미인수다. 측정한 전체 TLS 요청 시간은303.577/648.890ms다. 모델 backend가 구성되지 않은 검사 API를 실제 chat 모델의 전송 차단이나 직결 우회 방지 인수로 확대하지 않는다. 원장·이전 FAIL·v3.0 기만/Canary 일정은 그대로다.
