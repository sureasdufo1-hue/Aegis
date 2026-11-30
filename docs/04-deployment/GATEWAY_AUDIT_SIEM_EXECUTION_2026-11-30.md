# Gateway 감사 → Wazuh → ELK 연결

2026-11-30 KST. 기존 Gateway의 최종 감사 결과를 Wazuh4.14.7·ELK8.19.20에 연결했다. **실제 TLS 서비스의 합성 시험 입력2건**을 사용했으며 운영 공격·실제 침해 사례로 표시하지 않는다. 기만·AI Canary는 구현하지 않았고 v3.0 일정으로 유지했다.

## 전달 경로

```text
GatewayAuditLog (기존 잠금·검증·digest-only JSONL)
→ run_gateway_audit_relay.py (검증된 FINAL 레코드만)
→ 기존 Docker CLI / 정확한 Manager ID / 로컬 UNIX datagram queue
→ Wazuh JSON decoder / 규칙100135·100136·100137
→ Manager alerts.json → 기존 Filebeat → Wazuh Indexer
                         → 기존 Logstash → Elasticsearch → Kibana Discover
```

Manager 내부 큐는 [Wazuh의 표준 메시지 형식](https://documentation.wazuh.com/current/development/message-format.html)을 사용한다. 새 수신 포트·VM·볼륨 mount·Agent 등록키·rsyslog listener를 추가하지 않았다. Docker 접근 권한을 가진 신뢰된 로컬 실행자가 전달기를 실행하며 HTTP 사용자가 컨테이너·실행 파일·명령을 선택하지 않는다.

전달 필드는 감사 ID·요청 ID·시각·원 LF행 SHA·route/phase/decision/reason·backend/model 상태·명시 입력 출처뿐이다. 프롬프트·응답·원 detail 문자열·JWT·키·사용자/tenant 원문은 전달하지 않는다. Wazuh `full_log`에도 이 선별 metadata JSON만 들어간다. 기존 원 감사 파일은 별도로 보존한다.

100135는 최종 수신(level3),100136은 BLOCK/REJECT(level10),100137은 UNAVAILABLE(level5)다. 침해 판정·공격자 귀속·ATT&CK·자동 차단을 생성하지 않는다. 이번 native 결과는100135/100136만 확인했으며100137의 실제 수신은 미검증이다.

## 표준 실행

Gateway의 선택 config에 있는 `audit_log`를 `--source`로 지정한다. source의 기존 `.lock`을 공유해 읽으며 누락·손상 파일을 생성/복구하지 않는다. state의 parent는 기존 private 디렉터리여야 한다.

```powershell
python scripts/run_gateway_audit_relay.py --source C:/OPERATOR_PRIVATE/gateway-audit.jsonl --state C:/OPERATOR_PRIVATE/gateway-relay-state.json --docker "C:/Program Files/Docker/Docker/resources/bin/docker.exe" --manager-id ACTUAL_64_HEX_MANAGER_ID --provenance SYNTHETIC --follow-seconds 1800
```

Manager ID는 현재 `docker --context desktop-linux inspect --format '{{.Id}}' soc-wazuh-manager`로 확인한 값을 명시한다. 전달 전 name/image4.14.7/running/동일 ID를 다시 검사한다. 이미지를 받거나 서비스를 기동하지 않는다. `--follow-seconds` 생략 시 한 snapshot(최대64행)을 처리한다. 연속 모드는 최대8시간이며 무제한 daemon·자동 재기동·자동 서비스 등록은 아니다. source4096KiB/8192행 한도는 기존 감사 저장소의 한도이며 무한 rotation을 지원하지 않는다.

출처 기본값은 NOT_VERIFIED다. 이번 시험만 명시적으로 SYNTHETIC을 사용했다. 기존 Wazuh fragment의 선언 출처는 계속 NOT_VERIFIED이며 실제 수집됐다는 사실로 LIVE_MEASURED·accepted=true·침해 확정으로 바꾸지 않았다. ELK에 Gateway 필드를 새로 복제하지 않고 기존 원행 hash로 연결했다. Gateway 요청 ID와 상세 이유는 Wazuh 문서 또는 해시 연결 근거에서 확인한다.

## 전달 보장과 실패 처리

state는 source 경로·출처 결속과 소비한 prefix SHA/행 수를 보존한다. source 변경·축소·cursor 변조·출처 재지정은 조용히 초기화하지 않는다. 같은 state를 재사용하면 이번 확인에서 재전송0이었다.

큐 제출 뒤 cursor를 fsync/replace한다. socket send와 cursor commit은 단일 transaction이 아니므로 **at least once**다. 중간 실패는 중복 가능성이 있으며 감사 ID로 대조해야 한다. `events_queued`는 Manager 큐에 보낸 수이지 색인 확인·무손실·고유 사건 수가 아니다. follow 모드의 원천/cursor 읽기 실패는 숫자null로 표시하고 연속3회면 종료한다. `.pending` 잔재는 자동 삭제/승계하지 않는다. 운영자가 상태와 실제 수신을 대조해 처리한다.

## 실제 결과

- Manager configuration 검사 exit0 후 기존 프로세스만 restart exit0. 컨테이너 재생성0, 기존 client.keys byte 동일, Sensor001/Victim002가 이후 Active임을 확인했다.
- 새 Gateway에서 정상200/ALLOW·합성 주입403. 감사6행 중 FINAL2행만 전달했다. 모델 호출0이다.
- 같은 감사 ID/요청 ID와 원 LF행 SHA → 선별 queue JSON의 full_log SHA → Manager 원 JSON행 SHA/bytes → 같은 Wazuh Indexer·ES 문서를 대조했다.
- Manager `1796002291.19276` /100135와 `1796002291.17915` /100136을 확인했다. Wazuh Indexer의 같은 두 문서는 HTTP200으로 조회했다.
- 기존 제한 ELK reader에서 정확한 원행 SHA2개로 조회한 total은2였다. ES 문서 ID는 `66a367765e326b779e3f580c2a457f2563216ee0c08cd06c0772a5cdb0c3ceb8` / `36b686fe49e2eab5f210a8ee64214af103fde271300affca333c80075043dde8`다.
- 실제 Kibana Discover에서 UTC01:31:00~01:32:00, `rule.id : ("100135" OR "100136")`로 Documents2와 두 문서의 ID·hash·level3/10·Agent000을 확인했다. 화면은 열어 두었고 screenshot 파일은 생성하지 않았다.
- 최종 회귀114 PASS/1 SKIP. 최초111/113 PASS와 중복 합산하지 않는다. Windows 환경의 기존 미실행 시험은 그대로다. Ruff3파일 통과. 수정 후 cursor 재개 follow4초에서 새 queue 제출0·exit0을 확인했다.

첫 follower는 고정 오류로 중단돼 정확한 최초 예외 원인은 미확인이다. 당시 Manager 일치0 영수증을 보존했다. 같은 원천·ID를 재사용한 후속 제출이2건을 전달했다. 이후 원천 읽기 실패를 세 번까지 제한 재관측하도록 보완하고 해당 회귀를 확인했다. 처음부터 계속 무손실이었다고 주장하지 않는다.

## 상태와 남은 범위

[EV-AI-SIEM-001](../../evidence/EV-AI-SIEM-001/metadata.md)의 **선택2건 연결만 PASS**다. Gateway와 relay의 유한 시험은 종료했고18080 리스너가 없음을 확인했다. Wazuh/ELK의 기존 운영 상태·종료 기한은 유지했다. 상시 daemon 등록이나 모든 미래 요청 전달은 이번 인수가 아니다.

전체 TC-E2E-002는 아직 미인수다. 이번 API는 `/v1/prompt/inspect`이며 실제 모델 backend가 구성되지 않았다. chat 경로의 backend 계측·모델 직결 우회 방지·50ms 성능·감사100%/장애 무손실은 별도 확인 대상이다. 이번 전체 TLS 요청 시간303.577/648.890ms를 검사기 단독 성능이나50ms 통과로 표시하지 않는다. 정식14게이트10 PASS/4 BLOCKED와 이전 FAIL을 유지한다.

## 원복

먼저 전달기를 종료한다. 저장된 cursor/감사/원 실패는 보존한다. 이번 변경 전 `local_rules.xml.before`와 현재 소스의 차이가 새100135~137 group뿐인지 확인하고 해당 group만 원복한 뒤 `wazuh-analysisd -t`, 필요한 Manager reload를 수행한다. 기존 rules/decoder 디렉터리를 통째로 덮어쓰지 않는다. 실제 원복은 수행하지 않았다.
