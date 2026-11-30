# 알림 채널 선택·시험 격리 마무리

Status: PASS — 소프트웨어 모의 전송과 실제 표준 콘솔의 기존 발송 차단 범위. IMPLEMENTATION IN PROGRESS.

## 변경

기존 send_test_notification(channel)는 인자를 무시해 설정된 모든 채널에 발송할 수 있었다. dispatch_incident의 명시 channel 선택을 연결하고 slack/discord/webhook만 허용한다. None은 기존 전체 선택이고, 잘못된 값은 invalid_channel로 반환하며 전송·이력·쿨다운을 바꾸지 않는다. 선택한 채널이 미구성이면 다른 채널로 우회하지 않는다. dry_run은 선택 채널의 모의 결과만 만든다.

시험 발송에는 같은 설정·HTTP client를 쓰는 별도 process-local dispatcher를 사용한다. 원 dispatcher의 실제 IP 쿨다운을 읽거나 갱신하지 않으며 모의/성공/실패 이력만 원래 bounded 이력에 추가한다. 테스트 문안의 근거 없는 ‘다단계’ 표현도 제거했다. 모든 이력 추가를 공통100건 제한으로 처리해 diagnostic/throttled의 조기 반환에서도 이력이 무제한 증가하지 않는다. 영속 저장소·재시도·외부 발송 경로를 추가하지 않는다.

기존 API의 legacy POST403은 유지한다. 채널 선택 기능은 기존 dispatcher/명시 시험 caller의 동작 수정이지 새 HTTP 발송 권한이 아니다. 기본 auto_dispatch=false/dry_run=true, 원 판정·조치 승인 분리와 VMware/모델/고정 버전을 유지한다.

## 구현 묶음 후 확인

신규 채널 범위16개·기존21개·선택 API3개, 최종40 PASS/0 FAIL/0 SKIP/기존 deprecation warning1이다. 실제 외부 서버 대신 MockTransport로 모든 채널 설정 중 단일 선택, 모의·실제HTTP 모사, 잘못된 타입/이름, 미구성 선택, 기존 실제 쿨다운 불변, 두 조기 반환의105회/최근100개를 확인했다. 기존 합성 출처·심각도·실패 상태 계약도 유지한다.

최초 묶음은39 PASS/1 FAIL이었다. 이전 시험이 원 dispatcher 인스턴스의 formatter를 가로채고 있어 별도 시험 dispatcher의 합성 payload를 포착하지 못했다. 기존 class 메서드를 monkeypatch로 가로채는 시험으로 수정해 실제 호출을 검사했다. 실패 XML을 보존하고 최종 분모와 합산하지 않는다. 소유 Python3개 Ruff/whitespace 통과. API3개는 현재 작업 트리의 기존 시험을 실행했고 해당 파일의 누적 변경은 이 커밋에 넣지 않는다.

소유 표준 콘솔의 live handle 확인→기존 stop-file 정상 종료/exit0→같은8878 loopback·설정·journal·model/ELK off 재실행을 했다. 실제 GET200의 채널 미구성·모의 기본값을 먼저 확인하고, localhost의 channel=slack 시험 POST가403이며 전후 이력이 동일함을 확인했다. 업무 journal bytes도 동일하다. 외부 메시지0·새 모델/VM/SSH/트래픽/규칙/방화벽 변경0이다.

실제 Slack/Discord/Webhook 수신, 채널별 운영 쿨다운·영속 이력·운영 집행/TTL·전체 E2E는 NOT VERIFIED다. 실제 사건 쿨다운은 기존 IP 단위이며 이번 변경으로 채널별 정책을 만들지 않았다. 기존 FAIL·정식 전체 게이트를 유지한다.

Evidence: [EV-SOAR-003](../../evidence/EV-SOAR-003/metadata.md). Git main / 기반4985d11 / 추가 커밋 이력 참조.
