# 관측 알림의 판정·전송 결과 정정

Status: PASS — 알림 소프트웨어·MockTransport 및 실제 콘솔 설정 조회 범위. IMPLEMENTATION IN PROGRESS.

## 원인과 수정

기존 dispatcher는 채널500 실패·미구성·모의 실행에도 completed를 반환했고, 모든 시도 뒤 쿨다운을 기록해 실패 후 실제 전달을 억제했다. 비CRITICAL을 모두 HIGH로 설명하고, 없는 ATT&CK를 T1046/T1190으로 채우며 플레이북 경로와 nft 차단 명령도 생성했다. 테스트 알림은 SYNTHETIC 선언 없이 다단계 침해 확정/CRITICAL로 만들었다. 공개 마스킹에 webhook 끝6문자가 남고 오류 응답·예외의 private 값도 이력으로 노출할 수 있었다.

- 결과를 completed/failed/partial_failure/dry_run/not_configured로 구분한다. suppressed/throttled는 유지하며 실제 성공 채널이 있을 때만 쿨다운을 기록한다. completed는 구성된 채널의200/204 응답일 뿐 수신자의 열람·보안 대응 성공이 아니다.
- 기본 자동 발송은false·dry_run은true다. 신뢰된 기존 명시 환경 설정은 존중한다. 이번 실행은 실제 수신자·webhook을 구성하거나 외부 메시지를 전송하지 않는다.
- 실제 규칙 심각도를 표시하고 출발지/관측 대상이라는 중립적 필드와 선언된 자료 출처를 사용한다. 미제공 기법·플레이북은 NOT VERIFIED, generic 기법은 빈 배열·권고 명령은null·조치 승인NOT_ASSESSED다. generic event_type은 명시된 기존 CONFIRMED_COMPROMISE 외에는 security_observation이다. 기존 입력의 상태를 독립 검증했다고 주장하지 않는다.
- 테스트는 단일 웹 단계·HIGH·SYNTHETIC·SUSPICIOUS_ATTEMPT로 표시한다. 실제 토큰을 URL 조각으로 보여주지 않고 HTTP 오류는 코드만, transport 오류는 고정 코드만 남긴다. 이전 이력·증거의 원 FAIL은 덮어쓰지 않는다.

## 구현 묶음 후 확인

기존9개와 신규12개, 총21개가 PASS/0 FAIL/0 SKIP이다. 실제 외부 요청 대신 httpx.MockTransport로 실패·부분 성공·200/204·미구성·private 오류 body/예외·합성 테스트 출처·심각도5단계·누락 근거를 확인했다. 합성 확인이며 Slack/Discord 실제 수신이나 전체 SOAR 인수가 아니다. 소유3개 Python 파일의 Ruff/whitespace 검사는 통과했다. 최초 lint8진단은 기존 중복 list/set6개와 변경f-string/broad-exception2개였으며 소유 범위에서 수정했다.

실제8878 설정GET200에서 전환 전 채널0·dry_run=false·auto_dispatch=true를 관측했다. 소유 표준 콘솔의 live handle을 확인하고 stop-file 정상 종료/exit0 후 같은 설정·loopback·journal·model/ELK off로 재실행했다. 변경 후 GET200·채널0·dry_run=true·auto_dispatch=false를 확인했다. 조사 journal 전체 bytes 동일, 새 모델·VM/SSH/트래픽·ELK 기동·규칙/방화벽·버전 변경0·외부 메시지0이다. 운영 승인/조치 집행 경로는 새로 연결하지 않았다.

## 한계와 후속

수신자 확인·전달 재시도/채널별 쿨다운·프로세스 재시작을 넘는 이력 보존·실제 운영 집행/TTL·전체 E2E는 이번 범위가 아니다. partial_failure에도 성공한 전송의 IP 쿨다운은 적용되며 실패 채널을 자동 재시도하지 않는다. 기존 test 알림의 channel 인자별 라우팅은 아직 구현되지 않았으므로 특정 채널만 검증했다고 주장하지 않는다. 원장10 PASS/4 BLOCKED·이전 FAIL·승인 VMware/모델/고정 버전을 유지한다.

Evidence: [EV-SOAR-002](../../evidence/EV-SOAR-002/metadata.md). Git main / 기반a599b91 / 추가 커밋 이력 참조.
