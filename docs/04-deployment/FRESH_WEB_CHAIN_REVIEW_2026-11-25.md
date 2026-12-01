# 새 웹 두 사례의 PCAP·EVE·Wazuh 실측 검토

> **후속 실행:** [실제 실행 결과](FRESH_WEB_CHAIN_EXECUTION_2026-11-25.md)에서 별도 r02의 두 HEAD·4PCAP·EVE0/1·같은 Wazuh 문서·한 원문의 Manager byte 비교·자체 현재 UI와 ONLINE15 복원을 확인했다. 이 문서 아래 BLOCKED는 실행 전 작성 시점이며 실패 이력과 전체 미인수 gate는 실행 기록에 구분해 보존한다.

Date: 2026-11-25, Asia/Seoul. 사용자 다음 단계 지시에 따라 [current guard 정합화](SENSOR_IDENTITY_RECONCILIATION_EXECUTION_2026-11-25.md) 이후 새 자료를 관측한다. 기존 VMware4VM/3zone·고정 주소·passive 무L3 monitor·Suricata8.0.6/Snort3.12.2.0/libDAQ3.0.27/Wazuh4.14.7을 유지한다. 새 ES/Trial·writer는 활성화하지 않는다.

## 실행할 좁은 범위

Attacker10.77.20.20에서 Victim10.77.30.20:80의 기존 정적 `/index.html`에 **정상 HEAD1회와 SQL 표식 HEAD1회**, 합계2회만 보낸다. SQL 실행·인증·무차별 대입·malware·public target 공격은 포함하지 않는다. 별도4-role `https://example.com/` HEAD는 승인 출구 모드의 정상 연결/거부 검증이며 공격 활동이 아니다.

관리 접속은 기존 pinned SSH keys·제공된 계정과 gateway의 direct-tcpip 경로를 사용한다. VM NIC/주소/route를 바꾸거나 새로운 호스트 listener·서비스를 만들지 않는다. Password는 foreground private TTY에서 메모리로만 사용하고 stdout/파일/argv에 보존하지 않는다.

1. fresh host 자원·네 VM 저장소 reserve, G/S ONLINE13/finalized/unarmed와 원래 fullguard, endpoint 주소·Victim neighbor·HTTP80 listener를 확인한다. 원 control state도 private 수신 사본에 보존한다.
2. 기존 고정 controller만 사용해 G/S를 VALIDATION14로 전환한다. `nft -c`와 적용 전 독립600초 rollback timer는 원 controller가 수행한다. 네 역할의 새 source-bound HTTPS 거부와 G/S named counter 증가를 원래 assembler로 결합한 뒤 finalize한다. 새 established-session 철회 시험을 했다고 주장하지 않는다.
3. 각 사례 전 Victim의 실제 gateway neighbor와 Sensor의 ≥11초 광범위 target SYN 유휴를 확인한다. quiet tcpdump는 본인 child만 종료하고 empty PCAP/cleanup·전후 상태를 확인한다. 주 capture 전에 quiet child가 끝나야 한다.
4. 새 원 EVE checkpoint를 잡고, Sensor/Victim capture 양쪽 READY 후 HEAD1회·1.2초 drain·소유 capture STOP을 수행한다. 캡처당64KiB/64record/25초, EVE append1MiB/5초 flush/300초 checkpoint 범위를 유지한다.
5. normal은 해당 tuple의 SID9010001rev3 대상 경보0만 허용한다. SQL은 정확한 tuple·HEAD·URI marker의1건을 보존한다. EVE packet이 ACK payload0이어도 그대로 보존하며 전체 요청이라고 주장하지 않는다. 실제 Sensor packet/time·Victim frame 가시성과 전체 PCAP EOF/checksum을 별도로 대조한다.
6. 정상 흐름과 중단 흐름 모두 실제 mode/timer를 확인하고 ONLINE으로 복구한다. 동일 mode/불확실 apply를 맹목 재시도하지 않는다. 복구는 기존 owned rollback/cleanup 또는 필요한 role의 새 ONLINE 적용·네 fresh HTTPS200/TLS0·finalize를 사용한다. 복구만 성공한 실패 run은 BLOCKED로 남긴다.
7. 원 EVE의 수신 시각을 실제 Root 관측으로 기록하고 같은 Wazuh index/document ID를 최소권한 metadata reader로 조회한다. `ONLINE`은 원천 시각/receiver 관측 ±600초를 만족해야 한다. 정확한 raw framing/PCAP/document commitment를 확인한 자료만 현재 실측으로 인수한다.

기존 capture/probe/verifier와 coordinator는 같은 bytes로 새로운 ACL-private tools 폴더에 복사한다. Root의 in-memory adapter가 legacy loopback 연결을 기존 gateway의 authenticated SSH direct-tcpip channel로 전달하고 credential prompt에 메모리 자격을 공급한다. 이 관리 전송 차이는 명시하며 guest capture/probe/verifier를 수정했다고 주장하지 않는다. VM packet 경로의 가시성은 실제 PCAP으로 검증한다.

## 안전 경계와 판정

현재 운영 PID48708·boot·YAML/managed/web rule hash와 native IPC를 수집 전후 재검증한다. Controller와 기존 source·원문·이전 evidence를 덮어쓰거나 서비스를 재시작하지 않는다. 실패·원본·복구·불확실 응답을 새 이름으로 남긴다. 관리 RPC가 불완전해도 수신한 bounded raw bytes와 완료 미확인을 보존하며 전체 mode를 재관측한다.

이 단계는 같은 사건의 전달·선택 탐지·원문 보존 파일·PCAP 무결성 범위다. 실제 ECS `event.original` 저장·Manager full_log UTF-8 동일성·전체 SIEM/E2E/Release를 추정하지 않는다. 새 Manager 비교도 실제 다른 bytes이면 FAIL로 기록한다. 과거 경보5건/사례3개를 현재로 옮기지 않는다.

준비한 preflight32개·EVE collector54개·driver12개 합계 **로컬98개**는 합성/모의 시험이다. 실제 실행 PASS가 아니다. 최신 실행 plan의 source/command/SSH-key pin과 private receipt, 원복 후 실제 관측 및 공개 선별 evidence를 후속 실행 기록에 연결한다. 기존 역사 원장9 PASS/5 BLOCKED는 바꾸지 않는다.

Status: BLOCKED — 작성 시점 실제 새 traffic/capture/문서 인수 전.
