# 승인 단일 SSH 질의의 수집·분류 조사

Status: **PASS — 이번 단일 관측의 원천·Manager·Indexer·조사 화면·보고서 연결만**. 전체 인증 시나리오와 Core 완료는 아니다.

## 대상과 확인한 사실

2026-11-30 23:59:08 KST, 승인 Lab의 Attacker `10.77.20.20`에서 Victim `10.77.30.20:22`로 존재하지 않는 사용자에 대한 `auth_none` 질의 **1회**를 보냈다. 비밀번호 요청0회·자동 재시도0회이며 인증은 거부됐다. 잘못된 비밀번호나 무차별 대입 시험으로 부르지 않는다. 운영 계정의 관리 SSH 접속은 별도이며 정상 양성 대조군으로 계산하지 않았다.

| 근거 | 실제 관측 |
|---|---|
| Manager | `1796050748.153102`, `2026-11-30T14:59:08.895+0000` |
| 분류 주체 | Wazuh4.14.7, rule5710 / level5 / decoder sshd |
| Agent·경로 | `002` / soc-victim / `/var/log/auth.log` |
| 요청자 | `10.77.20.20:58438` |
| Victim 대조 | Manager full_log와 같은 행1개, 관측 UTC `2026-11-30T15:03:09.441288+00:00` |
| 원천 행 SHA-256 | `eda117d9091aa20590f6a794f053099b4dc563cdd3706c8f6b19b0a3e4c4b91d` · UTF-8, LF 제외 |
| Wazuh Indexer | `wazuh-alerts-4.x-2026.11.30` / `QQ_3LKIB88Lf9FBikQHv` / 동일 ID 정확히1건 |
| 업무 | `ab1f1b9f-dc58-4df2-903d-73a4a4617fcf` / revision3 / WAITING |

별도 경보 `1796050749.153658`은 같은 sshd 메시지의 **journald 사본**이다. 형식·Manager ID가 다르더라도 같은 발신 IP·port·sshd PID·사용자 메시지이며 추가 인증 시도로 세지 않았다. auth.log의 주 경보만 접수했고 journald 사본은 인증 intake 대상에서 제외됐다. `firedtimes:2`도 두 번의 비밀번호 추측 근거가 아니다.

원천 행의 시각 `14:59:09.574729Z`가 Manager 시각보다 늦다. 관측 주체별 시계 동기화는 입증하지 않았으므로 정밀 지연이나 시각 인과관계를 산출하지 않는다. 계정 원문은 공개하지 않으며 native srcuser를 dstuser로 대체하지 않아 UI의 user_ref는 미제공이다.

## 판단과 남은 한계

분석가의 **LOCAL_SELF_REPORTED / BENIGN**은 이 승인 질의의 의도·관측 연결에만 해당한다. Wazuh의 FAILURE는 유효한 비존재 사용자 분류로 해석한다. 전체 호스트의 침해 부재·탐지 정탐률·반복 실패 탐지 성공을 뜻하지 않는다. vendor ATT&CK 표기는 이 사례의 실제 비밀번호 추측·횡적 이동 판정으로 채택하지 않았다.

보존 원천 `NOT_VERIFIED`, 원천 사건 판정 `UNRESOLVED`, 조치·승인0을 유지했다. 독립적인 Indexer 대조 결과는 명시적 조사 기록으로 추가했으며 접수 당시 metadata를 소급 변경하지 않았다. 제한 reader의 만료와 최근 tail의 TTL 때문에 현재 원천이 UNAVAILABLE로 표시될 수 있고 보존 결과가 현재 수집 건강을 증명하지 않는다.

기존 조사 UI에서 인텔리전스·자산 후보·관련 사례를 조회하고, 실제 대조 결과와 별도 분석가 결론을 저장했다. 보고서13194 bytes를 실제 다운로드해 Manager ID·Indexer 문서 참조·분석가 BENIGN·원천 UNRESOLVED·생성 AI 초안 없음의 병존을 확인했다. 모델 호출이나 자동 조치는 실행하지 않았다.

실제 비밀번호 실패, 반복 상관5712/5720 양성, 이 시험의 PCAP, ELK/Kibana 전달, AI 생성 및 전체 E2E는 미검증이다. 이번 단일 질의로 이를 대체하지 않는다.

Evidence: [EV-AUTH-002](../../evidence/EV-AUTH-002/metadata.md). 이전 [합성 규칙 확인](../../evidence/EV-AUTH-001/metadata.md)과 분리한다.
