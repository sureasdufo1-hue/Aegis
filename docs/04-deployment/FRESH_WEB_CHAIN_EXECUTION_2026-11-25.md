# 새 웹 실측·Wazuh 결합·현재 화면 실행 결과

Date: 2026-11-25, Asia/Seoul. [실행 검토서](FRESH_WEB_CHAIN_REVIEW_2026-11-25.md)의 두 무해 HEAD를 실제로 수행했다. 승인 VMware4VM/3zone·고정 주소·passive monitor 무L3·버전은 유지했다. source/PID guard 인수를 새 탐지 증거로 대체하지 않고 이번 PCAP·원 EVE·같은 문서를 새로 관측했다.

## 관측 결과

| 항목 | 실측 결과 | 판정 범위 |
|---|---|---|
| 사전 조건 | host 자원·4VM 저장소 reserve, G/S ONLINE13 guard/state 사본, canonical endpoint·Victim neighbor/HTTP listener | 기록한 실행 전 상태 PASS |
| VALIDATION | generation14, 네 role HTTPS 거부·named counter proof, G/S finalized/unarmed | 새 연결 차단·기존 guard PASS; established-session 철회는 별도 |
| 정상 HEAD | 21:52:54 KST, HTTP200/body0, paired PCAP10/5frames, 대상SID9010001rev3 경보0 | 이 source port45120/append 구간 PASS |
| SQL 표식 HEAD | 21:53:14 KST, HTTP200/body0, paired PCAP10/5frames, exact target1 | 표식 탐지 PASS; SQL 실행·침해 성공 아님 |
| PCAP | 네 파일 EOF/checksum/drop0, 두 사례 Victim ingress5개 전부 Sensor에 같은 bytes, reverse5개 보존 | [PCAP005](../../evidence/EV-PCAP-005/metadata.md) PASS |
| 원 EVE | LF포함1,300B, native flow785739221916646·SID9010001rev3, source12:53:14.710455Z / Root수신12:53:22.053727Z | exact 원문·ONLINE 수신 ±600초 PASS; NTP/전송 지연 아님 |
| Wazuh | 최소권한·TLS/authinfo·32초 bounded query2metadata 중 exact1, Agent001/soc-sensor·같은 tuple/시각/flow/SID | [E2E006](../../evidence/EV-E2E-006/metadata.md)의 같은 사건 결합 PASS |
| Manager 원문 | 같은 native ID의 원행3,428B, full_log와 EVE본문 각1,299B/SHA 동일·Decimal 의미 동일 | 이번 **한 건만 PASS**, 과거 E2E005 UTF8 FAIL 유지 |
| 자체 관제 UI | 8866 loopback·현재 API200·CUA 화면, returned3/admitted1/withheld2, 집계null·severity미확인·조사미연결 | [UI003](../../evidence/EV-UI-003/metadata.md) PASS; native Wazuh Dashboard 별도 |
| 복원 | ONLINE15, 네 VM HTTPS200/TLS0, G/S fullguard/6checks·finalized/unarmed, 본인 captures/SSH 정리 | 해당 실행의 운영 복원 PASS |

현재 문서는 `wazuh-alerts-4.x-2026.11.25 / L2LEEqIBdv-_rbnYkCyK`, native Manager ID `1795611195.462603`이다. 원문 SHA는 `b92b2d069556b618ebb01c5baee57bbc0d7ccec3789b93383aed894b5a0fa804`(LF포함), 본문/full_log SHA는 `3ef9373708f0bb158342712cbbd8976ddd3ae3e6e914dcaee84ff5caeadd034b`다. 외부 검토 source manifest SHA는 `09e8d87e8e65c512256334d402f15db0cbb62cd60f1b131f4c651619dc2f840c`다. EVE packet은66B ACK/payload0이며 전체 HEAD로 부르지 않는다.

현재 화면은 [로컬 미리보기](http://127.0.0.1:8866/)에서 확인할 수 있다. source 시각을 현재 시각으로 바꾸지 않으며15분 query 밖 사건은 현재 목록에 고정하지 않는다. 성공 조회60초 유효기간·요청 시 제한된 재조회·reader 검토기한2026-11-26 09:00 KST를 유지한다. 이 기한은 backend 계정의 자동 폐기가 아니다. 기존8865와 native Wazuh Dashboard는 변경하지 않았다.

실제 발생 후953.199985초 관측에서 해당 문서가 현재15분 목록에서 제외됨도 확인했다. 새 전체 authinfo/search 응답을 보존한 별도 보강 조회는 같은 index/doc·metadata hash를 재확인한 **과거 사건 조회**이며 원 수신 시각을 재설정하거나 현재로 재승격하지 않았다. 첫 조회의 raw 응답은 보존되지 않아 hash/선택 projection만 있고, 보강 조회를 그 첫 bytes의 복원으로 주장하지 않는다.

## 실패·한계 보존

첫 driver01은 Attacker hostname을 역할명 `attacker`와 같다고 가정해 사전 읽기7회 뒤 BLOCKED됐다. 전환·HEAD0이며 ONLINE13을 유지했다. 별도 r02는 실제 `soc-attacker`/`victim`/`sensor`를 기록·검사한다. 원본과 partial stdout/stderr는 보존했다.

첫 native Manager 읽기는 PowerShell 숫자 인수가 `1795611195.4626`으로 줄어 정확 ID를 찾지 못해 BLOCKED됐다. 로그 손상으로 오기하지 않았다. Root의 새 launcher는 검토한 metadata와 receipt SHA를 확인하고 실제 ID 문자열을 Python argv list로 전달했다. 새 실행은 ID `1795611195.462603` 한 행을 찾았고 전후 container identity가 동일했다. 원본 실패는 그대로 둔다.

과거 E2E005의 EVE→Manager 숫자 표기 변화에 따른 UTF8 FAIL은 이번 한 행의 PASS로 해소되지 않는다. source retained artifact의 무결성·같은 사건 metadata 결합·Manager full_log 동일성·실제 ECS event.original 저장은 각각 다른 주장이다. 새 source builder가 측정하지 않은 Manager 항목은 NOT VERIFIED 그대로이며 별도 native 측정 영수증을 연결했다. 실제 전체 원문 저장/create-readback·새 full 조사·native Dashboard GUI·전체 SIEM/E2E/Release는 BLOCKED다. ADR 후보018은 미결정이며 ES/Trial/writer를 활성화하지 않았다.

## Phase Result

Phase: 새 웹 두 사례의 한정 PCAP→EVE→Wazuh 결합과 자체 UI 표시  
Status: PASS — 기록된 범위만 / IMPLEMENTATION IN PROGRESS

### Completed

- 기존 controller와 원복 timer로 VALIDATION14→ONLINE15, HEAD각1회·4PCAP·정상 대상SID0/표식1을 실측했다.
- 실제 Root 수신 시각을 보존한 ONLINE source 인수·같은 Wazuh 문서·한 건의 native Manager byte/의미 대조를 수행했다.
- 검토된 source commitment 한 건만 별도8866 화면에 연결하고 API와 실제 브라우저 표시를 확인했다.

### Runtime Values

- Sensor: Suricata PID48708, boot `a736428e-4bc6-4b38-9529-8f357b86fb79`, ens38 무L3, native AF_PACKET_DEV/workers/52,601 loaded/failed0/skipped0, version8.0.6 RELEASE.
- tuple: `10.77.20.20:45130 → 10.77.30.20:80 TCP`; SID9010001 rev3, exact flow785739221916646.
- Gateway/Sensor: ONLINE generation15, finalized/unarmed, frozen guard PASS 및6checks true.
- Preview: 127.0.0.1:8866/PID23620 관측. 전체 runtime_verified는false, 새 사건 조사 서비스는미연결.

### Tests

- 로컬 수집/복원108개, 별도 source join45개, Manager 원문 측정34개가 통과했다. [REPO023](../../evidence/EV-REPO-023/metadata.md)은 합성·모의 범위이며 runtime 인수가 아니다.
- Root 실제 driver: 38 RPC·76 raw stdout/stderr, 두 capture supervisor 및 원 EVE 수집, 네 role 차단/허용과 복원 결과를 독립 검토했다.
- 실제 read-only query와 Manager stable FD/inode·고정 범위 이중 읽기 및 자체 UI API/CUA 표시를 검증했다. 이번 새 PCAP의 Snort는 아직 재실행하지 않았다.
- 독립 후검토는 새로 보존한 authinfo/search 원응답을 로컬 validator로 재구성해 같은2metadata 중 exact1문서·원 metadata hash 동일성을 확인했다. 실제15분 구간 이탈 시 표시 제외도 확인했다. 새 API/VM 호출 없는 검토이며 [후검토 pin](../../evidence/EV-E2E-006/postjoin-review-pins.json)에 연결했다.

### Evidence

- [EV-PCAP-005](../../evidence/EV-PCAP-005/metadata.md), [EV-E2E-006](../../evidence/EV-E2E-006/metadata.md), [EV-UI-003](../../evidence/EV-UI-003/metadata.md), [EV-REPO-023](../../evidence/EV-REPO-023/metadata.md).
- 전체 raw/PCAP/선별 EVE/Manager 행·계정은 ACL-private ignored runtime에 두며 공개 evidence에는 선별 metadata·SHA만 보존한다. 원 reader 계정의 권한·index·보안 설정을 확대하지 않았다.

### Issues

- 과거 원문 UTF8 FAIL, 전체 event.original 저장·신규 사건 조사·native Dashboard GUI·전체 SIEM/E2E/Release BLOCKED.
- 새 캡처는 두 무해 웹 요청뿐이다. 전체 coverage·ATT&CK·공격 성공·전체 망 손실률·튜닝 개선치를 추정하지 않는다.

### Changes

- 별도 ignored 실행 도구·영수증·source manifest,4개 공개 evidence와 실행 문서를 추가했다. 제품 코드·탐지 룰·VM 토폴로지·주소·서비스 버전을 변경하지 않았다.
- 기존 controller의 owned mode 전환·증거용 private capture 파일만 사용했다. 본인 capture child·SSH를 정리하고 인터넷 허용을 복원했다.

### Git

Branch: main  
Commit: 새 commit/stage/push 없음  
SHA: 기준 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 기존 미커밋 변경 보존

### Gate

Gate: 위 두 사례의 packet/capture·SID0/1·동일 Wazuh 문서·해당 원문/자체 UI의 한정 검증  
Result: PASS  
Gate: 전체 GATE-SIEM-01 / GATE-E2E-01 / Final Release  
Result: BLOCKED — 위 미인수 범위 유지  
Canonical ledger: 기존9 minimum PASS/5 BLOCKED, SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25` 변경 없음

### Next Phase

같은 새 PCAP의 고정 Snort 비교와 실제 사건 조사 연결을 진행한다. 정상/공격 성공·룰 metadata/검증된 ATT&CK·한 건 PASS/과거 UTF8 FAIL을 구분한다. 전체 원문 저장은 미결 ADR018과 실제 RBAC/FLS·복구·TLS·create/readback 인수 뒤에 진행하며 임의 ES/Trial 활성화로 대체하지 않는다.
