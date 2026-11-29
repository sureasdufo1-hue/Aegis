# 실제 정상·무해 표식의 상관 후보와 조사 연결

2026-11-29 KST. 최종 업무 원장·보고서·보호 자료의 후행 대조를 포함한 한정 실행 기록이다. [EV-INTEL-036](../../evidence/EV-INTEL-036/metadata.md)·[상관 계약](../03-design/CURRENT_CORRELATION_2026-11-29.md)을 따른다. 승인 VMware·패시브 Sensor/무L3·Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·모델 기준은 유지했다.

**Sensor PCAP→선택 EVE→reader→실제 후보·수동 조사 UI는 한정 PASS지만, Victim PCAP은 헤더만 남아 이번 paired 가시성은 FAIL이다.** 최초 helper의 PASS는 이 실패를 인수하지 못한 선행 기록으로 보존한다. 전체 gate나 C2 실행·SQL 실행·침해를 통과 처리하지 않는다.

## 실제 입력과 원천 근거

같은 `10.77.20.20 → 10.77.30.20:80`에서 정상 HEAD2와 무해 SQL 문자열 표식 HEAD1을 별도 TCP 연결로 보냈다. 소스 포트45140/45141/45142, 송출0.010824초·application retry0·자격증명0이다. 세 응답은 HTTP200/body0이다. Content-Length가 가리키는 자원 크기를 전송 body로 해석하지 않았다. 실제 셸·SQL 실행·공격 성공을 요청하거나 검증하지 않았다.

기존 pinned SSH 전송·RejectPolicy·hidden 입력과 캡처 절차를 새 create-only run/unit/path에 한정해 재사용했다. 원 Gateway/Sensor ONLINE23·6가드, 현재 C2 반영 cohort10파일·6rule-files/52609·failed0/skipped0·동일 PID1605/socket을 전후 대조했다. 방화벽 모드·VM·주소·서비스 설정·규칙·모델 변경은0이다. transient 캡처 두 개만 시작·종료했고 최종 not-found/MainPID0과 모든 SSH 종료를 확인했다.

| 원본·선택 항목 | 실제 관측 |
|---|---|
| Sensor PCAP | 3531B·30records·SHA `88f584c6d2abd59093afdd694dcf6abcbba8f39092ace31324a3f9366887a13f`; 기존 parser의 전체 EOF·IPv4/TCP checksum 통과 |
| Victim PCAP | **24B·0records**, SHA `704e5e5b3234433c01fcfd1b20a306e77e985038120492dc53965c3edd38a4ea`; journal은0 captured/30 received by filter/drop0 |
| 실제 HEAD | Sensor4번/14번은 정상,24번은 표식. 각각 송출 영수증의 요청 SHA와 정확히 일치 |
| 정찰 EVE | SID9000005/r1 한 건, source `07:34:45.259165Z`, Sensor21번 SYN74B와 packet bytes 일치 |
| 웹 EVE | SID9010001/r3 한 건, source `07:34:45.260753Z`, Sensor28번 ACK66B/payload0과 일치. 전체 HEAD는24번이며 ACK와 구분 |

두 선택 EVE의 시각·SID/rev·tuple이 같은 reader 관측에 결속했다. 원천 시각 간격은1.588ms로900초 안이다. 서로 다른 VM/호스트의 시계를 동기화됐다고 보거나 시각 차이를 전송 지연으로 해석하지 않았다. PCAP/EVE 원문·nonce·HTTP 원문·자격정보는 공개하지 않는다.

## 현재 후보·수동 조사

첫 reader 응답은 수신0/후보0이었다. 약5초 뒤 두 번째 응답에서 수신5/후보1/제외0을 확인했고 그중 두 관측이 후보에 기여했다. 후보는 `corr-8f53adc0934d31a3080a22a1212a874689562cba0be7948972306ba6386da7f0`이며 같은 주소 쌍의 정찰·웹 두 단계, UNKNOWN·source_review NOT_VERIFIED·accepted=false·침해 UNRESOLVED다. HIGH는 기존 정책의 파생 우선순위이며 원천 숫자 심각도나 확정 위험이 아니다.

후속 UI에서도 ET INFO Python SimpleHTTP ServerBanner3건을 포함한 **수신5/후보1/기여 구성원2**가 표시됐다. 최초 선택 append·전방3개 tuple의 다른 경보0을 전체 관측창·양방향 흐름·SIEM의 다른 경보0으로 확대하지 않는다. “첫 조회2건”이라는 초기 보고는 선택 관측 수와 응답 전체 수의 혼동이었다. 원본을 바꾸지 않고 `reader-history-correction`으로 두 실제 조회 회차를 정정했다. [공개 화면](../../evidence/EV-INTEL-036/screenshot.jpg)은 이 양성 후보 화면만 사용한다.

| 구성원 | 명시 조사 업무 | 확인한 UI 흐름 |
|---|---|---|
| 웹 obs-6169c8dc… | ff905cba-82d0-484b-8ea5-4ad50f079db3 | 원관측을 선택해 개정1 접수 |
| 정찰 obs-7d4dacd5… | 58be8912-7ab2-424d-a59c-386730ecbd5d | 개정1 접수→웹 업무와 타임라인 비교·별도 로컬 UNRESOLVED 개정2→Victim capture FAIL 한계를 남긴 WAITING 개정3 |

선택·작성은 명시 UI 동작이며 자동 접수·원천 승인·AI 검토·운영 조치가 아니다. 타임라인 의견은 LOCAL_SELF_REPORTED·침해 UNRESOLVED이고 원천 판정은 바꾸지 않는다. 웹 NEW개정1의 보고서는8494B/SHA `eae792aefc4cb2013e50c2e8104052567eeb963bfffabd9abb8cdf1fb96b124e`, 정찰 WAITING개정3은13995B/SHA `5a948b3b8f3b52adc941b81b5a4a641fb31859d5fc96c8763e5d00103bc1d29e`다. 정찰 보고서의 실제 브라우저 다운로드와 API bytes가 정확히 같고 웹 업무 연결·UNRESOLVED·Victim 실패 한계를 포함한다. 모델·조치·원천 승인0을 유지한다.

최종 원장은28records/10works이며 전체 chain 검사를 통과했다. 이전24records를 기존 `_encode`로 재직렬화한88565B/SHA `d70c26b5ea8596f8fe08a5a0401e9e2cb18dc4c1907fce48002697f072b112b0`가 이전 원본과 정확히 같다. 추가 sequence25–28은 위 두 신규 업무뿐이다. 다른 보호10파일도 bytes/SHA가 같다. 최초 검증의 `old_prefix_preserved=false`는 JSON 원자 교체 파일에서 이전 전체 bytes를 물리적 prefix로 비교한 잘못된 가정이었다. 원 영수증을 그대로 두고 정정 영수증의 동일24records 재직렬화·full-chain 검증으로 구분한다. 이를 원장 손상이나 실제 실패의 은폐로 해석하지 않는다.

## Victim 캡처 실패 — 확인 사실과 가설

실행 argv는 `-U`, `--immediate-mode` 없음, `KillSignal=SIGINT`·TimeoutStopSec5·KillMode control-group이다. SIGTERM의 실제 전달을 관측하지 않았다. 같은 호스트 transport 기록에서 HEAD helper 완료 후 Victim stop 요청까지9.726ms였다. 이는 정지 요청 시점이며 VM 간 packet 시각이나 실제 커널 signal 전달 시각이 아니다.

[공식 tcpdump 설명](https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/master/tcpdump.1.in)은 `-U`가 저장되는 packet의 출력 buffering을 제어하고, captured와 received-by-filter 통계가 다르다고 명시한다. [libpcap 문서](https://raw.githubusercontent.com/the-tcpdump-group/libpcap/master/pcap.3pcap.in)의 입력 buffer timeout과 [immediate mode](https://raw.githubusercontent.com/the-tcpdump-group/libpcap/master/pcap_set_immediate_mode.3pcap.in)는 별도다. [systemd KillSignal](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html)은 기본 SIGTERM 대신 지정 신호를 사용하는 설정이다.

따라서 **입력 버퍼가 tcpdump callback에 전달되기 전에 종료됐을 가능성은 가설**이다. 설치된 tcpdump/libpcap 버전·buffer 상태·실제 signal trace를 수집하지 않아 정확 원인을 확정할 수 없다. `-U`만으로 입력 전달·paired 보존을 보장하거나 drop0을 무손실 증거로 사용할 수 없다. 파일 flush 실패·SIGTERM·망 단절로 단정하지 않는다. 추가 SSH·트래픽·자동 재시험·패킷 수정은 하지 않았다.

최초 `operation-result`의 넓은 PASS는 파일 크기/종료만 확인하고 record0을 거부하지 못했다. 원본은 수정하지 않고 `independent-artifact-review`와 최종 `handoff`에서 paired FAIL을 분리했다. Sensor와 Victim 원본 SHA·실패 journal을 보존했다. 기존 가시성 게이트의 과거 성공도 이번 실패를 지우는 근거로 쓰지 않는다.

## Phase Result

Phase: 실제3HEAD·Sensor/EVE·현재900초 후보·명시 조사 연결  
Status: FAIL —이번 paired 캡처 요구. Sensor/EVE/reader/양성 UI·명시 조사 연결은 위 범위에 한정 PASS.

### Completed
- Sensor30frames와 실제 요청·EVE·reader 두 관측·후보1·수동 업무/타임라인 UI 연결. 원천·분석가·AI·조치 승인 분리.

### Runtime Values
- 실제 HEAD3/HTTP200/body0·UNKNOWN 후보1·첫수신0→두번째수신5·기여구성원2. 전후ONLINE23/6가드·PID1605·cohort10 불변, SSH/캡처 종료.

### Tests
- 새 unit/모델 시험 없음. 실제 단회 송출·기존 parser의Sensor 전체checksum/EOF와 EVE/reader 대조. Victim24B/0records FAIL 보존.

### Evidence
- EV-INTEL-036 선택 요약/공개 화면·private3HEAD/paired원본/선택EVE/reader/UI/handoff·최종 업무/보고서 대조와 원장 정정 영수증.

### Issues
- paired 가시성 FAIL·정확 원인 미확인. 초기 helper PASS·조회 건수 혼동·잘못된 byte-prefix 검증 기록 보존. 실제C2/SQL 실행·침해·전체 E2E 미인수.

### Changes
- create-only 한정 실행 자료·명시 업무 작성·문서만. 제품 소스/망/규칙/게이트/모델 변경0.

### Git
Branch: main  
Commit: 이 문서를 포함한 전달 commit; SHA는 Git 이력 참조. 문서 작성 단계 stage/commit0.

### Gate
Gate: paired 가시성 FAIL; 실제 상관/조사 연결 한정 PASS. 공식10 PASS/4 BLOCKED 유지.  
Result: FAIL —paired 요구 미충족. 전체 IMPLEMENTATION IN PROGRESS.

### Next Phase
같은 실제 사건을 기존 조사 흐름에서 이어간다. 캡처 종료/입력 전달 보완은 별도 검토하며 이번 FAIL을 유지하고 자동 재시험하지 않는다.
