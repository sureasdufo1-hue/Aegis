# C2 custom 규칙의 운영 경로 반영·동일 primary 재로드

Date: 2026-11-29 KST. [EV-SURI-018](../../evidence/EV-SURI-018/metadata.md).

## Phase Result

Phase: Primary Suricata의 C2 source·YAML 단일 항목 반영과 단회 live reload.
Status: **PASS — 아래 배포·구성·동일 primary 재로드 범위만.**

실제 C2 대상 SID 양성 탐지·EVE→Wazuh·침해/실행·전체 gate는 **NOT VERIFIED**다. [앞선 방향 대조](C2_DIRECTION_EXECUTION_2026-11-29.md)의 네 PCAP는 SYNTHETIC이며 이번 운영 배포의 실제 트래픽으로 바꾸지 않는다. 프로젝트는 IMPLEMENTATION IN PROGRESS다.

### Completed

- 원 전체9입력과 복구 사본·원래 guard를 확인하고, 기존5개 규칙 파일에 검토된 C2 custom 파일 하나를 추가했다.
- YAML은 auth 항목 뒤에 `- /etc/suricata/rules/9030-malware-c2.rules` 한 줄44B만 추가했다. 기존8개 비YAML 입력은 전체 bytes/SHA·기록 metadata를 유지했다.
- 같은 PID1605·boot/시작 identity의 pidfd에 SIGUSR2를 한 번 전달했다. stop/start·CLI·STATE/NFT/VM/네트워크 변경은0이다.
- 구성 검사와 적용 전·신호 전·적용 후·독립 후행 조회에서 원래 guard6조건을 확인했다. 소유 SSH 요청6개는 exit0·channel closed, close_errors=[]였다.

### Runtime Values

| 대상 | 이전 | 이후 |
|---|---|---|
| `/etc/suricata/suricata.yaml` | 11458B · `c5ec320c6f2a5a7fb4b55e192afa370e3a098642b373ee6a6cd8d36d1b443bad` | 11502B · `314382b6602788d4bfe67629a0f4c4890e329bc41b390daca64057c1ab6913c7` |
| `/etc/suricata/rules/9030-malware-c2.rules` | 운영 규칙 목록에 없음 | 2649B · `360865ff8edaa07d7d50c5f357b99fa31e5d930aac19d00e8cd79a87b9bd4e5a` |
| ruleset | 5파일 · 52602/failed0/skipped0 | 6파일 · 52609/failed0/skipped0 |
| primary | PID1605 · start_ticks20751 | 동일 PID/시작·AF_PACKET_DEV/workers/ens38·Suricata8.0.6 |

구성 검사는2026-11-29T07:04:21.591716Z–07:05:27.328462Z, 적용은07:08:27.934092Z–07:09:40.588171Z다. 신호는07:08:29.494373Z에 전송했고 로그의 reload 시작/완료는07:08:29Z/07:09:39Z다. socket `last_reload`는01:09:19.187997Z→07:09:38.115946Z로 진전했다. 서로 다른 관측 시각을 같은 값으로 고치지 않는다.

적용 전/후 관측 자원은 가용 RAM2085368/2022168KiB, 디스크3131088896/3104874496B, primary RSS682956/675384KiB였다. 이 표본은 전체 peak·장기 건강·성능 SLA 증거가 아니다.

### Tests

전체 cohort를 private 입력으로 복사해 effective YAML의 입력·출력·cache/profiling 경로를 격리한 native `suricata --init-errors-fatal -v ... -T`는 exit0,6파일/52609/0/0이었다. root의 별도 `PrivateNetwork` 임시 unit 검사이며 primary UID110의 운영 명령 또는 새 packet 탐지 시험이라고 표현하지 않는다. 임시 unit은 inactive/not-found였다.

실제 반영은 사본·source pin·원래 guard·자원을 재확인한 뒤 C2 파일을 create-only로 게시하고 원 uid0/gid110/mode0644의 YAML을 fsync·원자 교체·readback했다. 동일 primary/socket peer·reload 진전·정확한52609/0/0 및 failed-rules=[]를 확인했다. 독립 후행 guard 조회는07:09:52.920437Z–07:09:53.351393Z에 PASS였다.

SQL 규칙의 `http_uri` 중복, SID9000005의 SYN 방향 제한 경고와 live Hyperscan cache overwrite 경고는 원 native 기록에 남겼다. warnings0이라고 보고하거나 이 작업에서 무관한 규칙·cache 설정을 수정하지 않았다.

### Recovery / Preserved Failure

guest 복구 위치는 `/var/lib/soc-lab-ops/c2-live-20261129-01/backup/`다. 원 YAML·STATE·cohort 사본 및 입력을 보존하고 backup/inputs/RUN/상위 디렉터리를 fsync한 뒤 적용했다. host에는 원11458B와 후보11502B YAML을 base64 영수증에서 private create-only 사본으로 복원해 위 SHA와 전체 bytes를 대조했다. 공개 자료에는 YAML/STATE 본문·base64·helper snapshot을 넣지 않는다.

첫 적용 `apply02`는 사본 입력의 키 순서/경로 대조에서 `00-classification.config`를 찾지 못해 **BLOCKED**였다. C2 생성·YAML 교체·신호·STATE/NFT/VM 변경은 모두0이었다. 원 실패를 보존하고 경로 순서를 정합화한 별도 `apply03`을 수동 실행했다. config01의 구성 검사는 처음부터 PASS였으며 존재하지 않는 prepare 실패를 추가하지 않는다.

자동 retry·자동 restore는0이다. 실제 rollback은 실행하지 않았다. 복귀가 필요하면 원 YAML과 C2 항목 상태, 실행 중 ruleset의 차이를 다시 확인한 뒤 별도 수동 복구해야 한다. 소스 파일만 복원하고 엔진이 복귀했다고 주장하지 않는다.

### Evidence / Issues

[native-selected](../../evidence/EV-SURI-018/native-selected.json)은 공개 allowlist만, [source-index](../../evidence/EV-SURI-018/source-index.json)는 private 원본/실행 helper의 길이·SHA만 제공한다. 전체 stdout·원 YAML/STATE·encoded helper·source snapshot은 private에 보존한다. 원 native 명령·영수증과 이번 문서 작성 시각을 구분한다.

대상9030010 rev3의 실제 양성·원 EVE·동일 Wazuh 문서 대조는 이번 배포로 확인되지 않았다. 따라서 C2 탐지/E2E·현재 침해·조치 승인을 추가하지 않는다. 승인 VMware·고정 버전·모델 상태와 이전 FAIL을 유지한다.

### Changes / Git / Gate

운영 변경은 C2 custom 파일1개와 YAML 한 항목, 동일 primary 신호1회다. 문서화 단계의 새 코드·시험·트래픽·서비스/모델·원장 변경·stage/commit/push는0이다. 이 증거를 포함한 전달 commit은 Git 이력으로 확인한다.

정식 원장은10 PASS/4 BLOCKED,66613B/SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7` 그대로다. 배포 한정 PASS를 기존 전체 gate의 승격으로 사용하지 않는다.

### Next Phase

현재 reader의900초 상관 후보·원관측·기존 조사 접수 연결을 완성한다. C2 대상 탐지·Wazuh의 새 실제 인수가 필요하면 별도 범위로 진행하며 합성 결과나 이번 배포를 대신 사용하지 않는다.
