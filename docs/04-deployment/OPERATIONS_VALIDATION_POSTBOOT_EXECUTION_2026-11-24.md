# 운영 검증 재개 — 부팅 지속성·CA·새 탐지 재현

> **2026-11-25 갱신:** [최신 Phase Result](#latest-phase-result)와 [EV-E2E-004](../../evidence/EV-E2E-004/metadata.md)에 CA·Sensor 새 reboot·세 fresh 사례·ONLINE 종료 상태의 한정 PASS를 연결했다. 아래 최초 본문의 FAIL/BLOCKED는 당시 상태로 보존한다. 전체 E2E·Release와 새 문서 browser rendering은 별도 미인수다.

기준일: 2026-11-24 (Asia/Seoul). **IMPLEMENTATION IN PROGRESS**. 실행 중인 기록이며, 아래 미검증 항목을 전체 PASS로 승계하지 않는다.

사용자 전원 켜기 이후 승인 네 VM의 실행을 다시 관측했다. 이전 [복구·서버 CA·Gateway/Attacker 검증](OPERATIONS_VALIDATION_EXECUTION_2026-11-24.md)은 당시 범위의 증거로 유지한다. 승인 ADR-013/014, 세 zone·고정 주소·무L3 센서·Default Deny 및 고정 버전을 유지한다.

## Phase Result

Phase: 운영 검증 재개 — Sensor/Victim 부팅 후 점검과 한정 패킷 가시성

Status: BLOCKED

### Completed

- Victim의 새 boot ID와 설정·패키지·서비스·네트워크 비교가 통과했다.
- Sensor의 설정 파일·버전·영구 네트워크 설정, forwarding/IPv6 값, Suricata8.0.6의 ens38 캡처 및 재생성된 명령 소켓을 확인했다.
- Sensor Wazuh Agent가 disabled 상태여서 재부팅 후 inactive였던 **실제 자동 시작 결함**을 발견했다. 구문 검사·기존 설정/등록키 대조 후 한 번의 정상 start로 현재 서비스를 복구했다. 이 start를 부팅 지속성 복구로 판정하지 않는다.
- 사용하지 않는 ens37은 두 관측 모두 DOWN·무주소·무경로였다. 큐 표기 fq_codel→noop과 새 PID/start 값만 저장된 측정값에 반영해 기존 정책 검사를 회복했다. 실제 NIC·tc·방화벽·라우팅은 변경하지 않았다.
- Gateway/Sensor의 VALIDATION generation10·finalized·unarmed와 네 VM의 새 HTTPS 차단을 확인했다. 새 ICMP 요청3개를 승인된 Attacker→Victim 경로에서 발생시켜 두 원본 PCAP을 대조했다.

### Runtime Values

| 항목 | 실측 |
|---|---|
| Sensor boot ID | `0d0a6622-151f-4f7d-93f0-28ffda170a8d` |
| Victim boot ID | `cd01fc4e-452d-491a-9817-75c04823c1d4` |
| Sensor 초기 Agent | disabled / inactive / dead; 자동 시작 검증 FAIL |
| Victim Agent | enabled / active / running |
| Sensor Suricata | 8.0.6 / AF_PACKET / ens38 / monitor 무L3 |
| 새 가시성 시험 | Victim 수신3프레임·Sensor 양방향6프레임 |

### Tests

선택된 새 ICMP 요청3개는 Victim 수신 전체와 Sensor의 같은 방향 요청 전체가 바이트 단위로 일치했다. Sensor의 응답3개도 보존했으며 두 원본의 모든 프레임 체크섬·EOF·SHA-256 검사를 통과했다. 두 capture READY 뒤 probe GO, 완료 뒤 1.2초 drain과 정상 STOP/채널 종료를 확인했다. 총 프레임 수는 의도적으로 다르며 전체 망 무손실성은 NOT VERIFIED다.

### Evidence

- Private 실제 source: `runtime/recon-validation-2026-11-24/recon-ops-vis-20261124-01/`.
- 비교 원장 SHA-256: `8d1e3af4af54fa3077f88079cb51ca473ee3d83c719f4bb0c7e346f046e74db2`.
- Sensor 원본 PCAP: 756B / SHA-256 `1d7fdf24771957f8869cfdc74b5a7401940ad4b10aea94294544681e5891172e`.
- Victim 원본 PCAP: 390B / SHA-256 `1926c7c035b3f12953edba7c782279eef3a3c9374b4298af71e4bd7f1265c079`.
- Root 종료 검증: `quick-visibility-closure-01.json`, SHA-256 `dc3c7e46dfb244ace0746cb1456f1ea04f3c6894eb16a877ce63022e750d18ac`.
- 독립 검토: `quick-visibility-independent-review-01.json`, SHA-256 `7ace00484b4e9199a2c9a9137c206f751a31e46382f82f22faab67c1375d9e7f`.

### Issues

Sensor 자동 시작의 수정·새 재부팅 증거와 아래 CA·새 IDS/EVE/SIEM 검증이 남아 있다. 초기 Victim 패키지 조회 시간 초과와 Sensor SSH/sudo 미완료는 이후 완료된 파일 기반 조회와 구분해 보존했다. 기존 Agent 검사기의 MainPID>0 가정은 실제 MainPID0인 정상 서비스에 맞지 않았다. 새로운 검사는 실제 native 프로세스의 exe/PID/start/service cgroup을 확인하며, 원래 Sensor의 disabled 결함은 별도로 유지한다.

### Changes

한 번의 Sensor Agent start, 저장된 네트워크 측정값 갱신 및 승인된 VALIDATION 전환을 수행했다. 재개 중 새 Agent CA 설정과 통제된 Agent 재시작은 별도 검증 대상이다. VM 하드웨어·CIDR·IDS/SIEM 역할·고정 버전은 변경하지 않았다.

### Git

Branch: `main`. 기반 HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 이번 재개 구간에서 stage/commit/push 없음.

### Gate

Victim 부팅 비교와 위 세 ICMP 요청의 패킷 가시성: **PASS**. Sensor 자동 시작: 초기 **FAIL**, 복구 재시험 **BLOCKED**. 전체 운영 검증·E2E·Release: **BLOCKED**.

### Next Phase

두 Agent의 CA 설정·실제 서버 TLS·로드된 설정을 확인하고 Sensor 자동 시작을 수정한다. 새 설정 사본과 PRE 관측을 확보한 뒤 정상 Sensor reboot로 지속성을 증명한다. 최종 부팅 이후 새 SYN 음성/양성·ICMP 진단을 PCAP→EVE→동일 SIEM 이벤트 및 같은 PCAP의 native Snort로 연결한다. 마지막으로 ONLINE·네 VM HTTPS·서비스·정기 작업과 이번 소유 터널 종료를 검증한다.

---

<a id="latest-phase-result"></a>

## Phase Result — 2026-11-25 재개 단위 최종 결과

Phase: 기존 Agent CA·Sensor 부팅 지속성·세 fresh 탐지 대조군·종료 운영 복원

Status: **PASS — 이 절의 명시한 범위**. 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.

### Completed

- [EV-WAZUH-005](../../evidence/EV-WAZUH-005/metadata.md): Sensor001/Victim002의 공개 CA·최소 enrollment 설정·기존 key bytes/metadata 보존, 실제 TLS의 올바른 CA/IP 성공과 wrongCA/wrongname 거부, native loaded CA 경로를 확인했다. 별도 pinned native trust fixture는 합성 loopback 입력과 실제 native 실행을 구분한다. 새 Agent 등록은 수행하지 않았다.
- Sensor enable 이후 선택 설정·영구 네트워크 사본을 I:에 확보하고 정상 guest reboot1회를 수행했다. PRE→새 POST의 config·package·network 정합성과 실제 Agent 자동 시작을 확인했다. 초기55.45초 시점 readiness BLOCKED는 그대로 보존했고, 같은 Suricata PID가 준비된 뒤 새 시험을 진행했다.
- [EV-PCAP-004](../../evidence/EV-PCAP-004/metadata.md): 새 세 사례의 양단 원본6개2990B와32records 전체 checksum/EOF/SHA, 요청 방향의 동일 전체 프레임과 READY→GO→STOP을 대조했다. Sensor20/Victim ingress12라는 서로 다른 기록 방향을 유지했다.
- [EV-SURI-004](../../evidence/EV-SURI-004/metadata.md): 새 SYN2개→선택 EVE0, SYN3개→1, ICMP3개→진단3을 확인했다. threshold 대기 간격과 같은 engine/config/rule을 원본 정수 시각으로 대조했다.
- [EV-SNORT-004](../../evidence/EV-SNORT-004/metadata.md): 같은 Sensor 원본20records를 실제3.12.2.0/libDAQ3.0.27·native -T로 분석해0/1/3과 정확한 EVE/frame join을 확인했다. 실제14개 stdout/stderr10744B도 반출해 SHA·길이와 원문을 보존했다.
- [EV-SIEM-003](../../evidence/EV-SIEM-003/metadata.md): 새 SYN1건·진단3건을 EVE→Agent→Manager→Indexer→Dashboard 검색 API의 같은 원문·packet·flow·문서로 추적했다. SYN의 실제 T1046과 진단의 실제 `rule.mitre` 부재를 양쪽 API에서 별도 확인했다.
- Gateway/Sensor에 ONLINE을 적용하고 네 VM의 새 HTTPS200/TLS0·정확한 출발지·counter를 확인한 proof로 generation11/finalized/unarmed를 인수했다. 네 APT timer쌍·Tools·IDS/Agent·monitor 무L3/forwarding0과 두 순간 native 프로세스를 확인하고, 이번 소유 SSH PID24572와22122/22125/22126 listener를 종료·부재 확인했다.

### Runtime Values

| 항목 | 실제 최종 값 |
|---|---|
| Gateway boot | 30400a86-364a-41ab-b782-9a994e8c2127 |
| Attacker boot | 5b3755aa-a613-4445-8419-ca691e3736d2 |
| Victim boot | cd01fc4e-452d-491a-9817-75c04823c1d4 |
| Sensor 최종 boot | a736428e-4bc6-4b38-9529-8f357b86fb79 |
| Sensor native Suricata | PID1312/start1872,8.0.6/AF_PACKET/ens38 |
| Sensor Agentd/logcollector | 1469/1578, enabled/active; native exe/start/cgroup 확인 |
| Victim Agentd/logcollector | 3076/3104, enabled/active; native exe/start/cgroup 확인 |
| 네 승인 VM 구성 | 각4096MiB/2vCPU, 선택 NIC/MAC/segment 구성 유지 |
| 인터넷 종료 상태 | Gateway/Sensor ONLINE generation11/finalized/unarmed, 네 HTTPS200/TLS0 |

### Tests

원본6개·선택 EVE4줄·같은 native packet·SIEM4문서를 연결했다. 음성0은 지정 EVE/원본 Snort 범위다. 새 문서의 브라우저 표시는 세션이 만료돼 사용자 로그인을 요청했으며 아직 PASS로 판정하지 않았다.

네 VM의 apt-daily/apt-daily-upgrade timer는 enabled/active/waiting, dpkg audit는 빈 값, 대기 job0이다. Agent MainPID0과 native daemon liveness를 구분했다. 최종 호스트 읽기 전용 관측은 네 승인 VM과 기존 비대상 VM1개 실행, canonical Wazuh3개의 기존 ID/image/mount/port/restart policy 유지 및 당시 자원 값을 확인했다. 비대상 VM을 승인 구성에 편입하거나 변경하지 않았다.

### Evidence

[EV-E2E-004](../../evidence/EV-E2E-004/metadata.md)의 선택 원본·source-index·manifest와 위004/005/003 증거를 따른다. 이전 [복구·서버 CA·Gateway/Attacker 검증](OPERATIONS_VALIDATION_EXECUTION_2026-11-24.md)과 EV-HOST-016/017/018의 복구 인수는 해당 시각·범위를 유지한다. 새 Sensor archive는27critical/32persistent-network member만 포함하며 전체 VM 또는 추가 복원 시험이 아니다.

### Issues

초기 Sensor disabled/inactive **FAIL**,55.45초 readiness **BLOCKED**, 이전 transport/observer/checksum 중단은 원문과 새 증거 참조로 유지했다. 이후 성공으로 초기 관측을 덮어쓰지 않았다.

Victim CA 적용 후 추가 reboot·새 Agent 등록·새4건 browser rendering·전체 rule catalogue·일반 무손실·전체 E2E/Release는 이 단위에서 인수하지 않는다. Manager 커널 exe 포인터는 접근 거부로 NOT VERIFIED이며 다른 identity 연속성 증거와 구분한다.

저장소는 [운영 지침](WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)을 유지한다. 최종 자원 표본은 EV-E2E-004의 host-observation에 보존했다. C:/I: 동일 물리 디스크의 한계를 유지하고, 기존 full-restore C29GiB guard를 낮추거나 새 전체 복원 작업을 입장시키지 않았다.

### Changes

두 Agent CA 설정·각 필요한 정상 restart, Sensor enable와 정상 guest reboot, 부팅 후 저장 측정값 갱신, 승인된 VALIDATION→ONLINE owned 정책·persistent 차분과 timer 정리, 소유 SSH 터널 종료를 수행했다. 아키텍처·CIDR·버전·VM 하드웨어는 유지했다.

별도 코드 작업 [EV-REPO-007](../../evidence/EV-REPO-007/metadata.md)은 ADR-013 release profile 계약120개, [EV-REPO-008](../../evidence/EV-REPO-008/metadata.md)은 AI 입력 출처 손실의 수정 전3실패→수정 후27통과를 기록한다. 둘 다 로컬·합성 입력 계약 검증이며 실제 모델·Lab 전체 gate의 PASS가 아니다.

core.autocrlf=true 환경에서 봉인 증거의 SHA가 checkout 시 바뀌지 않도록 새로 봉인한13개 증거 폴더에만 .gitattributes -text를 지정하고 실제 attribute를 확인했다. 기존 증거 bytes와 다른 소스의 attribute는 유지했다.

### Git

Branch: main. 기반 HEAD:3db8b8af434e824f664f72f4a31957a8afa9f00d. 이번 구간 stage/commit/push 없음. 기존 사용자 미커밋 변경과 봉인 자료를 보존했다.

### Gate

이 재개 단위의 CA·Sensor 자동 시작·세 사례 재현·종료 운영 상태: **PASS**. 새 browser rendering: **BLOCKED — 사용자 로그인 대기**. 전체 GATE-E2E-01/GATE-PORTFOLIO-01/Final Release: **BLOCKED**.

### Next Phase

[다음 실행 계획](NEXT_EXECUTION_PLAN_2026-11-25.md)의 게이트 추적 정리·웹/인증 사례와 최소 AI 안전경계를 진행한다. AI 출처 보존 수정 이후에는 SIEM HTTPS/CA·인증, 정확한 원래 시각·문서 ID와 결손 거부, 지식 승인/만료·원본 byte hash의 남은 결함을 각각 검증한다. 사용자 로그인 이후 새4문서의 browser 검증도 별도 인수한다.
