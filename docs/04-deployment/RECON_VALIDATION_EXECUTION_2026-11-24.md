# 제한된 정찰·진단 오분류 수정 실측 실행 기록

기준일: 2026-11-24 (Asia/Seoul). **IMPLEMENTATION IN PROGRESS**.

승인 ADR-013·ADR-014의 기존 VMware 네 역할, 3개 zone, 고정 주소, gateway 경계, 무L3 passive sensor와 고정 버전을 유지했다. 이번 인수는 기존 Dashboard 화면 확인, 승인 Lab 한 쌍의 제한된 서비스 탐색, 정상 ICMP의 실제 SIEM 오분류 수정과 재시험에 한정한다. AI·허니팟 확장이나 전체 프로젝트 완료를 뜻하지 않는다.

## Phase Result

Phase: 20 화면 확인 / 21 제한된 Lab 시나리오 / 22 단일 조사 / 24–26 진단 분류 분석·튜닝·재시험

Status: **PASS — 아래에 명시한 단일 시나리오와 분류 수정 시험 범위**

### Completed

- 사용자 직접 로그인 후 별도 Wazuh 브라우저 창에서 **기존 실측 이벤트3건**의 검색 목록·문서 세부 화면을 확인했다. 원문·문서 ID를 실제 검색 API와 대조했다. 처음의 Loading 원인은 확정하지 않았다([EV-SIEM-002](../../evidence/EV-SIEM-002/metadata.md)).
- 현재 망·PVN·관리 주소·monitor 무L3와 Suricata 실제 PID·구성·버전을 확인한 다음 선택 규칙을 native `suricata -T`로 검증·적용했다. 패킷 가시성 확인 이후의 작업이며 설치나 구문 검사만으로 탐지 PASS를 부여하지 않았다.
- Gateway·Sensor를 승인된 VALIDATION 모드로 전환·확정하고 네 VM의 외부 HTTPS 거부를 측정한 뒤, `10.77.20.20 → 10.77.30.20`에 한정해 SYN2/SYN3/무해한 ICMP3 대조 시험을 수행했다. 공개 주소에 대한 탐색·인증 시도·취약점 실행은 없었다.
- 새 EVE·Manager 관측 경계를 시험 전에 고정했다. PCAP 원본 frame, EVE packet·원문, Agent001, Manager 경보, Indexer와 실제 Dashboard 검색 API의 문서를 연결했다. **새 시나리오의 검색 API 추적과 기존3건의 브라우저 화면 검증은 서로 다른 증거다.**
- 정상 ICMP가 실제 Wazuh100101/level6/T1046으로 잘못 분류된3건을 확인한 뒤 규칙을 수정했다. native Manager 검사·적용·재시작 후 새 SYN·ICMP live 재시험으로 탐지 유지와 오분류 제거를 확인했다.
- 같은 원본 Sensor PCAP을 실제 Sensor의 pinned Snort로 분석했다. 단일 조사서와 별도 재시험 기록을 작성했고, 인터넷·정기 작업·임시 터널을 정리했다.

### Runtime Values

| 항목 | 실측 값 |
|---|---|
| 주소 | Host10.77.10.10; Gateway10.77.10.1/20.1/30.1; Attacker10.77.20.20; Victim10.77.30.20; Sensor10.77.10.20 |
| Sensor 관리 / monitor | `ens33` / `ens38`; monitor IPv4·IPv6 없음, IPv4/IPv6 forwarding0 |
| Suricata | 8.0.6; passive AF_PACKET; PID121429; capture interface `ens38` |
| Suricata 구성 SHA256 | `5cad159728ae2788313973366d14c65ef517f02b79d0c7f300c3d0cbe8426020` |
| 선택 runtime 규칙 SHA256 | `5e2492619ad01db86be8ec23c62fa224b26c3edbec4689a9c174e5ff31a6e070` |
| Snort / libDAQ | 실제 native3.12.2.0 / 3.0.27; offline PCAP |
| Wazuh | Manager·Sensor/Victim Agent4.14.7; Agent001/002 Active 재확인 |
| 튜닝 후 local_rules.xml SHA256 | `da0fb41f32441ada34d674b94db1765c08a074998a06f52d0857f95d3ec754f7` |
| ATT&CK | 승인19.2 유지; T1046은 Discovery. 공식 현재판 차이는 [VERSION-DRIFT-004](../09-troubleshooting/VERSION-DRIFT-004-MITRE-ATTACK.md)에 KEEP_BASELINE 기록 |

### Tests

아래 수량은 패킷 입력과 경보를 구분한다. PCAP 손실률·일반 탐지율·전체 catalogue 성능으로 확대하지 않는다.

| 실제 live 시험 | 입력 | Suricata EVE | Manager → Indexer = Dashboard 검색 | 결과 |
|---|---|---|---|---|
| baseline SYN 음성 | SYN2 | SID9000005:0 | 0건을 SIEM 양성 추적 도구로 판정하지 않음 | PASS: 해당 EVE 음성 관측 창 |
| baseline SYN 양성 | SYN3, 목적지22/80/443 | SID9000005/rev1:1 | 100101/level6/T1046:1 | PASS |
| baseline 정상 진단 | ICMP3 왕복 | SID9000020/rev2:3 | 100101/level6/T1046:3 | 연결 PASS / 정상 분류 **FAIL** |
| 튜닝 후 새 SYN 양성 | 새 SYN3 | SID9000005/rev1:1 | 100101/level6/T1046:1 | PASS: 탐지 유지 |
| 튜닝 후 새 정상 진단 | 새 ICMP3 왕복 | SID9000020/rev2:3 | 100121/level3:3, 실제 MITRE 필드 없음 | PASS: 진단 보존·오분류 제거 |

- 개선 수치는 **잘못된 정찰 분류3→0**, 정보 이벤트3건 보존이다. 정상 경보 전체가0건이 됐다고 보고하지 않는다. baseline의 잘못 저장된 과거 문서도 수정·삭제하지 않았다.
- 변경 전·후 PCAP 묶음에 대한 실제 native Snort `-T` 및 처리 결과는 각각 **0/1/3**이다. 재시험 묶음은 **기존 음성 PCAP + 새 양성·진단 PCAP**이다. 튜닝 후 새로운 live SYN 음성 시험을 수행했다고 주장하지 않는다.
- 보존한 같은 원래 EVE4건의 native `wazuh-logtest`는 별도 **REPLAY UNIT** 검증이다. 실제 재수집이나 live 재시험으로 세지 않는다. stdout만 검사했던 최초 harness 실패와 stderr의 실제 Phase3 재검토를 구분해 보존했다.
- 현재 source 정적 SID/XML 검사는 Suricata26·Snort12·Wazuh9개 규칙에서 오류0·경고0으로 통과했다. 이는 아래 native Suricata 경고와 별개의 정적 검사 결과다. 선택 공개 파일의 해시·링크 및 실제 자격증명 값·개인키·JWT 검사에서도 유출을 발견하지 않았다.
- Suricata native 검사·실제 동작은 통과했지만 포트22 SYN-only 규칙의 toclient 방향 비활성화 경고가 있다. 경고0건으로 보고하지 않는다. Snort 선택 규칙의 목적지 범위와 엔진 의미가 일반적으로 같다고 주장하지 않는다([비교 기록](../06-detection/RECON_SYN_THRESHOLD_COMPARISON_2026-11-24.md)).

### Evidence

| 증거 | 범위 |
|---|---|
| [EV-SIEM-002](../../evidence/EV-SIEM-002/metadata.md) | 기존3건의 실제 브라우저 화면·API 일치 |
| [EV-SURI-003](../../evidence/EV-SURI-003/metadata.md) | 선택 규칙·실측 EVE·동일 원본 frame 연결 |
| [EV-PCAP-003](../../evidence/EV-PCAP-003/metadata.md) | 원본 PCAP10개, 총5172B, 파일별 SHA256·방향·시험 식별 |
| [EV-SNORT-003](../../evidence/EV-SNORT-003/metadata.md) | 실제 native pinned 엔진의 baseline·재시험 비교 |
| [EV-WAZUH-003](../../evidence/EV-WAZUH-003/metadata.md) | baseline·재시험의 동일 이벤트 Manager/Indexer/Dashboard 연결 |
| [EV-ANALYSIS-003](../../evidence/EV-ANALYSIS-003/metadata.md) | 단일 승인 시나리오 조사·판정·19.2 행동 매핑 |
| [EV-TUNE-002](../../evidence/EV-TUNE-002/metadata.md) | 실제 분류 실패→native 검사·수정→정상/양성 live 재시험 |
| [EV-E2E-003](../../evidence/EV-E2E-003/metadata.md) | 위 한정된 사슬과 실제 ONLINE·timer·소유 터널 종료 대조 |

선택된 무해한 이벤트만 공개했고 foreign EVE 범위·전체 로그·키·복구 tar는 ignored/private 영역에 보존했다. JSON fixture와 로컬 파서 검사는 SYNTHETIC이며 runtime 근거를 대신하지 않는다. 독립 helper의 `global_gates: BLOCKED`를 그대로 보존했다.

### Issues

- 최초 양방향 Victim PCAP은 송신 checksum offload 관측과 검사 실패가 있어 인수하지 않았다. 원본을 고치거나 검사를 끄지 않고 **Victim `-Q in` / Sensor 양방향**으로 새로 수집했다. 모든 수집 frame의 checksum·EOF·SHA를 검사하고 Victim 전체 수신을 Sensor 동일 방향과 대조했다. 총 record 수가 다르며 전체 망 손실0은 NOT VERIFIED다([TRB-010](../09-troubleshooting/TRB-010-VMWARE-TX-OFFLOAD-CAPTURE-DIRECTION.md)).
- 기존 NULL 시험 후보는 Gateway의 invalid DROP과 충돌한다. 방화벽을 완화하거나 Sensor0건만으로 NULL 탐지·차단 PASS를 만들지 않았다.
- 첫 Wazuh 적용은 완료된 owned restart 후 `client.keys` inode 교체 때문에 보존 검사에서 BLOCKED가 됐다. 규칙 파일의 원래 bytes는 복원됐지만 로드 상태는 재시작 전 NOT VERIFIED로 기록했다. 내용·권한 불변을 독립 확인한 뒤 **완료된 owned restart 이후의 이 파일 inode만** 허용하는 검사로 보정하고 새 native 검사·한 번의 재시작으로 적용을 재검증했다. 실패 기록은 유지한다([TRB-011](../09-troubleshooting/TRB-011-WAZUH-OWNED-RESTART-CLIENT-KEYS-INODE.md)).
- 1515 등록의 서버 CA 검증, 재부팅 지속성, 전체 queue 복구 사본·전체 복원은 NOT VERIFIED다. 이번 ETC 사본·native 구성 검사나 서비스 정상만으로 전체 복구를 보증하지 않는다.
- 전체 탐지 catalogue, 다른 공격 시나리오, 포괄적 정상 대조군·성능, 전체 E2E·포트폴리오·Release Gate는 **BLOCKED / 미인수**다.

### Changes

- Suricata source에 새 SID9000005/rev1을 추가했다. runtime에서는 기존 managed·canary를 유지하고 검증한 선택 rule 파일만 추가했다. 실제 원래 구성은 `/var/lib/soc-lab-recon/20261124-suricata-02/before-suricata.yaml`에 보존했다. 저장소의 다른 규칙이 모두 배포됐다는 뜻이 아니다.
- Snort에 SID9100023/rev1 source와 실제 검사한 독립 offline 구성을 추가했다. 전체 legacy 구성은 이 검증 범위가 아니다.
- Wazuh100101은 `^9000`에서 `^900000[1-5]$`로 범위를 좁혔고, SID9000020 전용 정보 룰100121/level3을 추가했다. canary100120·다른 룰·노출 포트·키 내용은 유지했다. 단일 파일 bind 연결·호스트 ACL을 보존하도록 기존 파일에 in-place로 기록했다.
- 종료 시 네 VM에서 새 HTTPS200·TLS 검증0을 확인했다. Gateway·Sensor 모두 **ONLINE generation9 / finalized / armed=false**다. 두 APT timer를 원래 active/enabled로 복원했고 패키지 목록·주소·경로·nft·서비스 불변을 검사했다. Sensor 패키지는 Suricata8.0.6·Wazuh-Agent4.14.7이다. 이번 소유 SSH PID10492와 포트22122/22125/22126의 종료·listener 부재를 확인했다. 다른 프로세스·VM·기존 창은 정리 대상으로 삼지 않았다.

### Git

Branch: `main`

Commit: 신규 커밋·stage·push 없음; 기존 작업 트리 보존

SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 위 단일 Lab 시나리오의 패킷→선택 탐지→동일 SIEM 이벤트→조사→분류 수정→재시험 및 종료 상태

Result: **PASS — 명시된 실측 범위**

전체 `GATE-ANALYSIS-01`·`GATE-TUNE-01`·`GATE-E2E-01`·최종 Release는 자동 승격하지 않는다. 정식 변경 커밋과 나머지 요구·시나리오·미검증 항목을 포함한 전역 인수는 남아 있다.

### Next Phase

[조사서](../07-investigation/RECON_CASE_INVESTIGATION_2026-11-24.md)와 [재시험 종료 기록](../07-investigation/RECON_CASE_RETEST_CLOSURE_2026-11-24.md)을 기준으로 나머지 P0/P1 탐지 시나리오·정상 대조군 및 등록·지속성·복구 검증을 우선순위화한다. AI for Security·Security for AI·허니팟 확장은 후속 계획으로 유지한다.
