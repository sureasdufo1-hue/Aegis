# EV-SNORT-009 — Snort 기본 경로 배포·동일 PCAP 재검증

Evidence ID: EV-SNORT-009  
Requirement: AGENTS13/17/18/24/28; FR-CORE-IDS-004/005. 복구 사본·기본 경로 구성 검사·동일 원본 재검증.  
Design: [구현계획 기본 경로](../../docs/04-deployment/10_IMPLEMENTATION_PLAN.md), [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md). VMware·passive Primary Suricata 유지.  
Implementation Phase: Phase14의 기본 구성 경로 설치와 이미 인수한27flow 회귀.  
Test: 원본3개/62,803B의 게스트 독립 복원본·호스트 사본; canonical3파일 root0644/hash; native8명령 exit0·659load·278record; 27/27 및 경보 원문4파일 동일성.  
Scenario: 역사 실측2flow·합성25flow. 새 capture·시험 트래픽 송출·실제 exploit0.  
Timestamp: 각 actual parent/native result의 UTC 관측 시각을 보존한다. 처리 시각과 실제2026/합성2020 패킷 시각을 구분한다.  
Component: soc-sensor; Snort3.12.2.0/libDAQ3.0.27. Suricata8.0.6/Wazuh4.14.7·VMware 구조/주소/버전 변경0.  
Expected: 기본 경로 -T와 같은4PCAP/27flow에서 선택11경보·음성0.  
Actual: 사용자12+647builtin=659, native8개 exit0, 27/27·선택11·기타0; 이전 profile과 경보JSON4파일 bytes 동일.  
Result: PASS — 아래 기본경로 배포·복구 사본·유한 재검증 범위. 전체 Snort/SIEM/E2E/Release 인수가 아니다.  
PCAP: [실제 normal](../EV-E2E-005/normal-sensor.pcap), [실제 SQL](../EV-E2E-005/sql-sensor.pcap), [합성17](../EV-SNORT-008/synthetic17.pcap), [합성8](../EV-SNORT-008/synthetic-boundary8.pcap). 공개 evidence에 PCAP 중복 복사·원본 변형 없음.  
Rule: [배포한12규칙](source/9100-local.rules), [설정](source/snort.lua). 원천 source bytes는 이번에 변경하지 않았다.  
Incident / ATT&CK: 새 사건·실제 침해·새 기법 달성 판정 없음.  
Git Commit: main/기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. 새 stage/commit/push 없음.

## Phase Result

Phase: Canonical Snort configuration deployment / same-PCAP validation  
Status: PASS — 상단 Result 범위

### Completed / Runtime Values / Tests

| 항목 | 객관적 결과 | 판정 |
|---|---|---|
| 배포 전 상태 | `/usr/local/etc/snort`·rules 하위 및 대상3파일 부재 | PASS — 미설치 상태 관측 |
| 복구 준비 | config3,975B + rules3,140B + defaults55,688B; 게스트 backup/독립 restore-check의 다른 inode·같은SHA, 호스트 사본 읽기 일치 | PASS |
| 기본 경로 설치 | source/source defaults의 같은 bytes, root:root0644 파일3개·0755 디렉터리2개, create-only RENAME_NOREPLACE | PASS |
| 기본 경로 `-T` | canonical `-c`, 경로 override0, 659=12text+647builtin, exit0 | PASS |
| 동일4PCAP | 278record 처리 후27/27flow·선택11(실제1/합성10)·기타0 | PASS |
| 이전 Snort profile 대조 | 경보 JSON4파일의 SHA·전체 bytes 동일, 정상 파일0B도 실제 처리 후 관측 | PASS |
| 시험 작업 정리/최종 조회 | 소유 unit not-found/MainPID0, 설치3파일·복구 사본 및 Source/cache/prefix/web 가드 유지 | PASS |

기본 경로는 기존 운영 파일이 있던 곳이 아니었다. 따라서 [복구 사본](backup-selected.json)과 [호스트 사본](host-backup-receipt.json)은 **배포 원본 bytes와 이전 미설치 상태**를 보존한 것이다. 기존 설치본을 백업·복원한 것으로 표현하지 않는다. 독립 파일 복원·해시 검사는 실제 수행했지만, 실제 canonical 경로 원복이나 독립 물리 DR 시험은 수행하지 않았다.

배포 파일은 `/usr/local/etc/snort/snort.lua`, 인접 `snort_defaults.lua`, `/usr/local/etc/snort/rules/9100-local.rules`다. [실제 배포 영수증](deployment-selected.json)은 hash·길이·inode/owner/mode와 전후 관측을 보존한다. 전체3파일 tree를 등록한 후 atomic no-replace rename으로 설치했고, 기존 경로나 무관한 파일을 덮어쓰지 않았다. 사전 검토에서 발견한 초기 source의 복구 창·누락된 canonical reader 호출은 runtime 실행 전에 수정했다. history의 BLOCKED는 실행 실패로 소급하지 않는다.

### Evidence / Changes

[native -T 원문](native/native-T.stdout)과 [엄격한27flow 검증](validation-01-canonical.json)을 연결한다. CLI는 고정 `/opt/soc-lab/snort-3.12.2.0/bin/snort`·pcap DAQ·고정 DAQ directory와 **절대 canonical -c**를 사용하며 `--lua`/`--include-path`가 없다. RUN의 config/rules 파일은 비실행 reference copy이며 canonical bytes/metadata와 같음을 검사했다. canonical3파일의 전체 bytes·metadata를 부모와 자식이 전후 및 각 명령 주변에 재검사했다.

Source에 고정된 `Popen(cwd=RUN/logs/work)`로 canonical 외 작업 디렉터리를 지정한다. 별도 `/proc` CWD 관측은 없으므로 독립적인 runtime CWD trace라고 부르지 않는다. 인접 defaults 검색 순서는 [고정 소스 분석](path-dependency-review.json)의 근거이며 파일 open syscall tracing은 수행하지 않았다. 기본 디렉터리의 defaults는 pinned prefix/source와 SHA가 같고 native는 설정을 정상 로드했다.

[경보 원문 동일성](previous-profile-byte-comparison-01.json)은 이전 EV-SNORT-008의 private 경로 프로필과 이번 canonical 실행의 Snort JSON만 대조한다. EVE→Wazuh Manager 원문 UTF-8 FAIL을 해소한 결과가 아니다. `pkt_num`을 PCAP ordinal로 치환하거나 엔진 간 같은 packet·탐지 지연을 주장하지 않는다. 합성과 실측의 출처도 바꾸지 않았다.

[Native index](native-output-index.json)·[원천 index](source-index.json) 및 parent-selected JSON은 실제 원본 transport의 길이/SHA와 선택 필드를 연결한다. 재직렬화한 선택 JSON을 전체 원본 bytes로 표현하지 않는다. 기본 Lua 전체는 공개 evidence에 중복 복사하지 않고 private guest/host 사본과 pinned hash/출처를 보존한다. Case plan은 결정적 host 입력에서 복원하고 실제 stage 길이/SHA를 확인했다.

### Issues / Git / Gate / Next Phase

검증 후 설치3파일을 유지했으며 [최종 읽기 전용 조회](final-status-selected.json)에서 다시 확인했다. [소유 작업 정리](native/parent-cleanup-selected.json)의 stop 후 reset-failed exit1은 이미 unload된 unit에 대한 원문 이력이며 최종 not-found/MainPID0을 확인했다. native8명령은 모두 exit0이다. 기존 SuricataPID25207/source7개·cache/socket·Snort prefix·ONLINE13/finalized/unarmed·무L3 monitor 및 고정 버전은 유지됐다. Snort daemon을 등록·기동하거나 VM/네트워크·패시브 구조를 바꾸지 않았다.

원복 절차는 intent에 등록된 정확한 tree의 inode·hash·owner·내용 목록을 확인한 뒤 private recovery로 **이동**해 이전 부재 상태를 복구하도록 준비했다. 실제 원복은 필요하지 않아 실행하지 않았고 백업/검사 사본은 보존했다. 상세 안전 조건과 재실행 방법은 [실행 기록](../../docs/04-deployment/SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md)을 따른다.

현재27flow와 해당 기본 경로의 인수만 PASS다. 전체 protocol/catalogue·TLS 복호화·장기 성능·새 GUI/SIEM·EVE 원문/시간 권위·전체 tuning/Release는 여전히 미인수다. 정식 원장9개 최소조건 PASS/5개 BLOCKED를 변경하지 않았다. **IMPLEMENTATION IN PROGRESS**.
