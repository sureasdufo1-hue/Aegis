# EV-REPO-002 — WP-01~03 첫 실행 묶음

| Field | Value |
|---|---|
| Evidence ID | EV-REPO-002 |
| Requirement | AGENTS.md 2~9/11~18/22~28; 사용자 실행 지시 및 실행 계획 WP-01/02/03 |
| Design | 승인 Hyper-V·4VM·고정 CIDR/IP·패시브 VM 센서·Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7 유지 |
| Implementation Phase | WP-01 형상 보존, WP-02 소스 정합화, WP-03 읽기 실사. 배포·공격 단계 아님 |
| Test | 전체 pytest, 실제 Compose config --quiet/normalized model 대조, 합성 PowerShell cmdlet로 검증기 시험, git diff --check |
| Scenario | baseline 보존·Docker IDS 제거·단일 Wazuh·필수 비밀/TLS·바인딩·미검증 mirror PASS 방지 |
| Timestamp | 2026-11-23 Asia/Seoul. snapshot/검증 명령별 시각은 JSON과 출력 참조 |
| Component | 저장소·Compose/Dockerfile·검증기·문서·현재 Windows host 조회 |
| Expected | 기존 작업을 보존하고 배포 소스를 승인 기준에 맞추며 현재값/미확인/실패를 구분 |
| Actual | 초기 tracked 수정34개/untracked23개 보존, 원본 소스55개 사본. 설정3개 검증·Wazuh canonical/compat 모델 동일·비밀 누락 거부. 전체322 passed/1 skipped. 호스트조회21건 중3권한차단 |
| Result | BLOCKED — 저장소/정적 검증은 PASS, runtime 준비 확인 미충족 |
| PCAP | 생성·실제 캡처 미실행. 기존 샘플은 합성 출처 유지 |
| Rule | 신규 IDS 룰 없음. 실제 엔진 구성검사·패킷 탐지는 미실행 |
| Incident | 해당 없음 — 실제 공격/사건을 생성하지 않음 |
| ATT&CK | 해당 없음 — 소스/호스트 관측을 공격으로 매핑하지 않음 |
| Git Commit | main 기반3db8b8af434e824f664f72f4a31957a8afa9f00d + 기존/이번 미커밋 변경. 신규 커밋 없음 |

## Phase Result

Phase: WP-01/02/03 첫 실행 묶음
Status: BLOCKED

### Completed

- 기존 dirty tracked/untracked 상태와 SHA·파일 해시를 기록하고 원본 사본/patch를 Git ignored runtime/wp01-baseline-2026-11-23/20261123T071523Z에 보존했다. 대형 사용자 ZIP·이미지·scratch·비밀 타입은 증거 패키지에 복사하지 않았다.
- [요구↔작업↔시험↔증거 추적표](../../docs/04-deployment/WP01_WP03_TRACEABILITY_2026-11-23.md)와 [DESIGN-ISSUE-002](../../docs/02-architecture/DESIGN-ISSUE-002-APPROVED-PROFILE-RECONCILIATION.md)를 작성했다. 아키텍처 승인 상태를 임의로 바꾸지 않았다.
- 루트 Compose는 soc-dashboard만 정의한다. 실제 로그/정규 규칙/PCAP은 read-only, 합성 출력·상태는 별도 volume이다. 비밀·로그·PCAP·VM 디스크·ZIP의 build context 포함을 차단했다.
- Wazuh canonical/compat를 하나로 연결하고4.14.7을 고정했다. 1514/1515/443은10.77.10.10, 9200/55000은127.0.0.1만 사용하며5601추가publish를 제거했다. 비밀 fallback을 없애고 사전 TLS/사용자 hash/검토된 Manager·API config를 요구한다.
- 기존 mirror 검증기의 미관측 NO L3=true 및 runtime PASS를 제거했다. exact adapter 이름·유일성·mode/switch·관리 NIC를 검사하고, guest L3/tcpdump는 NOT VERIFIED, overall runtime은 BLOCKED로 둔다.
- 현재 호스트를 읽기 전용 실사하고 과거 Disabled·free disk 값을 현재 사실로 재사용하지 않았다.
- [전환 전 절차](../../docs/04-deployment/APPROVED_PROFILE_PREDEPLOYMENT_2026-11-23.md), 역사 가이드의 실행 제한, [Wazuh 버전 drift](../../docs/09-troubleshooting/VERSION-DRIFT-001-WAZUH.md)를 기록했다.

### Runtime Values

- 현재 Windows11 Education/build26100, 관리자 아님. VMMS/VMCompute/HNS Running, Hyper-V module2.0.0.0 및 조회 명령 존재.
- Feature/VM/vSwitch 구성은 조회 권한 부족으로 NOT VERIFIED다. 해당 자원이 없거나 기능이 비활성이라고 결론내리지 않는다.
- VMnet10 Up/10.77.10.1/24 및 connected route. Host10.77.10.10은 조회 목록에 없음.
- C: free52.51GiB / I: free81.98GiB. 현재 VM 디스크 위치·사용량·성장 여유는 추가 확인 필요.
- WSL2.7.12.0/kernel6.18.33.2-2, Docker client/server29.9.2 linux/amd64, Compose5.6.1.
- 상세 현재값·원문·시각·query/gate 구분은 [EV-HOST-002](../EV-HOST-002/metadata.md)를 따른다.

### Tests

```powershell
$env:LLM_PROVIDER='mock'
$env:AEGIS_ALERT_DRY_RUN='true'
.\.venv\Scripts\python.exe -B -m pytest tests/ -q -p no:cacheprovider
```

- **322 passed, 1 skipped, 1 warning in34.95s**. skip은 실제 로컬 Ollama health, warning은 기존 Starlette/httpx deprecation이다. [전체 출력](regression-tests.txt).
- 루트/정규 Wazuh/호환 Wazuh의 실제 Docker Compose config --quiet exit0. Wazuh의 normalized 모델 SHA-256이 동일했고 필수 비밀번호 누락은 config 단계에서 거부했다. 격리 사본/임시 dummy 환경만 사용하고 실제 .env/비밀을 읽지 않았다. [검증 기록](compose-validation.json).
- PowerShell 검사기의 합성 cmdlet 시험은 실제 Hyper-V adapter 조회/변경을 하지 않는다. 올바른 host 설정도 guest L3/패킷을 증명하지 못해 overall BLOCKED임을 시험했다.
- git diff --check 통과. 실제 image build/pull/up/restart·credential/certificate 생성·서비스 health·TLS 인증·포트 도달성 검증은 미실행이다.

### Evidence

- [baseline-manifest.json](baseline-manifest.json): 최초 변경 목록·해시·ignored 보존 위치.
- [compose-validation.json](compose-validation.json): 정적 모델/필수 interpolation 검증.
- [regression-tests.txt](regression-tests.txt): 코드 회귀 출력.
- preservation-verification.json: 의도한 변경 파일과 보존 대상의 해시 비교.
- source-integrity.json: 이번 결과의 소스·문서 해시. 기반 Git SHA와 미커밋 상태를 함께 기록한다.
- [EV-HOST-002](../EV-HOST-002/host-readonly-inventory.json): 비식별 현재 호스트 관측과 원문 hash.

### Issues

- Source-of-truth 충돌은 DESIGN-ISSUE-002에 등록했다. 공식 기준선을 다른 아키텍처로 바꾸거나 VMware의 과거 PASS를 Hyper-V PASS로 재사용하지 않았다.
- 현재 실행 세션의 Hyper-V 조회 권한, VMnet10 의존성·복구 값, 승인 MGMT 주소·vSwitch/VM·저장소 여유 확인이 남아 있다.
- 실제 Wazuh TLS/비기본 사용자 hash/Manager·Dashboard API config와 기존 볼륨 자격증명 정합성은 준비·검증되지 않았다. env 변경만으로 기존 계정이 회전된다고 주장하지 않는다.
- 앱8501의 관리 접속 인증/HTTPS 및 실제 mount/기동은 NOT VERIFIED다. pinned source 정합화로 실제 서비스/연동 준비 완료를 선언하지 않는다.
- Python base3.11-slim은 기존 family tag를 유지했다. 이번 변경은 핵심 버전 업그레이드나 immutable base digest 검증이 아니다.

### Changes

저장소 소스·테스트·문서/증거만 수정했다. Windows feature·서비스·VM/vSwitch·주소/route·방화벽·컨테이너·볼륨 상태 변경, 중단/재부팅, 공격, 외부 알림 발송은 수행하지 않았다. 실제 자격증명·개인키를 생성/조회/출력하지 않았다. 기존 사용자 앱/템플릿/remote 작업은 보존했다.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 이번 결과는 미커밋 상태

### Gate

Gate: WP-01 형상·원본 보존 / WP-02 코드·정적 설정 검증
Result: PASS

Gate: WP-03 및 GATE-HOST-01/GATE-NET-01 / 최종 구현
Result: BLOCKED

### Next Phase

권한 있는 문맥에서 Windows feature·Hyper-V VM/vSwitch/adapter를 읽기 전용으로 보완 관측한다. 기존 VM 디스크와 VMnet10의 의존성·복구 절차를 확인하고 승인망 전환 단위를 구체화한다. 현재는 feature 활성화나 재부팅이 필요한지 확정하지 않는다. 선행 가시성 gate 전 IDS/SIEM 배포로 진행하지 않는다.
