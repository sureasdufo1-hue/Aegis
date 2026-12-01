# EV-HOST-028 — 실제 서비스 backend와 설치 ABI 읽기 조회

Evidence ID: EV-HOST-028  
Requirement: 운영 제어 전 실제 관측 backend와 설치 API 확인  
Design: 단일 auth 승격 준비 / VMware·고정 버전 / 별도 Root admission  
Implementation Phase: Phase10–12 운영 전제 확인  
Test: service-readonly01 / systemd-abi-readonly01 / Root raw 검토  
Scenario: Sensor의 고정 읽기 전용 SSH 조회; IDS/공격 트래픽0  
Timestamp: 2026-11-25 19:52:17–19:52:31,19:56:25–19:56:39 UTC / 2026-11-26 KST  
Component: frozen FDIO20bf / ServiceIO6d98 / readonly wrapper34e / installed systemd ABI  
Expected: 실제 unit/proc/SC·source12·state/fullguard 및 ABI export를 원문에 결속  
Actual: 아래 선택 결과와 원시 출력·12 SC 교환·설치 라이브러리 해시 일치  
Result: PASS — 해당 두 읽기 조회와 저장 원문 결속만  
PCAP / Incident / ATT&CK: NOT VERIFIED; 새 캡처·인증·탐지 시험 없음  
Rule: 운영 auth374B/43a 유지; 후보 배포0  
Git Commit: 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

실제 서비스 조회에서 PID48708/start_ticks5608092/UID4개110, unit InvocationID `d62898671885424dae49dac2a65842d6`, unit 시작56,080,935,307µs,100Hz를 확인했다. 설치 binary와 실행 중 exe FD의 해시·inode, argv/cgroup·부모 PID·boot 결속을 관측했다. 원시 상태의 변동 필드를 고정된 service identity와 혼동하지 않는다.

SC6연결의 kernel peer는 각각 `(48708,110,110)`이었다. handshake와 명령을 포함한12개 실제 요청/응답을 다시 파싱했다. 원문 version은 `8.0.6 RELEASE`, capture-mode는 `AF_PACKET_DEV`, running-mode는 `workers`, native counter는 loaded52,601/failed0/skipped0, iface는ens38이었다. **`rule_files=5`는 고정 YAML의 설정 경로 수이며 SC의 파일별 로드 카운터가 아니다.** native 전체 룰 목록·규칙별 활성화를 이 숫자만으로 인수하지 않는다.

source6/support2/auth/state/lock/controller의 정확한12파일 FD4관측과 완전한 ancestor identity를 기존 Root 요청에 대조했다. 작은 보존 본문은 길이·SHA를 재검증했고 큰 source 본문은 반출하지 않았다. state SHA d7bad·ONLINE15/finalized/unarmed·6개 fullguard 조건과 monitor ens38의 무L3를 확인했다. wrapper는 읽기 facade와 `observe/frozen_guard`만 호출하며 file run 생성·lock 획득·쓰기·서비스 제어 callback을 제공하지 않았다.

서비스 stdout678,725B에서131개 nested raw byte 레코드·83개 private events·31개 backend records를 대조했다. 이131개는 중복된 원문 참조를 포함하므로131개 독립 시험으로 세지 않는다. 각 run은 **3requests=initial guard1+native probe1+final guard1**이며 두 run 합계는6requests/4fullguards/2probes다. 모두 exit0·SSH 종료/close error0이며 stderr가 없었다고 주장하지 않는다.

별도 ABI 조회에서 systemd/libsystemd0 `255.4-1ubuntu8.18`, 설치 lib `/usr/lib/x86_64-linux-gnu/libsystemd.so.0.38.0` 910,592B·root0/0·0644·SHA `b10be60fc80ea6910df1b253658e638bd29f3d1aeeb3798006fc66972366cb94`를 관측했다.10개 export와 RefUnit/UnrefUnit 각각 한 행의 `s→empty` introspection을 확인했다. 이 조회는 sd_bus 함수·RefUnit·새 unit 파일·서비스 제어를 호출하지 않았다. **C ABI 실제 호출 및 inactive 속성은 NOT VERIFIED**다. 새 패키지나 업그레이드도 없다.

systemd의 [Manager API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html)와 [C method-call API](https://www.freedesktop.org/software/systemd/man/latest/sd_bus_call_method.html)는 다음 별도 unit 관측의 호출 구조를 검토하는 참고 근거다. 문서·심볼 존재를 실제 동작으로 대체하지 않는다.

## Phase Result

Phase: 실제 읽기 backend / 설치 ABI 조회. Status: PASS — 두 읽기 조회 한정.

### Completed

- 고정 backend를 실제 Sensor에서 실행해 프로세스·SC·source/state/fullguard를 결속했다.
- 설치 library의 no-follow FD 전체 SHA와 version/package·method/symbol을 확인했다.
- 독립 검토자가 원시 출력·중첩 byte·SC 교환·설치 정보와 선택 수치를 대조했다.

### Runtime Values

[서비스 선택 결과](service-readonly-selected.json)·[ABI 선택 결과](systemd-abi-selected.json)의 시각/범위를 따른다. 이후 상태는 다시 조회한다.

### Tests

readonly wrapper의 로컬33fake PASS/Ruff PASS와 실제 두 조회는 별도다. 첫 fake collection 오류를 보존했다. 운영 stop/start·실제 ABI Ref 호출·실제 auth 승격/복구 시험은 이 증거에서0이다.

### Evidence

[Manifest](artifact-manifest.json)에 source·실제 raw transport·private body/ledger·Root 검토·ABI 핀·관련 fake 기록을 연결한다. raw 본문/자격증명은 공개하지 않는다.

### Issues

현재 gateway 관측·패키지 전체 commitment/critical manifest·VALIDATION 사본·Root 실제 transaction은 별도다. socket FD-link 목록은 별도 raw 반출 없이 고정 실행 코드의 계산 관측이며 kernel peer tuple/Unix table 원문과 구분한다. 실제 lifecycle·원문 저장·Wazuh GUI/연동·전체 gate를 인수하지 않는다.

### Changes

읽기 수집기·private 영수증·문서만 추가했다. VMware·주소·운영 source·서비스·방화벽·고정 버전 변경 없음.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD 및 manifest.

### Gate

Gate: 운영 auth 승격 / SIEM / E2E / Release. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

소유한 별도 simple unit에서 정상 중지/새 기동의 실제 필드·같은 연결의 Ref/Unref를 확인한다. 운영 unit의 첫 중지로 의미를 추측하거나 strict 검사를 임의로 완화하지 않는다.
