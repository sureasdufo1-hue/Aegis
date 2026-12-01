# EV-NET-001 — 승인 센서 접속 경로와 기존 자료 출처 확인

Evidence ID: EV-NET-001  
Requirement: AGENTS.md 7/8/9/17/18 — 패킷 가시성 우선, 실측 근거 없는 PASS 금지  
Design: 승인 Hyper-V 4 VM / passive sensor / 고정 주소 유지  
Implementation Phase: WP-04 진입 전 실측 접근·자료 확인  
Test: 단일 승인 센서 TCP 연결, 기존 JSONL 출처 분류, manifest·아카이브 목록 검토  
Scenario: 사용자 기본 설정 완료 보고 이후 VMnet 작업 없이 실제 검증 경로 확인  
Timestamp: 2026-11-23 Asia/Seoul — 개별 시각은 [검토 기록](source-access-review.json) 참조  
Component: Host→soc-sensor 관리 접속, 기존 EVE/Snort/PCAP 자료  
Expected: 승인 환경의 접속 또는 수집 이력이 있는 같은 흐름 PCAP/EVE 확보  
Actual: TCP 22 연결 timeout, 기존 자료의 출처·환경으로 승인 runtime gate 재사용 불가  
Result: BLOCKED  
PCAP: manifest 6항목 모두 SYNTHETIC; 새 캡처 없음  
Rule / Incident / ATT&CK: 새 룰·사건·매핑 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## Phase Result

Phase: WP-04 실측 접근·기존 자료 출처 검토  
Status: BLOCKED

### Completed

- 승인 센서 `10.77.10.20:22`만 2초 제한으로 TCP 연결을 시도했다. 인증·명령 실행·주소/포트 스캔은 하지 않았다.
- 현재 분류 함수로 기존 JSONL을 다시 집계하고 원본 SHA-256을 기록했다. EVE 467건 중 SYNTHETIC 189건, UNKNOWN 278건이며 RUNTIME 선언은 0건이다. Snort 262건은 모두 UNKNOWN이다.
- PCAP manifest 6항목은 모두 SYNTHETIC이며 generator·SHA 선언이 있다. ZIP은 목록 38항목에 PCAP이 없으며 추출하지 않았다.
- EV-RUNTIME-LIVE-001의 승인 프로파일 재사용 금지 정정을 확인했다. 역사 EVE와 Elasticsearch의 flow 연결 단서도 현재 Hyper-V 및 Wazuh 전 경로의 증명이 아니다. 원본은 보존했다.

### Runtime Values

- TCP 연결: BLOCKED — 2026-11-23 23:30:39 KST 시작, 약 2.024초 후 timeout. 원인은 NOT VERIFIED이며 센서 전원 꺼짐·서비스 부재로 단정하지 않는다.
- 이전 22:43 Hyper-V 조회: 권한 부족으로 BLOCKED. 이후 관리자 읽기 전용 수집기 실행도 Windows의 취소 오류로 자료가 생성되지 않았다. 재상승을 반복하지 않았다. 이는 현재 VM/스위치가 없다는 증거가 아니다.
- Computer Use에서 열린 VMware 콘솔과 관리자 창의 접근성 제한을 확인했다. 오래된 콘솔 표시를 현재 Hyper-V 상태로 사용하지 않았으며 게스트 명령·인증·설정 입력은 하지 않았다.
- 사용자 기본 설정 완료 보고는 보존하되, 아직 직접 확인하지 못한 monitor 무L3·미러링·같은 흐름 tcpdump·엔진 버전은 NOT VERIFIED다.

### Tests

이번 구간은 위 읽기 전용 접속·출처 확인이다. 소스 변경이 없어 전체 회귀시험을 반복하지 않았다. 직전 [497 passed / 1 skipped 결과](../EV-REPO-004/full-regression.json)는 코드 검증이며 runtime gate와 구분한다.

### Evidence

[source-access-review.json](source-access-review.json)에 집계·판정·원본 해시와 ignored 로컬 출력 경로를 기록했다. 원시 로그·PCAP·인증 자료를 새로 복사하거나 커밋하지 않았다. TCP 결과와 이전 Hyper-V/관리자 실행 출력은 `runtime/wp04-core-validation-2026-11-23/`에만 보존한다.

### Issues

Blocker: 승인 Lab의 현재 실측 접속 및 재사용 가능한 packet visibility 자료 미확보.  
Verified Cause: 현재 프로세스의 Hyper-V 조회 권한 오류, 관리자 수집 미실행, 단일 센서 TCP 연결 timeout, 기존 자료의 합성/미확인/역사 프로파일 범위.  
Required Action: 기존 승인 센서의 접속 별칭·사용자·키 경로 또는 이미 수집한 승인 Lab PCAP/EVE 경로와 수집 문맥 확보. 비밀번호·개인키 내용은 필요하지 않다. timeout 원인 해결을 특정 설정 변경으로 미리 단정하지 않는다.  
Affected Gate: GATE-HOST-01 / GATE-FW-01 / GATE-MIRROR-01 / GATE-NET-01 및 이후 의존 게이트.

### Changes

검토 JSON·이 문서·README의 최신 기록 링크만 추가했다. VMnet·VM·스위치·주소·방화벽·서비스·고정 버전·원시 자료 변경 없음.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 기존 미커밋 작업 유지

### Gate

GATE-NET-01: BLOCKED — 같은 흐름 센서 tcpdump를 실행·대조할 수 없음.  
센서에서 대상 트래픽이 보이지 않는 실측 시험 결과가 나온 경우의 FAIL과, 이번 접근/증거 미확보 BLOCKED를 구분한다. SURI/DETECT/PCAP/SNORT/WAZUH/SIEM/E2E로 진행하지 않았다.

### Next Phase

승인 접근 경로 확보 → Connectivity → Routing → Default Deny Firewall → Hyper-V Mirror → monitor 무L3와 같은 `10.77.20.20→10.77.30.20` 흐름 tcpdump/PCAP·SHA 확인. 선행 gate PASS 후에만 Suricata/EVE→Snort offline→Wazuh 동일 이벤트 추적을 진행한다. VMnet 재작업·아키텍처 변경·합성 데이터로 대체하지 않는다. **IMPLEMENTATION BLOCKED**.

## 후속 차단 조건 재확인 — 2026-11-23

코드 회귀 원장의 소스 27개와 이 검토 원장의 참조 파일 10개는 기록된 SHA-256과 모두 일치했다. `pcaps/`, `evidence/`, `logs/`에서 확인한 PCAP은 기존 합성 6개뿐이다. 기본 runtime registry와 관리자 수집 결과, 현재 사용자 SSH config는 없었으며 현재 환경에도 SSH agent나 승인 센서 주소를 가리키는 관련 접속 변수가 확인되지 않았다. 다른 위치의 파일·모든 인증 수단의 부재를 뜻하지는 않는다.

독립 읽기 검토에서도 승인 환경의 관측 경로 또는 수집 문맥이 있는 실측 자료 없이 진행할 필수 P0/P1 작업은 추가로 확인하지 못했다. Hyper-V 권한 오류·관리자 실행 취소·TCP timeout의 근본원인이 동일하다고 단정하지 않는다. 동일한 진행 차단 조건은 **승인 Lab의 현재 관측 경로와 유효한 패킷 가시성 증거 미확보**다. 접속·권한 상승·테스트를 반복하거나 합성/역사 자료로 gate를 승격하지 않았다.
