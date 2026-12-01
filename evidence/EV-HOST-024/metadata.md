# EV-HOST-024 — Sensor 메모리와 시험 프로세스 heap 관측

Evidence ID: EV-HOST-024  
Requirement: 자원 gate 유지, 실패 원인 추정과 실제 관측 분리  
Design: ADR-013 / 승인 VMware·고정 Suricata8.0.6·ONLINE15 유지  
Implementation Phase: Phase10–12 offline 후보 검사 중 자원 진단  
Test: own-input heap / standalone proc memory / frozen parent read-only probe  
Scenario: 이미 저장된 합성 입력의 읽기 및 실제 proc 수치 관측; native IDS 호출0  
Timestamp: 2026-11-25 17:21:53–17:43:13 UTC / 2026-11-26 02:21:53–02:43:13 KST의 세 구간  
Component: soc-sensor / 진단 프로세스  
Expected: 다른 프로세스·서비스·시스템 캐시를 조작하지 않고 자기 RSS와 메모리 여유를 계측  
Actual: 아래 관측 및 각 최종 ONLINE15/SSH 종료 PASS  
Result: PASS — 명시한 진단 관측만  
PCAP / Rule / Incident / ATT&CK: 새 패킷 송신·native 탐지·인증·침해·기법 인수 없음  
Git Commit: 새 커밋 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

저장된 전체 입력26개와5파일/52,602규칙을 읽는 자기 프로세스 진단에서 RSS는 입력 보유 중140,357,632B, 해제와 GC 후74,346,496B, 자기 heap 반환 후27,000,832B였다. 이 호출은 GNU `malloc_trim(0)`이며 자기 프로세스의 빈 heap 반환을 시도한다. API 성공값이 시스템 전체 여유나 다음 admission의 성공을 보장하지 않는다. [Linux malloc_trim(3)](https://man7.org/linux/man-pages/man3/malloc_trim.3.html)

이후 실제 전체 규칙 시험의 두 번째 사례는 [EV-SURI-015](../EV-SURI-015/metadata.md)처럼 여전히2GiB 조건에서 중단됐다. 그 실패를 이 진단의 PASS로 바꾸지 않는다. 시스템 캐시 삭제, 타 프로세스에 대한 heap 조작, VM RAM·서비스·정책 변경은 수행하지 않았다.

별도 읽기 전용3개 표본에서 MemAvailable은2,305,806,336–2,305,810,432B, SwapTotal0이었다. 이 값은 해당 관측 구간의 여유이며 장기 유지나 자원 gate 인수의 근거가 아니다. 다른 프로세스는 comm·UID·RSS 등 선택한 상태값만 읽었고 argv/environ은 수집하지 않았다. 공개 요약에는 다른 프로세스 목록을 포함하지 않는다.

고정 부모 helper의 `check_plan → probe → compare`만 호출한 별도 진단에서 자기 RSS는23,298,048→25,485,312→28,082,176B였다. GC 후28,274,688B, 자기 heap 반환 후26,079,232B였으며 MemAvailable은 약2.305GB였다. stage/launch/main dispatcher·native IDS·원격 파일 writer는 호출하지 않았다. 이 좁은 관측은 부모 조회 프로세스가 큰 입력 본문을 지속 보유한다는 가설을 뒷받침하지 않는다. **앞선 실패의 정확한 메모리 원인은 NOT VERIFIED**다.

## Phase Result

Phase: Sensor 자원 진단. Status: PASS — 읽기 전용 관측과 자기 heap 측정 범위.

### Completed

- 세 진단의 실제 수신 원문·시각·소스 SHA와 선택 수치를 보존했다.
- 각 전후 ONLINE15/finalized/unarmed guard와 SSH close를 확인했다.

### Runtime Values

- 운영 Suricata PID48708 및 기존 controller/state 가드 유지.
- 실제 메모리 표본과 자기 RSS는 [선택 수치](memory-selected.json)를 따른다.

### Tests

- native IDS0, 실제 인증0, source/서비스/VM/방화벽 변경0.
- 독립 소스 검토에서 진단의 argv/env·writer·native 호출이 없는 범위를 확인했다. 이를 신규 탐지 시험으로 합산하지 않는다.

### Evidence

- [Manifest](artifact-manifest.json)에 private 소스·원문/영수증과 공개 요약 SHA를 연결했다.

### Issues

전체 규칙14사례·실패 원인·스트리밍 수정의 실측 효과·후보 배포는 BLOCKED다. 향후 수정 효과를 이 관측에서 추정하지 않는다.

### Changes

진단 helper·영수증·증거만 추가했다. 최신 진단 디렉터리 접근권한은 관측 후 현재 사용자/SYSTEM/Administrators로 제한해 읽기 재확인했다. 이를 실행 당시 권한의 소급 증명으로 사용하지 않는다.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD 및 manifest 파일 핀.

### Gate

Gate: 전체14사례·SIEM/TUNE/E2E/Release. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED와 원 SHA는 유지한다.

### Next Phase

시험 입력의 대용량 본문 보유를 줄이면서 전체 SHA·FD/path·규칙 inventory·PCAP 조건과 기존 자원 한도가 같은지 먼저 확인한다. 그 뒤 새 실행 문맥의 실측 결과만 별도로 인수한다.
