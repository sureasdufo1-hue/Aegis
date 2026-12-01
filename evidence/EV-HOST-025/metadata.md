# EV-HOST-025 — 저장 입력의 스트리밍 판독 동등성

Evidence ID: EV-HOST-025  
Requirement: 자원 기준을 낮추지 않고 전체 입력·inventory 검증 유지  
Design: ADR-013 / DESIGN-ISSUE-009 / VMware·고정 버전 유지  
Implementation Phase: Phase10–12 offline 검증 준비  
Test: saved input stream equivalence02 / 선행 진단01 보존  
Scenario: 기존 run34의 private 합성 입력26개; 패킷 송신·native IDS0  
Timestamp: 선택 수치의 실제 UTC 시작·종료를 따름, KST 날짜2026-11-26  
Component: pinned original/new input processors / soc-sensor 읽기 전용 진단  
Expected: 전체 byte·SHA·FD/path·입력 descriptor와5파일 inventory가 동일  
Actual: descriptor26개·inventory52,602개·14PCAP/643프레임 동일  
Result: PASS — 저장 바이트·processor 동등성만  
PCAP: SYNTHETIC; 새 live capture 없음  
Rule: 미배포 volume 후보9020001r3/9020010r3; 운영 배포0  
Incident / ATT&CK: NOT VERIFIED  
Git Commit: 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

원래 processor가 읽은26개 입력의 FD/path/메타데이터·byte·SHA와 새64KiB 스트리밍 reader의 결과가 같았다. 두 inventory processor의 결과는5파일/52,602규칙, SHA `48e48fae61093429bf0e95fb14625974ce7328a0d2d8b3e388e00f0629146dbe`로 같았다. 주석도 전체 파일 해시에 포함했고, 실제 관측된 최대 rule line은3,161B였다. 새 줄 처리는 기존 CR/LF/CRLF 의미와 기존64MiB 파일 상한을 유지한다.

보관하는 본문 합계는57,688,711B에서396,319B, 본문 수는26개에서20개로 줄었다. 바이너리·rule source6개는 전체 본문을 쌓지 않는다. 같은 진단의 기존 본문 보유 구간 RSS는141,189,120B, 해제·자기 heap 반환 뒤 새 small body/inventory 보유 구간은40,697,856B였다. **단일 프로세스의 순차 관측이므로 새 실행의 최대 RSS를40MB라고 주장하지 않는다.** HWM에는 앞선 전체 본문 구간이 남아 있고, 새 unit의 READY/GO·메모리 admission·native 성능은 NOT VERIFIED다.

기존 원천 바이트·manifest·14PCAP의 전체 레코드/해시/고정 프레임 ledger를 대조했다. 입력이 합성이라는 구분과 고정 기대값을 유지했다. 새로운 IP/TCP 체크섬 검증이나 실제 탐지 결과를 이 읽기 진단에서 만들지 않았다. 원격 파일·서비스·VM·방화벽·운영 source는 변경하지 않았으며 각 전후 ONLINE15와 SSH 종료를 확인했다.

선행 진단01은 제가 새 실행 경로에 결속된 `derive_config`를 과거 run34 plan에 호출해 namespace 검사에서 중단됐다. 이 함수의 namespace 검사를 바꾸지 않고 그 불필요한 호출만 제거한 별도02에서 저장 바이트와 공통 processor를 대조했다.01의 소스·원문·BLOCKED를 보존했다. 새 entrypoint나 namespace 함수를 교체해 성공시킨 것이 아니다.

## Phase Result

Phase: 시험 입력 메모리 보유 개선 준비. Status: PASS — 저장 바이트·공통 processor 동등성.

### Completed

- 큰 입력의 bounded stream 해시·stable FD/path·전체 길이 검사를 추가했다.
- 동일한 line 판정 코드를 기존·스트리밍 inventory가 공유한다.
- 기존 실패와 진단 오류 이력을 보존했다.

### Runtime Values

- descriptor26개,5파일/52,602규칙,14합성 PCAP/643프레임.
- 자기 RSS·MemAvailable은 [선택 수치](stream-equivalence-selected.json)의 해당 구간만 의미한다.

### Tests

- 새 helper의 로컬38회귀 PASS: 줄 경계·전체 byte 해시·길이/FD/path 변경·파싱 오류/FD 종료·작은 본문 경계와 기존 AST 보존 범위.
- 실제 저장 입력의 읽기 전용 비교 PASS. 새 native IDS 호출0, 실제 인증0.

### Evidence

- [Manifest](artifact-manifest.json): 기존/신규 소스·실제 수신 원문과 선택 수치의 SHA.

### Issues

새 run47–60의 전체14 native 사례·READY/GO·자원 admission·운영 배포·실제 Wazuh 연동·E2E는 BLOCKED다. 기존 [SURI013](../EV-SURI-013/metadata.md)·[SURI014](../EV-SURI-014/metadata.md)·[SURI015](../EV-SURI-015/metadata.md)의 중단을 이 PASS로 바꾸지 않는다.

### Changes

미배포 private helper와 진단만 추가했다. 전체 규칙·기대값·기존2GiB/swap0/PSI·unit/CPU/출력 한도를 유지한다.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD 및 manifest 파일 핀.

### Gate

Gate: 전체 규칙14사례·SIEM/TUNE/E2E/Release. Result: BLOCKED. 정식9개 최소 PASS/5개 BLOCKED 원장은 유지한다.

### Next Phase

새 source/14개 계획·fresh namespace·전송/인수기·외부 SHA를 고정한 후, 같은 전체 규칙과 고정 PCAP을 실제 unit에서 다시 검사한다. 과거 서로 다른 실행의 성공을 합쳐14개 성공으로 만들지 않는다.
