# Core 기능 전달 결과와 현재 잔여 작업

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**.

**후속 같은 PCAP·원문 대조:** [E2E008](../../evidence/EV-E2E-008/metadata.md)·[실행 기록](CURRENT_CASE_SNORT_MANAGER_EXECUTION_2026-11-26.md)에서 E2E007의 두 실측 PCAP을 canonical Snort로 전체 readback해 정상0/SQL1·기타0을 확인하고 새 경보1건의 native Manager full_log와 EVE본문을 exact UTF8로 대조했다. 이전 FAIL·원장9/5·전체 원문 저장/Release BLOCKED는 유지한다. 아래 미인수 서술은 해당 실행 시점의 이력이다.

**후속 current→조사 인수:** [E2E007](../../evidence/EV-E2E-007/metadata.md)·[실행 기록](CURRENT_READER_AND_CASE_EXECUTION_2026-11-26.md)에서 오늘 reader 검토와 새 exact1건의 current→같은14단계 보존 조사·보고서·TTL 만료 분리를 PASS로 닫았다. 현재/전체 사건 집계·Manager 원문/새 Snort/저장·전체 gate는 별도 미인수다.

**후속 native GUI 인수:** [SIEM005](../../evidence/EV-SIEM-005/metadata.md)·[실행 기록](NATIVE_WAZUH_GUI_EXECUTION_2026-11-26.md)에서 기존 정확한5문서의 native Wazuh 표시를 PASS로 닫았다. 아래 기존 로컬 기능 시험과 별도 실제 UI 관측이며 전체 SIEM/E2E·원장9/5는 승격하지 않는다.

후속 기능은 [보안 인텔리전스·AI for Security 전달 계획](SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26.md)을 따른다. 기존 실측 인텔리전스 카드·검토·환류와 오늘 current 연결의 인수 범위는 위 최신 기록에 연결했다. 아래 최초 Core 기능·시험 수치는 해당 실행 시점의 이력이다.

이 문서를 현재 Core 작업의 완료·잔여 진입점으로 사용한다. 이전 실행 기록은 각 시점의 이력이다. 사용자의 방향 전환에 따라 신규 검증 실행기·검증 체계 확장을 멈추고 기존 사례·보고서·API·화면을 연결했다. `suricatasc` 차단은 해당 실행 파일의 root 실행과 이를 사용하는 서비스 전환에 적용한다. 승인 VMware 구조·고정 버전과 실측 증거 기준은 유지한다.

## 이번에 닫은 항목

| 항목 | 구현 결과 | 확인한 범위 |
|---|---|---|
| 사례의 패킷 근거 연결 | 기존 SourceAdmission 결과의 첨부 프레임 hash/크기/flags/payload, PCAP record 수·일치 ordinal·시각을 같은 사례 API·Markdown·화면에 연결 | **PASS** — 보존 실측 웹 사례의 실제 로컬 HTTP와 headless 브라우저 카드 |
| 조사 보고서 내보내기 | JSON에 있던 원천 ATT&CK 라벨, 증거→경보 ID, 분석가·판정 근거·근거 ID를 Markdown/HTML·print에도 보존 | **PASS** — 로컬 회귀와 실제 보존 EVE1건의 세 출력. 원천/분석가의 독립 검증은 여전히 NOT VERIFIED |
| 가공 보고서·감사·AI 점수 제거 | executive는 검토된 보존 사례 집계, incident는 명시 case ID의 같은 보고서를 사용한다. 고정 방어율/차단/침해 주장과 자동 감사 seed·가공 AI 점수/확률/차단 권고를 제거 | **PASS** — 실제 보존 사례 HTTP와 해당 로컬 회귀. daily·audit의 미확인 관측 범위는503으로 반환 |
| native Wazuh GUI | 정확한 SYN1·진단3·웹1의 Table/JSON을 기존 문서/원문과 대조 | **PASS** — SIEM005의 보존5문서 표시만. 현재 수집·전체 SIEM 인수와 구분 |
| 현재 경보→같은 조사 | 오늘 CORE23 reader·새 exact source1건·명시 보존 case/보고서·현재 만료 분리 | **PASS** — E2E007의 한 흐름만, 전체/자동 조사 기능을 뜻하지 않음 |

실제 화면은 [패킷 카드](../../evidence/EV-UI-005/packet-evidence.png), 범위·원문 핀·시험은 [EV-UI-005](../../evidence/EV-UI-005/metadata.md)를 따른다. 이번 산출물은 소스 반영과 로컬 실행 검증이다. 기존 상시 앱 프로세스·운영 IDS/SIEM 서비스 배포나 새 탐지 시험을 수행했다고 주장하지 않는다.

### 실제로 확인한 값

- `web-sql-20261125`의 EVE 첨부는 **ACK66B / TCP flags0x10 / payload0B**다. Sensor10records의8번, Victim ingress5records의4번과 일치한다. 이 프레임을 전체 HTTP 요청이나 Snort 경보 패킷과 동일시하지 않는다.
- 로컬 API는 보존 사례4개·선택 경보6개만 집계한다. 현재 관측창 전체 수치가 아니다. 같은 사례의 incident report와 case detail이 같은 packet context·증거·Markdown을 반환했다.
- 실제 보존 EVE는 LF 포함1,300B/SHA `b92b2d069556b618ebb01c5baee57bbc0d7ccec3789b93383aed894b5a0fa804`다. 일반 보고서 builder는 이 입력도 자체 상위 출처 인증 없이 UNKNOWN/NOT VERIFIED로 유지했고, 제공한 분석가·증거 결속만 보존했다.
- 브라우저에서 카드 값과 보고서 다운로드 완료 이벤트를 확인했다. 다운로드 파일 전체 바이트를 별도 대조한 것은 아니다. 현재 Wazuh 읽기 미연결은 미확인으로 표시했다. native Wazuh Dashboard 화면 인수와 별개다.

## 검증 결과

구현 묶음 뒤 관련204개 로컬 회귀를 실행했다. 후속 AI 점수 제거와 import 정리까지 반영한 해당 경로17개도 통과했다. 두 수는 겹치는 시험을 포함하므로 합산하지 않는다. 기존 Starlette/httpx deprecation 경고1개를 보존했고 패키지를 업그레이드하지 않았다.

실제 보존 입력을 읽은 HTTP7요청과 별도 보고서 출력, 설치된 CLI를 사용한 headless 브라우저 확인을 수행했다. 이 입력은 합성 fixture와 구분한다. 새로운 패킷 송출·VM/SSH·native IDS·Wazuh 저장/조회·모델 호출은0이다. 원문/payload/자격정보는 새 공개 응답에 추가하지 않았다.

신규 파일·감사 모듈·변경 시험의 Ruff는 통과했고, app.py의 기존11개 진단은 이번 수정 전과 같은 code/message였다. 다른 보고서 계층의 기존 lint도 이번 변경으로 늘리지 않았다. 전체 저장소 lint 통과로 표시하지 않는다.

검증 중 발견한 UTF-8 감사 파일 오류의500 응답을 내용 없는503으로 수정하고 회귀를 추가했다. 보존 입력 보고서의 첫 텍스트 assertion은 Markdown escaping을 고려하지 않아 중단됐으며, 안전한 escaping을 유지한 올바른 출력 대조로 바로잡았다. 종료 확인도 Windows 연결 시간초과만으로 판단하지 않고, 정확한 두 미리보기 포트의 OS LISTEN 조회0건으로 확인했다. 부분 화면 캡처는 확보했으나 마지막 전체 snapshot 시도는 브라우저 유휴 종료 후라 미실행 상태로 보존했다.

## 남은 항목과 차단 범위

| 항목 | 상태 | 다음 실제 산출물 |
|---|---|---|
| suricatasc 소유권·서비스 전환 | BLOCKED | [HOST032](../../evidence/EV-HOST-032/metadata.md)의 원본/소유권 문제 해결과 제한된 서비스 변경. 독립 Core 구현의 공통 선행조건으로 사용하지 않음 |
| 인증 규칙의 운영 반영 | BLOCKED | 서비스 전환 조건 충족 후 적용·복구·새 원 EVE와 같은 Wazuh 이벤트 실증 |
| 전체 원문 저장 | BLOCKED | ADR018의 저장소 선택과 별도 실제 저장·재조회. 이번에 ES/Trial/writer를 활성화하지 않음 |
| 전체 조사·튜닝·E2E·Release | BLOCKED | 사례별 정상/시험 기대값·실제 재시험·최종 인수. 이번 UI/API PASS로 승격하지 않음 |

현재 reader의 명시 범위·만료와 새 경보1건의 조사 연결은 E2E007, 같은 PCAP의 Snort·Manager 원문 대조는 E2E008에서 각각 한정 인수했다. 전체 원문 저장은 별도 결정·실제 저장/재조회 인수가 필요하다. 이미 확인한 같은 자료를 이유 없이 반복 검사하거나 배포 지원 도구를 다시 확장하지 않는다. 정식 원장9개 최소 PASS/5개 BLOCKED는 그대로다.

Git: main, 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 이번 stage/commit/push 없음. 기존 dirty worktree와 sealed 증거를 보존했다.
