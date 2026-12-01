# EV-SIEM-004 — native Wazuh GUI 진입 전 TLS와 정확한 조회 대상

Evidence ID: EV-SIEM-004  
Requirement: AGENTS.md14·17·18·28, 같은 실측 문서의 native Dashboard 화면 확인  
Design: ADR-013·기존 고정 VMware/Suricata/Snort/Wazuh  
Implementation Phase: Phase20 native GUI 검증 준비  
Test: dashboard-tls-01 / native-gui-targets-01  
Scenario: 기존 SYN1·정상 진단3·새 웹1 문서의 조회 대상 고정; 새 트래픽 없음  
Timestamp: TLS 2026-11-25T14:04:48.236828Z–14:04:48.273817Z; KST23:04:48  
Component: 실제10.77.10.10:443, IAB Wazuh 탭, 기존 Chrome Wazuh 로그인 화면  
Expected: CA·hostname·서버 leaf 일치 후 정확한5개 문서가 native GUI에서 확인됨  
Actual: 아래 TLS 한정 검증은 PASS. IAB은 ERR_CERT_AUTHORITY_INVALID, Chrome 세션은 로그인 요구. 5개 문서의 새 GUI 확인은 실행되지 않음  
Result: BLOCKED — native GUI 미검증  
PCAP/Rule/Incident/ATT&CK: 기존 문서의 좌표만 재사용; 새 탐지·판정·기법 인수 없음  
Git Commit: 새 commit 없음; main 기준3db8b8af434e824f664f72f4a31957a8afa9f00d

## 한정 TLS 관측

검증용 클라이언트는 기존 CA로 인증서 chain과 `10.77.10.10` hostname을 검증했고 실제 leaf DER가 보존된 Dashboard 인증서와 같았다. 검증 우회는 없었다. TLS1.3, 자격 증명 읽기/전송0, HTTP application bytes0, trust store·서비스 변경0이다. 이 결과는 **브라우저 CA 신뢰·로그인·GUI 문서 렌더링의 PASS가 아니다.**

| 대상 | SHA-256 |
|---|---|
| CA PEM 파일 | `67f651f33cdc46e013d372523bc8ca916c210e170e69f52c5eebdf66d2021b3f` |
| CA DER 인증서 | `dfa18a705f099ed7020fc38382e7fa1850230d193352cf291739578e3f884b8e` |
| Dashboard leaf DER | `76dbbbcacc7535d4f887c3b90778ae1ae1fed5485d2556ce14f97c240373bea3` |

Subject CN `soc-wazuh-dashboard`, Issuer CN `SOC-Lab Wazuh Root CA`, SAN IP10.77.10.10/DNS soc-wazuh-dashboard, 유효2026-11-24–2027-11-24. Indexer9200/Manager1515 인증서와 혼동하지 않는다.

## Phase Result

Phase: 기존5개 실측 문서 native GUI 확인  
Status: BLOCKED

### Completed

- 기존 source 핀에서 [정확한5개 조회 대상](targets.json)을 고정했다. API 결과나 자체 console을 native GUI 관측으로 대체하지 않는다.
- 실제 HTTPS peer의 CA/hostname/leaf 일치를 확인했다. 원 수집 receipt는 보호된 runtime에 보존했다.

### Runtime Values

IAB 실제 `연결이 비공개로 설정되어 있지 않습니다`/`net::ERR_CERT_AUTHORITY_INVALID`; 기존 Chrome Wazuh 탭은 로그인 화면이다. 자격 증명 입력·경고 통과·신뢰 저장소 변경을 하지 않았다.

### Tests

TLS 한정 PASS. Native GUI5건·표시 timezone·절대 시각·SID/rev·문서/Manager ID 대조는 NOT VERIFIED.

### Evidence

보호된 `dashboard-tls-01.private.json`, `native-gui-targets-01.private.json`과 [source/발행 manifest](artifact-manifest.json). 기존 [SIEM003](../EV-SIEM-003/metadata.md) 및 [E2E006](../EV-E2E-006/metadata.md)의 한정 인수는 유지한다.

### Issues

브라우저 보안 경고 처리와 로그인은 사용자 직접 조작이 필요하다. 전체 SIEM/E2E/Release, 과거 원문 UTF8 FAIL 및 원장9 PASS/5 BLOCKED를 유지한다.

### Changes

조회 준비·TLS 관측·별도 evidence만 추가했다. VM·설정·버전·정식 gate는 변경하지 않았다.

### Git

Branch: main. Commit: 없음. SHA: 위 기준 HEAD 및 manifest로 식별.

### Gate

Gate: 이번5개 문서의 native GUI 확인. Result: BLOCKED.

### Next Phase

사용자가 Lab 인증서와 로그인을 처리하고 제어를 반환하면5개 문서를 화면에서 대조한다. 새 실제 인증 실패 시험은 별도 안전 조건이 확인될 때까지 BLOCKED다.
