# EV-REPO-011 — Core gate 최소조건 원장 근거 감사

Evidence ID: EV-REPO-011  
Requirement: AGENTS.md7–9·14·17–18·28–30. 실제 근거·선행조건·범위·역사 완료 주장 정합화  
Design: ADR-013 VMware passive profile 6필드; ADR-014 출구 모드와 기존 고정 버전 유지  
Implementation Phase: 정식 원장 등록 전 로컬 evidence review. 새 배치·트래픽·모델 인수 아님  
Test: 기존 실제46artifact SHA/비어있지 않음·6PCAP 구조; 별도 원본32record checksum/EOF/방향·4선택EVE/Snort join; explicit private candidate의 offline9PASS/5BLOCKED  
Scenario: 이미 수집한 SYN2/SYN3/ICMP3와 기존 Host/FW/Suri/Wazuh readiness의 각 한정 최소조건 연결  
Timestamp: 원래 source의 각 observed_at/epoch 유지. 로컬 선택 발행 UTC 2026-11-24T16:46:52.083662+00:00  
Component: private 후보·offline evaluator·수동 의미 검토·5개 ignored source의 선별 증거·역사 문서 주석  
Expected: 충분한 actual 최소조건만9개 후보 PASS, 나머지5개/전체BLOCKED; private wrapper와 선별 JSON의 SHA를 혼동하지 않음  
Actual: 아래 경로/해시/원래시각/명령과 scope를 공개했다. Root의 마지막 의미 심사와 canonical 쓰기는 아직 별도  
Result: **PASS — 이 로컬 감사·선택 원문 보존 범위. 전체 Release BLOCKED**  
PCAP: 원본은 변경 없이 [EV-PCAP-004](../EV-PCAP-004/metadata.md)6개2990B/32records 참조  
Rule: 선택9000005rev1/9000020rev2; Snort9100023rev1/9100001rev2. 전체catalogue 검증 아님  
Incident: authorized BENIGN bounded validation, 새 incident 미배정  
ATT&CK: SYN의 관측 기반 T1046·진단의 실제 매핑 부재는 기존 해당 증거를 따름. 이 감사 자체에 mapping을 만들지 않음  
Git Commit: main 기존HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. 새 stage/commit/push 없음

## Phase Result

Phase: Core 최소조건9개·후속미인수5개 private 후보의 증거 공개와 역사 주장 정정

Status: PASS — 로컬 근거 감사/선별 발행. 공식14gate/Release는 BLOCKED.

### Completed

[원래 후보](candidate-declaration.json)는 actual timezone 시각·기실행 대표명령·expected/actual·범위·한계를 가진 snapshot이다. **이 파일은 canonical 원장이 아니며 일부 원래 path는 ignored runtime이다.** [원래 offline 평가](candidate-offline-evaluation.json)는 선언·SHA·PCAP구조·의존성만 검사했다. [별도 원본 byte 대조](packet-source-semantic-review.json)는32record의 IP/TCP/ICMP checksum/EOF/wholeframe과4선택packet/EVE/nativeSnort join을 확인했다. 자동 verifier가 traffic 의미나 GUI·전체프로젝트를 인증한 것이 아니다.

### Runtime Values

새 guest/network/service/policy/native/model 호출0. 값은 기존 실제 source의 관측 시점만 뜻한다. 현재 Sensor의 exact source 관측은16:15:25UTC, 같은 boot/PID1312/start1872/config5cad…/managedd2b5…/recon5e249…·ens38/NO L3·ruleset52593/failed0다. 옛 native-T의 검사대상과 현재 bytes·live event를 연결하며 새-T/모든SID 탐지를 주장하지 않는다.

### Tests / Evidence

- [ignored5개 목록](ignored-reference-inventory.json), [Root용 path·SHA remap](artifact-path-remap.json), [source index](source-index.json), [manifest](artifact-manifest.json).
- [Sensor exact helper stdout](sensor-preflight-exact.json)14240B는 실제 outer stdout·parsed alias와 byte/JSON 일치한다.
- [Suricata plan exact helper stdout](suricata-plan-exact.json)5064B는 전체 plan source SHA·frozen_files·candidate/binary와 기실행 command를 보존한다. outer wrapper와 다른 파일이다.
- [Suricata actual native-T 선택](suricata-apply-selected.json)은 candidate/live 두 command의 argv·exit·전체 capturedstdout/stderr·원래 epochs와 config/rule/ready 상태를 보존한다. 두 stdout도 [candidate](suricata-native-T-1.stdout.txt)·[live](suricata-native-T-2.stdout.txt)로 그대로 복사했다. stdout은 원래 helper가 capture한 bytes이며 native 실행을 새로 하지 않았다.
- [역사 nft syntax 선택](firewall-native-syntax-selected.json)은 실제 native command/exit/완전한 빈 stdout·stderr와 source hash·원래 시각/phase만 제공한다. 역사 armed/apply 상태를 현재 gen11/finalized/unarmed와 혼동하지 않는다.
- [실제 Wazuh TLS/API 선택](wazuh-authenticated-api-selected.json)은 nondefault/fullTLS 판정·3개 API명령metadata·HTTP200/peer hash/시간을 선택한다. duplicate full_log는 [기존4문서](../EV-SIEM-003/selected-documents.json)에 있으며 raw HTTP 전체응답이나 AI 최소권한 계정 검증은 아니다.

선별 JSON은 명시한 실제 필드의 projection이며 전체 wrapper byte hash는 source reference다. 새 선별 파일은 **새SHA**를 사용한다. collector source코드 자체는 code reference일 뿐 command_output이나 runtime 탐지 결과가 아니다. 원래 46개 수를 유지하려고 raw375/380KB wrapper를 공개하지 않았다.

### Issues

9PASS는 기존 운영 프로파일·세 선택사례의 **최소조건 후보**다. FR-NET100%/≤1ms, 전체IDS/catalogue, 새4문서browser, 추가web/auth조사·commit·전체E2E/portfolio·liveAI는 미인수다. SIEM/ANALYSIS/TUNE/E2E/PORTFOLIO5개는 계속BLOCKED다. 기존 단일 조사와 FP3→0/info3→3/SYN1→1 runtime 성공은 그 범위대로 보존한다.

Root가 projection의 충분성을 최종 심사한 뒤 canonical에 remap을 적용하고 다시 평가해야 한다. 이 발행은 그 쓰기를 실행하지 않았다. 비밀정보는 자식의8개 실제 private값/인코딩·privatekey/JWT검사와 Root의 마지막9값 전체범위를 구분한다.

### Changes

EV-REPO-011 새 선택 증거, 새 [gate 상태 draft](../../docs/05-testing/MASTER_GATE_STATUS_2026-11-25.md), [legacy 정정 기록](legacy-claim-correction.json). EV-PORTFOLIO-001은 기존manifest부재 확인·privatepreimage/SHA 보존 후 상단BLOCKED주석만 추가하고 역사 suffixbytes를 유지했다. 기존 sealed 증거·README/실행계획·서비스·설정은 변경하지 않았다.

### Git / Gate / Next Phase

Branch main; 새 stage/commit/push 없음. 전체Release BLOCKED. Root의 마지막 의미·canonical·9값secret 검토 후 새4UI와 web/auth의 안전조건·원복·native검사 준비를 진행한다. 이 문서 작성 PASS를 실제14gate 전역PASS로 사용하지 않는다.
