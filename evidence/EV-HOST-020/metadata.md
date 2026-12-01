# EV-HOST-020 — 웹·SSH 후속 사례 전 읽기 전용 관측

Evidence ID: EV-HOST-020
Requirement: AGENTS9·16·17·18·28; 실행 전 source·자원·서비스·인증 설정을 실측과 구분.
Design: ADR-013·ADR-014, 기존 VMware passive sensor·Suricata8.0.6·Wazuh4.14.7 유지. 새 서비스/계정·zone·버전 변경 없음.
Implementation Phase: 새 SI-01/SI-02의 준비, 기존 gate 승격 없음.
Test: Root의 S/V readonly supplementR02, native Manager metadata 수집, exact owned management tunnel02 시작/종료.
Scenario: 설정·서비스의 읽기 전용 관측과 native SSHD test-mode. 실제 HTTP·SSH 인증·공격·등록을 수행하지 않음.
Timestamp: Manager 2026-11-24T16:42:13.133054+00:00; Sensor 2026-11-24T16:48:16.267569+00:00; Victim 2026-11-24T16:48:35.572036+00:00; tunnel 시작 2026-11-24T16:47:14.8434412+00:00, 종료 2026-11-24T16:49:18.3480555+00:00. Publication 2026-11-24T16:58:58.751199+00:00. 같은 시각 관측으로 합치지 않음.
Component: 기존 Sensor·Victim, canonical Manager, Windows의 exact owned SSH process32236/session12738.
Expected: 원래 helper/transport 상태·sourcepin·현재 process identity 일치, 선택 메타데이터·한정된 native검증, 종료 후 owned process/listener 부재.
Actual: 세 collection PASS, S/V native identity 전후 동일, Manager ID/image/StartedAt/bindings 동일, SSHD-V와 두 명시 context-T0, ownedPID32236와 loopback3개 종료 확인.
Result: PASS — 명시된 읽기 전용 collection·native 설정 관측 및 owned transport 정리 범위만.
PCAP / Rule / Incident / ATT&CK: 새 사례·PCAP·탐지·침해·ATT&CK 인수 없음. Manager source에 저장된 MITRE metadata를 실제 행위 판정으로 사용하지 않음.
Git Commit: 새 commit을 생성하거나 주장하지 않음.

## Phase Result

Phase: 웹·SSH 실행 전 읽기 전용 준비 관측

Status: PASS

### Completed

[Sensor helper](sensor-helper-exact.json), [Victim helper](victim-helper-exact.json), [Manager helper](manager-helper-exact.json)는 원본 stdout UTF-8 bytes 그대로다. host transport outer를 helper라고 부르거나 다시 직렬화하지 않았다. source-index는 각각 원래 outer/envelope와 collector·transport·명령·합성 검사 원본의 전체 SHA를 구분한다.

센서 usable MemTotal은4,055,896,064B, 두 순간 최소 MemAvailable2,358,931,456B, swap0이다. 당시 SuricataPID1312의 RSS546,648,064B/PSS540,642,304B, cgroup memory591,368,192B·limit max였다. 이 값은 full53k candidate-T의 peak나 동시 실행 안전 보장이 아니다. `unattended-upgr`는 active 관측이지만 실제 package writer인지 idle shutdown waiter인지 미확인이다. 네 선택 lock의 미관측은 두 순간 범위뿐이다.

Victim의 기존 module은 http.server/80이며 CGI0·unit enabled/active·nativePID947 연속을 관측했다. 실제 HEAD 응답과 cwd/document root 안전은 NOT VERIFIED다. 같은 현재 SSHD binary와 두 pinned source로 native-V와 두 명시 principal/address context-T가 exit0이었다. passwordauthentication=yes/usepam=yes/maxauthtries6/maxstartups10:30:100/useDNS=no를 선택했으며 실제 인증 결과를 뜻하지 않는다. native 내부 key/NSS/diagnostic IO는 syscall 추적하지 않았다.

PAM include graph5개 source와 알려진 ban service·tally path의 부재를 관측했다. native faillock/pam_tally2는 실행0이다. absence로 custom/NSS/잠금 안전을 증명하지 않는다. Manager는 현재 rule/decoder source metadata와 log_alert_level3만 관측했으며 live match·수집·새 문서·권한 효과는 NOT VERIFIED다.

[실제 tunnel 시작](parent-tunnel-start-02.json)과 [정리](parent-tunnel-cleanup-02.json)는 **32236/session12738**의 loopback22122/22125/22126 세 개에 한정한다. 과거35576·24572의 증거를 섞지 않았다. production network configuration 변경0과 임시 관리 socket 생성/정리를 구분한다. 관리 SSH·sudo·validator 진단 로그/atime 부작용 가능성은 남는다.

### Tests / Issues

R01의 native tally 조회가 순수 읽기가 아닐 수 있는 코드 경로를 찾아 원문을 보존하고 R02에서 제거했다. 이는 source 검토 결과이며 실제 tally 변경을 관측했다는 뜻이 아니다. 별도25개 SYNTHETIC 계약 검사는 [준비 제한](readiness-constraints.json)에 구분했다. 실제 R02 collection과 혼합하지 않는다.

one_failure_safe, full native-T peak, static document-root/HTTP response, all-NSS/custom ban, 새 SID 배포·PCAP/Snort·EVE/Wazuh·browser·등록·전체 E2E는 NOT VERIFIED/BLOCKED다. 제안한1.5GiB child cap·순차 유지보수·원복 조건은 아직 실행하지 않은 검토안이다. [관측 요약](collection-summary.json)과 [Source index](source-index.json)를 함께 확인한다.

### Changes / Evidence / Git

새 선택 공개 증거만 작성했다. 기존 봉인 폴더·README·계획·gate registry는 수정하지 않았다. 원본은 private runtime에 보존했다. child 검사는 실제 Wazuh8값·인코딩 변형/privatekey/JWT0건이며 Lab 값을 포함한 부모9값 최종 검토는 별도다. 신규 commit 없음.

### Gate / Next Phase

Gate: 한정된 readonly collection과 owned transport 정리. Result: PASS. global/newcase gates: BLOCKED. 기존9Core나 Phase20·Final Release를 이 증거로 승격하지 않는다.

원복/같은boot controller 정합·자원 bound·native whole-candidate validation을 먼저 검토하고, root의 별도 실행 GO와 미완료 UI 인수 후 여섯 사례를 진행한다. frozen reboot helper를 sameboot restart에 사용하지 않는다.
