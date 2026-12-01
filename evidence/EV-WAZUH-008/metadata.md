# EV-WAZUH-008 — 인증 volume 후보의 첫 native 검사 실패 이력

Evidence ID: EV-WAZUH-008  
Requirement: AGENTS.md17·18·28, 합성 입력/실측 실행 구분과 증거 없는 PASS 금지  
Design: DESIGN-ISSUE-009, 기존 VMware·Wazuh4.14.7·고정 버전 유지  
Implementation Phase: 미배포 인증 규칙 후보 native 검사  
Test: 20261125-auth01 / 20261125-auth02 / 20261126-auth03  
Scenario: 실제 고정 엔진의 격리 실행, 입력은 전부 SYNTHETIC offline fixture  
Timestamp: 2026-11-25 늦은 밤–2026-11-26 새벽 KST; 원 영수증 UTC 시각은 [요약](native-outcomes.json) 참조  
Component: 고정 Manager image의 별도 network-none·private PID namespace clone  
Expected: 정확한 후보·설정·입력, native Phase2/3 분류·경계·필수 의존성·정리·운영 보존  
Actual: auth01 시작 전 BLOCKED, auth02 원구성 지원 파일 누락 BLOCKED, auth03 원/파생 구성 검사0·11사례 중 worker7 PASS/4 FAIL. 실제 WDB 누락과 판정기 경계 오류 확인  
Result: FAIL — auth03 전체 실행. 이전 BLOCKED와 부분 관측을 그대로 보존  
PCAP: 사용하지 않음. 실제 네트워크 트래픽·로그인 시도0  
Rule: 후보 Wazuh100103 exact9020001/9020010; 후보100110/100111 비활성  
Incident / ATT&CK: 해당 없음. vendor 태그를 비인가 사용이나 행동 매핑으로 인수하지 않음  
Git Commit: 없음, main 기준3db8b8af434e824f664f72f4a31957a8afa9f00d

## 실패 원인과 범위

| 실행 | 실제 관측 | 판정 |
|---|---|---|
| auth01 | Docker가 capability를 `CAP_CHOWN`처럼 표시하나 검사기는 `CHOWN`만 받아 시작 전에 중단. 실제 승인8개와 같고 추가 권한0 | BLOCKED, native worker 미실행 |
| auth02 | 두 binary의 실제4.14.7을 확인. 원 ossec.conf 문맥의 `analysisd -t`가 `etc/shared/ar.conf` 누락으로 exit1. 이후 파생 구성/사례 미실행 | BLOCKED |
| auth03 | 원 ossec.conf+후보+선택 nonsecret 지원 파일 문맥과 파생 ruleset/rule_test 문맥의 `-t` 모두0. 11사례·20개 합성 입력을 실제 modern logtest로 처리 | FAIL, worker7 PASS/4 FAIL을 전체 인수로 확대하지 않음 |

auth03의 실패4개는 SYN/POST 다음 host 이벤트 순서다. 실제 volume Phase3에는100103·level8·중립 설명·MITRE 필드 없음이 관측됐다. 그 다음 host의 `MITRE ID not found` 경고가 다음 Phase1 **앞**에 출력되는데, 검증기가 이를 이전 Phase3에 붙여 volume MITRE로 오인했다. [실제 합성 순서의 native stderr](boundary-example.synthetic-native.txt)는 원 bytes를 보존한다. 해당 경고는 현재 engine의 출력이며 실제 인증 로그가 아니다.

동시에 analysisd의 실제 daemon 출력에는 `queue/db/wdb` 연결 실패와 MITRE matrix 로드 오류가 있다. 따라서 파서만 고쳐 전체 native 인수로 바꿀 수 없다. 고정 이미지 내부의 Wazuh DB 의존성·행렬 가용성을 검증한 별도 실행이 필요하다. WDB가 없는 문맥의 vendor MITRE 부재를 후보의 분류 정확성으로 대체하지 않는다. **이 폴더의 FAIL은 후속 결과로 덮어쓰지 않는다.**

## Phase Result

Phase: 첫 인증 후보 native 검사  
Status: FAIL

### Completed

- 현재 Manager의 private ETC 복구 사본을 확보하고, client.keys·개인키·API 설정을 제외한 별도 입력만 clone에 연결했다. ar.conf 추가 후26항목이며 원본 payload·uid/gid/mode를 대조했다.
- 실제 고정 image·network none·private IPC/cgroup·비 host PID·추가 포트0·RO bind4개·운영 volume0·32MiB ETC tmpfs를 확인했다. RAM768MiB/동일 memory-swap·CPU1·PID128·승인 capability8개만+drop ALL·no-new-privileges·restart no 설정을 실제 inspect했다.
- 세 실행 모두 정확히 소유한 clone만 제거하고 부재를 확인했다. create/start를 불확실성만으로 재전송하지 않았다.

### Runtime Values

Wazuh image `sha256:8665c9807a5765253c79e4b072a1b7462c997bd69be949118a8d82ce44dd33e9`. 실제 analysisd/modern logtest의4.14.7 출력은 auth02/03에 있다. 원래 ossec.conf는3개 block이고 분석 전용 구성은 ruleset/rule_test만 보존한다. 첫 `-t`도 전체 Manager 복원·운영 권한 재현을 의미하지 않는다.

Manager 핵심4개 daemon의 PID/시작 tick·PID1·boot/namespace·선택 설정6개·설치 파일 hash는 전후 같았다. 커널 `/proc/PID/exe` 링크의 errno13은 NOT VERIFIED로 유지하며 argv0·설치 hash로 대신 확정하지 않는다.

### Tests

실제 native 결과는 위3개 실행 그대로다. 선행 worker/driver의 모의 회귀와 Windows ACL 검사는 실제 엔진 시험을 대신하지 않는다. auth03의 자체7 PASS도 DB 의존성·전체 native 인수 PASS가 아니다.

### Evidence

[요약](native-outcomes.json), [시험 후보 XML](candidate-under-test.xml), 실제 합성 native stderr, [발행 manifest](artifact-manifest.json). 원 영수증·complete stdout/stderr·source/observer·snapshot은 보호된 runtime에 SHA로 연결한다. Manager config·key·DB 원문은 공개하지 않는다.

### Issues

Phase 경계와 경고의 분리, 고정 이미지 내 최소 WDB 의존성·읽기 전용 MITRE 준비 검사, timestamp 접두를 포함한 native ERROR 차단과 정리가 후속이다. 운영 배포·실제 인증·native GUI·전체 SIEM/TUNE/E2E/Release는 BLOCKED다.

### Changes

미배포 후보·격리 검증기·별도 private 입력과 증거만 준비했다. 운영 서비스·VM·네트워크·방화벽·권한·고정 버전을 변경하지 않았다. ACL 검사는 해당 새 private 증거 디렉터리에만 적용했다.

### Git

Branch: main. Commit: 없음. SHA: 위 기준 HEAD 및 manifest의 발행 시점 source pins.

### Gate

Gate: 이번 후보의 첫 native 검사. Result: FAIL. 전체 gate 원장은9 PASS/5 BLOCKED 및 기존 SHA를 유지한다.

### Next Phase

기존 실패를 보존한 새 worker/driver로 필요한 두 결함만 보완하고 별도 실행한다. 실제 로그인 실패나 production DB 복사로 검증 환경을 대신하지 않는다.
