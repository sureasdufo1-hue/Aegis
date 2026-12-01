# EV-WAZUH-009 — 인증 volume 후보의 격리 native 재검증

Evidence ID: EV-WAZUH-009  
Requirement: AGENTS.md17·18·28, 인증 결과/트래픽 빈도 구분·잘못된 확정 방지  
Design: DESIGN-ISSUE-009, VMware·고정 Wazuh4.14.7 유지  
Implementation Phase: 미배포 Wazuh 후보의 격리 엔진 검사  
Test: 20261126-auth04  
Scenario: **11개 시나리오·20개 SYNTHETIC 입력의 offline replay**. 엔진 실행 자체는 실제 측정  
Timestamp: 2026-11-26 00:28:52.717780–00:29:15.746401 KST; worker00:28:57.824283–00:29:13.398838  
Component: 별도 network-none clone의 고정 analysisd·modern logtest·내부 Wazuh DB  
Expected: 구성·버전·필수 의존성·정확한 이벤트 경계, volume의 인증/침해 승격 없음, 원 host 결과 보존과 소유 작업 정리  
Actual: 세 native binary4.14.7·원/파생 문맥 구성 검사0·11사례20입력·읽기 전용 DB 조회12회·전후 보호/정리 확인  
Result: PASS — 위 **격리 native/합성 replay** 범위만  
PCAP: 없음. Suricata 규칙의 packet/request threshold 검증이 아님  
Rule: 후보100103→정확9020001/9020010, 후보100110/100111 비활성  
Incident / ATT&CK: 실제 인증·침해 판정·공식19.2 행동 매핑 인수 없음  
Git Commit: 없음, main 기준3db8b8af434e824f664f72f4a31957a8afa9f00d

## 관측 결과

| 입력 분류 | 실제 처리 | 관측 Rule | 해석 범위 |
|---|---:|---|---|
| 알려진 SYN/POST volume EVE fixture | 7 | 100103/level8 | 중립 volume 설명, MITRE·인증 outcome 없음 |
| 제외 대상 SID9020999 fixture | 1 | 100100 | exact selector가100103으로 확대되지 않음 |
| host 실패 syslog fixture | 6 | 5760 | native authentication_failed 그룹 보존 |
| host 성공 syslog fixture | 6 | 5715 | native authentication_success 그룹 보존 |

모든 순서에서100110/100111은 발생하지 않았다. host의 vendor MITRE metadata는 이번에는 실제 Phase3에 남았고, 이를 탈취나 비인가 사용으로 판정하지 않았다. volume 다음 host 이벤트의 경고를 이전 Phase3로 잘못 읽던 경계를 수정했다. 실제 출력의 Phase1→2→3→Alert 종료 marker·입력 문장/좌표·원문 길이/SHA를 대조했다.

원 ossec.conf의3개 block과 후보/선택한 nonsecret 지원 파일 문맥에서 `analysisd -t`, 이어 ruleset/rule_test만 남긴 분석 문맥에서 `-t`를 실행했다. 두 exit0은 **전체 Manager 복구·운영 권한 재현**을 증명하지 않는다. 기능 시험은 후자의 격리 문맥이며 각 사례는 새 analysisd와 modern CLI/token을 사용한다. WDB 하나를 공유하므로 DB 전체 상태가 사례마다 새롭다는 주장은 하지 않는다.

## DB 의존성과 종료

기존 고정 이미지 안의 MITRE SQLite 파일14,725,120B/SHA `fdfb84507361873c11494a5139896670c30cf4c52ae6cf52cea660d38fd98213`을 관측했다. production DB를 복사·탑재하지 않았다. foreground WDB의 정확한 PID·실행 파일·소켓 FD·peer PID를 결속한 뒤 고정 SELECT로5개 외부 technique ID를 조회했다. 시작1회+각 사례 전11회, 총12개의 실제 length-prefixed 응답이 정확했다.

이는 **고정 이미지 catalog 조회 가용성**이다. 해당 catalog가 프로젝트 ATT&CK19.2와 같다고 가정하거나 버전을 바꾸지 않았으며, vendor tag를 실제 행위 매핑으로 승격하지 않는다.

analysisd11개는 소유 PID의 live/identity 확인과 실제 SIGTERM dispatch 후 exit1로 종료했고 WDB는 exit0이었다. 사전 live·정확한 대상/PID/PGID·요청 신호·reap·출력·오류 부재가 모두 있는 종료1만 허용했다. 자발적 실패1을 전역 성공으로 허용하지 않는다. 소유 소켓/프로세스 정리, 마지막 DB 정리, clone 제거·부재까지 확인했다.

## Phase Result

Phase: 인증 volume 후보 격리 재검증  
Status: PASS — 명시 범위만

### Completed

- 실제 세 binary의4.14.7을 확인하고 구성 검사·DB 가용성 후에만 사례를 실행했다.
- 11개 사례의20개 입력을 모두 대조했다. native 경고/오류·잘못된 단계 경계·잘못된 소유권·부분 출력으로 PASS를 만들지 않았다.
- 실제 inspect에서 network none·private IPC/cgroup·비 host PID·RAM768MiB/동일 memory-swap·CPU1·PID128·승인 capability8개+drop ALL·no-new-privileges·4RO bind·운영 volume0·포트0·ETC32MiB tmpfs를 확인했다.

### Runtime Values

고정 image `sha256:8665c9807a5765253c79e4b072a1b7462c997bd69be949118a8d82ce44dd33e9`. 정확한 소유 clone `449f018a0bebdfd4c0d6595f13f664492b1d18a70d312a05b8e7d34d1e6c4c41`은 제거 뒤 부재였다. 운영 Manager의 container·핵심4개 daemon PID/시작 tick·선택 설정6개·설치 파일5개의 전후 identity가 같았다. 거부된 커널 exe 링크는 NOT VERIFIED로 유지한다.

### Tests

이번 실제 native PASS와 worker106/driver79 모의 회귀는 별개다. 중복된 모의 시험을 전체 프로젝트 coverage로 합산하지 않는다. 기존 [WAZUH008](../EV-WAZUH-008/metadata.md)의 auth01/02 BLOCKED와 auth03 FAIL은 보존한다.

### Evidence

[실측 요약](native-outcomes.json), [실제 합성 순서 출력](syn-success.synthetic-native.txt), [DB 원응답 예시](mitre-readiness.json), [발행 manifest](artifact-manifest.json). 전체 원문·관측기·소스·독립 검토는 보호된 runtime에 해시로 연결한다. config/key/DB 원문은 공개하지 않는다.

### Issues

운영 배포·실제 실패 로그인·Victim Agent 연동·동일 사용자/대상 attribution·900초/네 키/Redis·Suricata 조건/PCAP·공식 ATT&CK 행동 매핑·native GUI는 미인수다. 전체 SIEM/ANALYSIS/TUNE/E2E/Release와 과거 UTF8 FAIL을 이 PASS로 승격하지 않는다.

### Changes

격리 검사와 source/후보/문서만 준비했다. 운영 서비스 재시작·rules bind 수정·VM·주소·방화벽·신뢰 저장소·고정 버전 변경 없음.

### Git

Branch: main. Commit: 없음. SHA: 위 기준 HEAD 및 manifest의 source pins.

### Gate

Gate: auth04의 격리 native 재검증. Result: PASS. 정식 원장은9 PASS/5 BLOCKED 및 원 SHA 그대로다.

### Next Phase

Suricata 후보의 고정 native 구성/합성 PCAP 대조를 준비하고, 사용자 제어 중인 Wazuh 인증서/로그인이 끝난 뒤 고정5문서의 native GUI를 확인한다. 그 후 최신 복구·설정·전후 대조를 갖춘 제한 배포를 진행한다.
