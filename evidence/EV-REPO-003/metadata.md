# EV-REPO-003 — P0 PCAP·룰·Hyper-V 판정 신뢰성 수정

Evidence ID: EV-REPO-003  
Requirement: AGENTS.md 7/8/9/12/13/17/18/27/28, 합성·실측 분리와 잘못된 PASS·PCAP 무결성 우선 수정  
Design: 승인 Hyper-V 4VM·3망·passive 센서·고정 버전 유지  
Implementation Phase: P0 소스 검증 신뢰성 보완  
Test: PCAP/카빙/릴리스/SID 회귀134개 + 준비점검 mock28개 + 토폴로지 mock42개  
Scenario: 손상·빈 캡처/합성 출처 충돌·SID 중복·잘못된 호스트 구성/조회 오류의 오판 방지  
Timestamp: 2026-11-23 Asia/Seoul, 실행별 시각·원문 SHA-256은 [검증 원장](validation-results.json) 참조  
Component: Python PCAP/게이트/룰 검증기, read-only Hyper-V PowerShell 점검기  
Expected: 관측 오류·미지원·미검증과 실제 불일치를 구분하고 근거 없는 PASS 차단  
Actual: 수정 전 PCAP 회귀16실패/4성공으로 오류 재현, 수정 후 관련204시험 통과  
Result: PASS — 코드 회귀 범위. 실제 SOC runtime은 BLOCKED  
PCAP: 오프라인 합성 바이트 fixture만 사용, 실측 캡처 없음  
Rule: 정규 Suricata24 / Snort10 / Wazuh7 정적 정책 검사, 실제 엔진 실행 아님  
Incident / ATT&CK: 해당 없음  
Git Commit: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## 수정한 동작

- 최종 게이트는 파일 magic 대신 classic Ethernet PCAP2.4의 전체 record를 검증한다. 잘린 header/payload·잘못된 길이/시각은 FAIL, 캡처된 bytes가 없는 파일과 미지원 PCAPNG/version/link type은 BLOCKED다.
- PCAP 구조 검토는 기존16MiB 경계를 공유하며, 크기 사전검사와 상한+1바이트의 제한된 읽기로 검사 중 파일 증가도 차단한다.
- 합성 해시의 대소문자·충돌하는 출처 필드로 실측 증거를 위장할 수 없게 했다. PCAP API/카빙도 SYNTHETIC을 유지하며, RUNTIME과 UNKNOWN/잘못된 출처가 충돌하면 UNKNOWN이다.
- 같은 파일·다른 파일의 동일 엔진 SID 중복은 ERROR다. 재스캔은 이전 관측을 중복 정의로 세지 않는다. 엔진별 SID 공간·기본/legacy 검사 범위는 유지했다.
- Hyper-V 준비 검사는 실패한 조회와 unknown 값을 보존한다. 임의 RAM/용량·ISO 존재만으로 준비 완료를 판정하지 않는다.
- 토폴로지는3 switch type,4 VM Generation/vCPU/startup bytes,7개 NIC 이름/binding/mirror mode, host IP prefix와 route alias/next-hop을 확인한다. 이름 metadata 불가와 조회 권한 오류는 BLOCKED, 관측한 불일치는 FAIL이다. 미확인 NIC count는 null이다.
- 두 Hyper-V 점검기의 구성 결과와 전체 결과를 분리했다. guest OS/무L3·tcpdump·가시성이 검증되지 않으면 전체/legacy boolean은 PASS가 되지 않는다.

정규 룰 정적 검사는 오류0/경고0이다. 명시적 `--include-legacy` 검사에는 기존 Snort 중복8개와 범위 경고41개가 남으며 이를 숨기거나 규칙 파일을 자동 삭제/재번호화하지 않았다. 기본 배포의 정규 source를 변경하거나 legacy를 기본으로 승격하지 않았다.

## 실제 환경 확인의 범위

사용자는 기본 설정이 완료됐으므로 VMnet 설정 작업을 중단하고 프로젝트 작업을 진행하라고 지시했다. VMnet 조사·설정 후속은 중단했고 기본 설정 완료는 USER_REPORT로 구분했다. 이 구간은 네트워크 설정·VM·서비스·방화벽 변경이나 트래픽 전송을 수행하지 않았다.

기존 `Test-SocPortMirroring.ps1`을 읽기 전용으로 한 번 실행했지만 현재 비관리자 세션의 Hyper-V 권한 오류로 ConfigurationResult/OverallResult=BLOCKED였다. 이것을 구성 누락·실패로 단정하지 않았다. 승인 Hyper-V 대상만 읽는 일회성 관리자 조회도 시도했으나 Windows가 “사용자가 작업을 취소했습니다”라는 실행 오류를 반환했고 inventory는 생성되지 않았다. 취소 주체·경위는 추정하지 않으며 권한 요청을 반복하거나 우회하지 않았다.

현재 sensor NIC·무L3·동일 흐름 tcpdump·Suricata/Snort/Wazuh는 직접 검증하지 못했다. 과거의 구성 FAIL을 현재 재시험 결과로 재사용하지 않는다. 현재 runtime 증거 검토는 BLOCKED이며 이 코드 통과를 실측 PASS로 올리지 않는다.

## Phase Result

Phase: P0 PCAP·룰·호스트 검증 신뢰성 보완  
Status: PASS — 코드 검증 범위

### Completed

- 실제 재현된 PCAP false PASS와 합성 출처 승격 경로 수정.
- SID 중복 오류 차단 및 Hyper-V 준비/토폴로지 오판 수정.
- [검증 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md) 갱신 및 기존 사용자 변경 보존.

### Runtime Values

현재 미러 metadata 조회는 권한 오류로 BLOCKED. 기본 설정 USER_REPORT와 독립 실측을 구분했다. 실행/소스 해시는 원장 참조.

### Tests

- PCAP·카빙·게이트·SID 통합134passed / 기존 의존성 deprecation warning1개.
- 준비 점검 provider mock/AST28passed.
- 토폴로지 provider mock/AST42passed.
- 정규 룰 정책 오류0/경고0, legacy 포함 오류8/경고41.
- 실제 `suricata -T`, `snort -T`, 엔진 탐지·패킷 가시성·SIEM 통합은 미실행.

### Evidence

[validation-results.json](validation-results.json), ignored `runtime/wp04-core-validation-2026-11-23/`의 시험 전후 출력·source 사본·권한 오류·정적 검사 결과. 테스트 fixture는 합성이며 실제 Lab 트래픽/PCAP로 표시하지 않는다.

### Issues

Blocker: 실제 패킷 가시성과 guest/runtime 상태 미검증. 현재 Hyper-V 조회는 권한 부족이며 관리자 조회 실행은 취소 결과를 반환했다.

Required Action: 접근 가능한 승인 Lab 문맥에서 실제 NIC/무L3·같은 흐름 tcpdump를 확보한 뒤 IDS 단계 진행. 기본 설정·VMnet 재작업이나 새로운 아키텍처 도입으로 확대하지 않는다.

### Changes

검증 소스·회귀 시험·문서·증거만 변경. 네트워크/VM/서비스 설정·원본 로그/PCAP·기존 룰 내용·고정 버전·아키텍처 변경 없음.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 미커밋 작업 보존

### Gate

| Gate | Result | 범위 |
|---|---|---|
| P0 검증 소스 회귀 | PASS |204개 합성 fixture/mock 기반 시험|
| 정규 룰 정책 | PASS |정적 검사만|
| legacy 포함 룰 정책 | FAIL |기존 중복8개/범위 경고41개|
| 현재 Hyper-V mirror 조회 | BLOCKED |권한 오류, 구성 실패 단정 아님|
| GATE-HOST-01 / GATE-MIRROR-01 / GATE-NET-01 | BLOCKED |현재 runtime 미검증|
| IDS/SIEM/E2E | BLOCKED |실측 선행 조건 미충족|

### Next Phase

승인 Lab의 패킷 가시성 실측을 확보하고 동일 흐름 PCAP→Suricata→EVE→Snort offline→Wazuh의 증거를 연결한다. 사용자 지시대로 VMnet 설정 작업은 재개하지 않는다. **IMPLEMENTATION IN PROGRESS**, runtime 완료 선언 없음.
