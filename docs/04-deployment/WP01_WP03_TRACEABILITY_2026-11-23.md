# WP-01~03 실행 추적표

작성일: 2026-11-23 (Asia/Seoul). 승인 아키텍처와 gate는 AGENTS.md를 따른다. 표의 작업 ID는 기존 Phase 0~30을 대체하지 않는다.

| 작업/요건 | 계약 근거 | 변경/관측 대상 | 검증 | 증거 | runtime 판정 경계 |
|---|---|---|---|---|---|
| WP-01 기존 작업 보존 | AGENTS 3/16/22/27 | 기존 tracked diff·untracked 목록·대상 소스 사본 | 기반 SHA·해시·Git ignored 보존 경로·원래 변경 구분 | EV-REPO-002/baseline-manifest.json, 로컬 ignored snapshot | 코드 형상 관측이며 HOST/NET PASS 아님 |
| WP-01 source conflict 등록 | AGENTS 2/4/25 | Hyper-V 승인 기준과 VMware/legacy 진입점 | 현재 소스 대조 및 DESIGN-ISSUE-002 | docs/02-architecture/DESIGN-ISSUE-002-APPROVED-PROFILE-RECONCILIATION.md | 충돌을 임의 해소하거나 아키텍처 변경 승인으로 간주하지 않음 |
| WP-02 기본 역할·mount | AGENTS 4/7/12/13 | 루트 Compose·Dockerfile·build context | dashboard-only, 실측 로그 ro, 정규 rules, 출력 분리, 비밀/디스크 제외 | 관련 회귀와 WP-02 정적 검증 출력 | 센서·IDS·victim 배포 아님 |
| WP-02 Wazuh pinned 경로 | AGENTS 6/14/15 | canonical Wazuh 및 compatibility Compose | 4.14.7 3컴포넌트, 같은 normalized 구성 | Wazuh 계약 테스트, config --quiet 결과 | 컨테이너 기동·health·에이전트 통합은 미검증 |
| WP-02 노출·비밀·TLS | AGENTS 11/14/16 | 1514/1515/443 MGMT, 55000/9200 loopback, env·TLS mount | 필수 환경변수, 비밀 기본값 없음, TLS/구성 사전 준비 요구 | 설정 회귀·공식 pinned source 대조 | 실제 bind/도달성·인증은 별도 실측 |
| WP-02 테스트 의존성 | AGENTS 17 | 기존 YAML·TLS 시험의 PyYAML/cryptography | 테스트 환경 선언 정합성·관련 시험 | requirements/pyproject diff·시험 출력 | IDS/SIEM 버전 변경 없음 |
| WP-03 host readiness | AGENTS 8/9 | Windows·권한·Hyper-V/VMMS·WSL/Docker·자원 | 현재 read-only 명령과 시각·오류/미확인 기록 | EV-HOST-002/host-readonly-inventory.json | 원문 관측과 GATE-HOST-01 요건을 구분 |
| WP-03 충돌·영향 | AGENTS 5/24/25 | 현재 VM/vSwitch/VMnet·10.77 주소/workload | read-only 인벤토리와 전환 stop condition | EV-HOST-002 및 후속 전환 절차 | VM 중단·재부팅·주소 재배치 미실행 |
| WP-04 선행 조건 | AGENTS 7/8 | same flow tcpdump, 무IP monitor, default deny | HOST→FW→MIRROR→NET 증거 수집 | 후속 실제 EV-NET/EV-MIRROR | 이번 WP-01~03의 정적 성공으로 대체 금지 |

## 보존과 되돌리기

초기 상태는 main/3db8b8af434e824f664f72f4a31957a8afa9f00d와 기존 미커밋 변경을 포함한다. manifest는 기존 사용자/이전 작업의 변경 목록을 남기며 이번 작업의 커밋으로 표현하지 않는다. Raw patch와 소스 사본은 Git ignored runtime 경로에만 둔다. 보존하지 않은 대형 파일·scratch·비밀 타입은 원래 위치를 그대로 유지한다.

복구가 필요하면 해당 파일의 초기 dirty 여부와 추가 변경을 확인한 뒤 이번 diff만 되돌린다. 기존 미커밋 앱·템플릿·remote adapter를 일괄 덮어쓰지 않는다. 이번 작업은 커밋·서비스 전환·볼륨 삭제를 수행하지 않는다.

## Gate Reporting

실행 결과는 각 evidence metadata에 PASS/FAIL/BLOCKED로 기록한다. 코드/정적 설정 성공과 runtime gate를 합치지 않는다. 현재 또는 과거 증거가 없으면 NOT VERIFIED이며, 의존하는 runtime 작업은 BLOCKED다.
