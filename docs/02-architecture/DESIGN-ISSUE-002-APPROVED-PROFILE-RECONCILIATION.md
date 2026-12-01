# DESIGN-ISSUE-002 — 승인 프로파일과 문서·배포 진입점 불일치

작성일: 2026-11-23 (Asia/Seoul)  
Status: BLOCKED — SOURCE-OF-TRUTH CONFLICT  
연결 작업: 실행 계획 WP-01/02/03. 아키텍처 변경을 승인하는 ADR이 아니다.

## Original Design

AGENTS.md 4~8절: Windows/Hyper-V의 4 VM, 3 vSwitch, 고정 10.77.10/20/30 대역, 무IP 모니터 NIC, Hyper-V Port Mirroring, Suricata 8.0.6 passive AF_PACKET, Snort 3.12.2.0/libDAQ 3.0.27 offline, Wazuh 4.14.7 Docker single-node. 사용자도 승인 아키텍처 유지와 선행 안정화 후 실행을 지시했다.

## Observed Problem

저장소의 서로 다른 범위가 같은 승인 프로파일로 읽힐 수 있다.

| 위치 | 관측된 내용 | 충돌/영향 |
|---|---|---|
| docs/01-requirements/01_AS_IS_SOC_BASELINE.md | VMware SOC Lab을 VERIFIED/KEEP로 기록 | 역사 환경 관측과 승인 Hyper-V 목표를 분리해야 함 |
| docs/04-deployment/10_IMPLEMENTATION_PLAN.md 14절 | VMware SOC Lab을 환경 A로 정의 | AGENTS.md와 승인 환경에 대한 문서 표현 충돌 |
| 같은 구현계획 8절 | Snort 오프라인 검증을 P2로 배치 | AGENTS의 P0·Wazuh 이전 순서와 불일치 |
| 같은 구현계획 138절 주변 | 센서 VM·Hyper-V Mirroring·무L3를 명시 | 동일 문서 안에도 환경 정의가 일관되지 않음 |
| 수정 전 docker-compose.yml | Docker Suricata :latest, realtime Snort, legacy 규칙 경로, victim/proxy 서비스 기본 기동 | 승인된 VM 센서·고정 버전·Snort offline 역할과 불일치 |
| 수정 전 Wazuh compose 2개 | 바인딩·HTTP/TLS·보안 설정·자격증명 기본값이 서로 다름 | 명령에 따라 다른 노출/신뢰 경계 사용 가능 |

위 내용은 소스 관측이다. 현재 호스트·게스트·서비스는 WP-03의 실제 조회 결과로 별도 기록하며 과거 증거로 추정하지 않는다.

## Root Cause

소스에서 확인되는 원인은 승인 목표, VMware 역사 실험, 물리망 전환 제안, 합성 시연의 문서·실행 경로가 하나의 기본 배포 프로파일로 연결된 점이다. 작성 경위나 누가 승인했는지는 검증하지 않았으므로 추정하지 않는다.

## Proposed Change

1. AGENTS와 사용자의 지시에 따라 승인 Hyper-V baseline은 유지한다. 신규 CIDR/VM/IDS/SIEM 선택은 하지 않는다.
2. WP-02에서 기본 Compose는 관제 앱만 제공하고, Wazuh는 별도 canonical pinned 정의와 호환 진입점을 사용한다. 센서/피해자 역할을 기본 Docker 배포에서 제거하는 것은 승인 목표로 소스를 정합화하는 수정이다.
3. 기존 HLD/LLD/공식 구현계획의 충돌 문구는 이 이슈에 연결한다. 승인 상태를 임의로 변경하거나 전체 baseline을 새 계획으로 덮어쓰지 않는다.
4. 과거 VMware/물리망 자료·PASS는 원문을 보존하고 승인 Hyper-V 게이트로 재사용하지 않는다.
5. 공식 문서의 충돌 해소 결정은 검토 기록으로 남긴다. 실제로 Hyper-V·센서 역할·주소·SIEM을 변경하는 선택은 별도의 승인 ADR 없이는 진행하지 않는다.

## Requirement Impact

승인 아키텍처·기능·네트워크 요건 변경 없음. 소스의 default 진입점과 검증 범위를 명확히 한다. 미완료 게이트를 PASS로 올리지 않는다.

## Security Impact

관리망/localhost 바인딩, 필수 자격증명·TLS 재료, 읽기 전용 실측 입력을 요구한다. 설정 렌더링은 실제 방화벽 도달성·TLS 인증·서비스 상태를 검증하지 않는다.

## Test Impact

기본 서비스 역할·mount·버전·바인딩·필수 환경변수·compatibility 정의를 회귀검증한다. config 검증은 임시 dummy 자격증명으로 --quiet 실행하며 실제 .env 값을 읽거나 출력하지 않는다. Runtime HOST/NET/MIRROR/IDS/SIEM은 별도 실측 전 BLOCKED다.

## Migration Impact

기존 컨테이너/VM/볼륨은 이번 소스 수정으로 중지·변경되지 않는다. 기존 workload 전환은 현재 실사 후 서비스 영향·보존·롤백·검증 절차를 작성한 별도 작업이다. 새 Compose가 기존 배포를 자동 변환하거나 기존 볼륨 자격증명을 교체하지 않는다.

## Decision and ADR Boundary

현재 결정: KEEP_APPROVED_BASELINE. 승인 설계 변경 없음.  
이슈 해소 상태: BLOCKED — 공식 문서 충돌과 실제 승인 환경의 검증은 남아 있음.  
ADR Required: 현재 baseline 유지·소스 정합화에는 새 아키텍처 ADR 없음. 다른 가상화/주소/센서 역할/SIEM 채택에는 승인 ADR 필요. 이 문서는 그 승인이 아니다.

## Evidence / Rollback

- 변경 전 상태: evidence/EV-REPO-002/baseline-manifest.json의 파일 해시 및 Git 기반 SHA.
- 파일 사본·tracked patch는 runtime/wp01-baseline-2026-11-23/ 아래 Git ignored 로컬 보존. 비밀·VM 디스크·대형 사용자 아카이브는 증거 패키지에 복사하지 않음.
- 되돌릴 때는 작업 대상 파일만 보존본과 대조해 복구한다. git reset --hard/git clean/전체 작업트리 롤백을 사용하지 않는다.
