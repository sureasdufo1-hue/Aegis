# DESIGN-ISSUE-009 — 인증 트래픽 빈도를 계정 탈취로 확정하는 오류

Date: 2026-11-25, Asia/Seoul. Status: OPEN — Python 오판 분기 제거·로컬 회귀 인수; 운영 인증 상관 검증은 BLOCKED.

2026-11-29의 [정식 소스·기존 Manager 적용](../04-deployment/WAZUH_AUTH_SOURCE_DEPLOYMENT_2026-11-29.md)·[WAZUH012](../../evidence/EV-WAZUH-012/metadata.md)은 EV-WAZUH-009의 정확한 후보를 canonical에 반영하고 소유 서비스 재시작·설정/key 보존·합성 native7입력을 확인했다. 100103의 중립 빈도 의미와100110/100111 비활성만 이행했으며 실제 인증 상관·900초/네 키/Redis·Suricata 전체 후보 운영 적용·100104는 여전히 미해결이다. 아래 과거의 candidate-only/미배포 문구는 당시 이력으로 보존한다. 본 issue는 계속 OPEN이다.

## Original Design

[요구사항 FR-CORR-001](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md)은 같은 출발지·대상·사용자 세션의 **후보 인시던트**를 요구한다. [구현계획 §69–70](../04-deployment/10_IMPLEMENTATION_PLAN.md)은 900초·Redis Sorted Set과 source/destination/user/trace 네 키를 명시한다. [LLD §24–25](../03-design/08_LOW_LEVEL_DESIGN.md)는 실제 인증 실패와 다단계 관측을 요구한다. SYN 빈도와 정상 로그인만으로 비인가 사용을 확정하는 승인 규범은 없다.

## Observed Problem

수정 전 Python 상관 엔진은 출발지 IP만 같은 SYN SID9020001 또는 BRUTE 문자열과 SID5715 또는 로그인 성공 문자열을 만나면 실패 횟수·대상·계정·시간 순서·원문 없이 `CONFIRMED_COMPROMISE`와 `CRITICAL`을 부여한다. 로컬 합성 fixture에서 SYN→성공, 성공→SYN, 서로 다른 대상의 SYN→성공이 모두 오판으로 재현됐다. 이는 실제 인증 공격이나 실제 침해 관측이 아니다.

별도로 Suricata9020001r2는 SYN **패킷** 5/30초, 9020010r2는 login POST10/60초를 센다. 재전송·정상 요청도 포함할 수 있으므로 인증 실패·서로 다른 로그인 시도 수를 증명하지 않는다. Wazuh100103/100110/100111의 설명·ATT&CK·연결 조건도 이 약한 증거를 과도하게 해석한다. 현재 배포 여부와 native 분석 결과는 소스 파일 존재로 추정하지 않는다.

## Root Cause

관측한 네트워크 현상과 인증 결과·분석가 판정을 혼합했다. `NormalizedAlert`에는 검증된 인증 결과·사용자·세션 계약이 없는데도 SID와 자유 문자열로 이를 대신했다. 기존 양성 단위 시험도 잘못된 승격을 정답으로 요구했다.

## Proposed Change

첫 수정은 Python의 두 인증 승격 분기와 강제 CRITICAL 조건을 제거하고 그 오판을 음성 회귀로 고정한다. 인증 성공·실패를 추정하는 새 adapter나 새로운 positive 인증 상관을 만들지 않는다. 기존 recon/web/C2 분류·모델·호출부·정책 승인·DRY_RUN 경로를 유지한다. **기존 C2/유출 단계의 확정 로직 전체를 검증하거나 수정했다는 의미는 아니다.**

Suricata/Wazuh 후보는 네트워크 빈도 관측과 검증된 host 결과를 구분하고, 대상·계정·순서·고유 원문이 없는 자동 상관은 확정하지 않아야 한다. 수정 전 사본·native 설정 검사·격리 logtest·정상/음성 대조와 복원 경로가 확보되기 전 운영에 배포하지 않는다. 실제 실패 로그인은 별도 잠금·차단 안전 조건이 증명될 때까지 보내지 않는다.

## Requirement Impact

새 아키텍처 선택이 아닌 근거 없는 확정의 제거다. 승인된 900초·네 키·Redis 및 전체 상관 matrix는 유지되는 요구사항이며, 현재 30/60분·출발지만 묶는 구현 drift를 이번 좁은 수정으로 해결했다고 주장하지 않는다. 충분한 실패 후 성공도 비인가 사용 증거 없이 침해 확정이 될 수 없다.

## Security Impact

보호 관리 자산 차단 거부, 인간 승인, PENDING/DRY_RUN, TTL과 기존 권한을 유지한다. 알림의 차단 명령 제안은 실행·승인 증거가 아니다. VM·주소·방화벽·PAM·ban policy·IDS/SIEM 고정 버전을 바꾸지 않는다.

## Test Impact

합성임을 명시한 로컬 회귀에서 SYN/POST 빈도+성공, 역순, 다른 출발지·대상, 실패 SID+성공, 위조 문자열과 다른 엔진의 SID가 자동 탈취 확정/강제 CRITICAL을 만들지 않아야 한다. 기존 다단계 웹·진단·만료·C2 동작도 비교한다. 로컬 PASS는 실제 인증 상관·native Wazuh·전체 SIEM/TUNE/E2E PASS가 아니다.

## Migration Impact

현재 소스 사본과 SHA는 보호된 `runtime/auth-correlation-2026-11-25/preimages-01/`에 create-only로 보존했다. 기존 evidence·원문·문서·gate 원장을 재작성하지 않는다. 운영 배포는 아직 없으며 소스 원복이 필요하면 이후 변경과 충돌을 먼저 확인한 뒤 해당 두 파일의 정확한 사본만 비교·복원한다.

## Current Result

[실행 기록](../04-deployment/AUTH_CORRELATION_AND_GUI_EXECUTION_2026-11-25.md)과 [REPO025](../../evidence/EV-REPO-025/metadata.md)의 Python 전용31·관련 소비자78 로컬 회귀, 독립 합성 수정 전후3종을 인수했다. 운영·native 인증 상관은 BLOCKED이며 위 나머지 drift를 해결했다고 주장하지 않는다. Suricata/Wazuh 후보는 canonical 밖에서 준비하고 native 검사 전 배포하지 않는다.

2026-11-26의 [후속 기록](../04-deployment/AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26.md)·[WAZUH009](../../evidence/EV-WAZUH-009/metadata.md)은 고정 Wazuh 후보의 **격리 native/합성 replay** 구성·DB 의존성·11사례20입력·정리/운영 보존을 인수했다. [WAZUH008](../../evidence/EV-WAZUH-008/metadata.md)의 이전 BLOCKED/FAIL은 유지한다. 실제 인증·운영 배포·Suricata 조건·전체 상관 창/키/Redis와 C2 확정 경로는 해소하지 않았다. 본 issue는 계속 OPEN이다.

2026-11-26의 [Suricata 후속 기록](../04-deployment/AUTH_SURICATA_NATIVE_VALIDATION_2026-11-26.md)·[SURI012](../../evidence/EV-SURI-012/metadata.md)은 후보 두 rev3 규칙만을 effective 입력으로 사용하는 `AUTH_RULES_ONLY`에서 사전 고정12개 합성 조건을 인수했다. 재전송2개는 관측만 하고 BLOCKED로 유지한다. [SURI011](../../evidence/EV-SURI-011/metadata.md)의 전체 후보5파일/52,602 native-T는 한정 PASS지만 전체14 PCAP 실행은 시간 한도 BLOCKED이며 [SURI010](../../evidence/EV-SURI-010/metadata.md)의 두 선행 중단도 보존했다. candidate-only 조건 검사를 전체 ET 상호작용·실제 인증·운영 배포·전체 상관 인수로 대체하지 않는다. 본 issue는 계속 OPEN이다.

2026-11-26의 [소비 경계 후속 기록](../04-deployment/EVIDENCE_TRUTH_BOUNDARY_EXECUTION_2026-11-26.md)·[REPO026](../../evidence/EV-REPO-026/metadata.md)은 소유 엔진의 중립 volume을 단계/대상/심각도/playbook/시각/ID 근거에서 제외하고 번역·cache·규칙 선언/통계의 의미를 정정했다. 근거 provider가 없는 XAI/가설은503/BLOCKED이고 legacy7개 E2E 자동PASS도 차단했다. Root 로컬492회귀 범위만 PASS이며 운영 서비스 재시작은 없다. 전체 rule bundle 시도 [SURI013](../../evidence/EV-SURI-013/metadata.md)·[SURI014](../../evidence/EV-SURI-014/metadata.md)·[SURI015](../../evidence/EV-SURI-015/metadata.md)의 메모리 중단과 부분 결과를 보존했다. [HOST025](../../evidence/EV-HOST-025/metadata.md)의 저장 바이트/stream processor 동등성은 새 unit의 admission·전체14 native/실제 인증·운영 배포를 인수하지 않는다. 기존 C2/유출 확정 분기·900초/네 키/Redis·실제 host 인증 상관과 전체 gate는 계속 미해결이며 본 issue는 OPEN이다.

2026-11-26의 [전체 규칙 실행 결과](../04-deployment/FULL_AUTH_CASE_EXECUTION_2026-11-26.md)·[SURI016](../../evidence/EV-SURI-016/metadata.md)은같은run47–60의14native작업·고정12조건·42명령/84스트림/28카운터/14EVE/643프레임을인수했다. 재전송2개는관측만하고행동BLOCKED를유지한다. [HTTP보충](../../evidence/EV-SURI-016/http-transaction-note.md)은경보packet97ACK와POST요청94를구분하고같은5-tuple10레코드의byte/시각보존을확인했다. SYN/POST를실제인증실패·비인가사용으로확정하지않는다. 후보운영배포·실제host상관·창/키/Redis·C2확정경로와전체gate는미해결이고본issue는OPEN이다.
