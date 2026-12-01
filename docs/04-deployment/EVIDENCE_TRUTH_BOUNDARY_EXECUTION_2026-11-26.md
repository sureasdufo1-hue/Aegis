# 판정·합성 경계 수정과 전체 규칙 검증 준비

Date: 2026-11-26 KST. Project: **IMPLEMENTATION IN PROGRESS**.

네트워크 볼륨을 인증·침해로 과장하는 소비 경로와 가공된 AI/E2E 결과 생성을 수정했다. [EV-REPO-026](../../evidence/EV-REPO-026/metadata.md)의 Root 통합492회귀는 **로컬 구현 범위 PASS**다. 운영 Python 서비스·IDS/SIEM 후보 배포·실제 AI 추론·전체 E2E의 인수는 아니다. VMware 구조·주소·passive sensor·고정 버전과 정식 원장9개 최소 PASS/5개 BLOCKED를 유지한다.

| 변경 | 확인한 결과 | 남은 경계 |
|---|---|---|
| core/batch/interpreter | 소유 엔진의 volume 경보를 중립 문맥으로 보존. 단계·심각도·대상·playbook·시각/ID의 오염 제거, 역순 표시 시각과 cache 문맥 회귀 | 기존 C2/유출 확정식·창/키/Redis와 실제 인증 상관은 미인수 |
| RulesManager/ATT&CK | 저장소 선언만 SOURCE_ONLY/RULE_DECLARED. owning engine/native ID/gid/rev·출처가 없으면 지표null, Suricata→Wazuh 건수 차용 제거 | loaded subset의 출처 선언 경계이며 raw byte/배포/전체 미탐지 증명이 아님 |
| XAI/가설/template 보고서 | 검증 provider가 없어 고정503/BLOCKED. caller evidence·IP·시나리오를 점수·PROVEN·PCAP 근거로 바꾸지 않음 | 실제 AI provider·모델 추론·calibration·confidence 계약은 구현/인수 전 |
| legacy E2E runner | 기본7 BLOCKED/실행0/exit2. 자동 승인·증거 생성·공유 로그·트래픽·방화벽 경로 제거 | 명시 원장 검토가 PASS여도 새 runtime 실행이나7사례 인수는 아님 |

기존 관측 보고서·현재 콘솔 경로의 회귀를 포함했다. 수정 전 사본·초기 실패·최종 출력/JUnit·SHA를 보존했고 서비스는 reload하지 않았다. 전체 `git diff --check`는 이번에 수정하지 않은 기존 schema Markdown 두 행의 공백을 보고했다. 이번 코드 범위의 검사는 통과했으며 기존 사용자 파일을 이 이유로 정리하지 않았다.

## 전체 규칙 시험의 상태

| 기록 | 실제 관측 | 전체14사례 |
|---|---|---|
| [SURI013](../../evidence/EV-SURI-013/metadata.md) | 첫 사례의 초기 메모리 조건 미달, native0 | BLOCKED |
| [SURI014](../../evidence/EV-SURI-014/metadata.md) |3사례의 전체 구성 native검사 후4번째 초기 메모리 중단 | BLOCKED |
| [SURI015](../../evidence/EV-SURI-015/metadata.md) | 자기 heap 반환을 관측했지만1사례 후2번째 초기 메모리 중단 | BLOCKED |
| [HOST024](../../evidence/EV-HOST-024/metadata.md) | 실제 메모리·자기 heap·부모 read-only probe 관측 | native 인수 아님 |
| [HOST025](../../evidence/EV-HOST-025/metadata.md) | 저장 입력26개·전체5파일/52,602inventory·14합성PCAP/643프레임의 processor 동등성 | 새 namespace·READY/GO·native 인수 아님 |

성공 사례를 서로 다른 실행에서 모아14개 성공으로 만들지 않는다. HOST025에서는 보관 본문을57,688,711B→396,319B로 줄였지만 단일 진단의 순차 RSS 관측을 새 실행의 peak나 admission 보장으로 해석하지 않는다. 처음 진단에서 새 namespace 전용 함수를 과거 사본에 호출한 오류도 별도로 보존했다. 실패의 정확한 메모리 원인은 NOT VERIFIED다.

다음 실행은 미배포 스트리밍 helper의 새 run47–60이다. 기존14PCAP·전체5파일/52,602규칙·사전 기대12개/미정2개·2GiB/swap0/PSI·CPU/메모리/시간/파일 한도를 유지한다. source·전송·인수기·14개 계획의 SHA를 고정하고 실제 결과·정리·ONLINE15를 확인한 뒤에만 범위 인수를 기록한다. 현재 준비는 새 native 결과가 아니다. [세부 계획](FULL_AUTH_CASE_EXECUTION_PLAN_2026-11-26.md)의 이전 실행 이력도 유지한다.

## Phase Result

Phase: 증거 소비 경계 수정 / 전체 규칙 시험 준비. Status: **PASS — 로컬 구현492회귀와 별도 저장 바이트 비교에 한정**.

### Completed

- 소스·시험의 복구 사본과 불충분한 초기 결과를 보존했다.
- 중립 volume 오판·가공 AI 결과·legacy 합성 E2E 승격을 차단했다.
- 대용량 본문 보유를 줄인 processor의 실제 저장 바이트 동등성을 확인했다.

### Runtime Values

- 운영 Suricata PID48708·source7/support2·Snort·ens38 무L3·ONLINE15 보호는 별도 원격 진단의 해당 구간 근거다.
- IDS/SIEM canonical 후보·VM/망·고정 버전은 변경하지 않았다.

### Tests

- Root 최종26모듈492 PASS/0 FAIL/0 ERROR/0 SKIP, 기존 Starlette 경고1.
- private stream helper의 로컬38회귀와 실제 저장 입력 비교는 별도 범위다.

### Evidence

- [REPO026](../../evidence/EV-REPO-026/metadata.md), [HOST024](../../evidence/EV-HOST-024/metadata.md), [HOST025](../../evidence/EV-HOST-025/metadata.md), [SURI015](../../evidence/EV-SURI-015/metadata.md).

### Issues

전체14 native 사례·후보 운영 배포·실제 인증 안전 조건/상관·C2 확정·창/키/Redis·원문 저장/미선택 ADR018·실제 AI 평가·native GUI·전체 SIEM/TUNE/E2E/Release는 BLOCKED다.

native Wazuh GUI는 기존 사용자 인증/제어 반환이 대기 중이다. [computer-use SKILL.md](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/skills/computer-use/SKILL.md)의 “Do not automate user authentication dialogs.” 규정에 따라 자동 인증으로 대체하지 않는다. 독립 CLI 작업은 계속할 수 있다.

### Changes

로컬 소스·회귀·private helper·증거/문서만 변경했다. 운영 배포·서비스 재시작·실제 실패 로그인·모델 호출·외부 전송은 없다.

### Git

Branch: main. Commit: 없음. HEAD:3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 사용자 변경 보존, stage/push 없음.

### Gate

Gate: 이번 로컬 구현 경계. Result: PASS. 정식 runtime 원장은9개 최소 PASS/5개 BLOCKED, SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25` 유지.

### Next Phase

새 실행 묶음의 고정·최신 상태 확인→전체 규칙14PCAP→실제 종료/증거 대조→최신 복구/원복을 갖춘 후보 배포와 같은 실제 EVE/Wazuh 사건 검증 순서로 진행한다. 합성 입력과 로컬 시험으로 프로젝트 완료를 선언하지 않는다.
