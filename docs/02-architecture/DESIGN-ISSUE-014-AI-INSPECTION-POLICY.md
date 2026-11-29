# DESIGN-ISSUE-014 — 실제 AI 호출의 검사 정책과 원문 기록 경계

Date: 2026-11-29, Asia/Seoul  
Status: **POLICY DECIDED — 승인 ADR-020 A안, 구현·인수는 후행**  
Decision proposal: [ADR-CANDIDATE-020](ADR-CANDIDATE-020-AI-INSPECTION-POLICY.md)

> 후행 결정: 사용자가2026-11-29 A안을 명시 승인했다. [승인 ADR-020](ADR-020-AI-INSPECTION-POLICY.md)이 목록·동작 충돌을 해결하며 구현계획/LLD의 해당 표를 정합화했다. 아래 문제 표·미승인/DRAFT 문구는 승인 전 관측과 검토 이력이다. 정책 결정은 새 기능·모델 품질·전체 gateway/DLP 인수 결과가 아니다.

번호를 조회한 결과 DESIGN-ISSUE-013은 기존 AUTH-LIVE-RELOAD가 사용 중이므로014를 사용한다. 기존013과 모든 승인 문서는 수정하지 않는다. 이 문서는 정책 선택 검토이며 새 기능·게이트 PASS나 실제 모델 실행을 승인하지 않는다.

## Original Design

[AGENTS §2/§25](../../AGENTS.md)의 기준 충돌·변경관리 규칙을 적용한다. [AI 보안정책](06_AI_SECURITY_POLICY.md) §20–21은 PII6종 MASK·한 요청5건 이상 BLOCK과 Secret20종 BLOCK을 명시한다. §28/§73은 자격증명과 마스킹 전 PII·원시 프롬프트의 평문 로깅을 금지하며, §25–27은 토큰화·해시·암호화를 구분한다. [구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) §51–53과 [LLD](../03-design/08_LOW_LEVEL_DESIGN.md) §49–52도 호출 전 검사·가명화와 출력 검사·원문 로깅 금지를 요구한다.

승인된 VMware Workstation·패시브 Sensor·세 zone·제품 고정 버전과 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/8K는 이 검토의 변경 대상이 아니다.

## Observed Problem

| 위치 | 서로 다른 정확한 규정 |
|---|---|
| 보안정책365–372행 | RRN/FRN, 전화, 이메일, 카드, 은행계좌, 여권/면허의6범주 MASK; 요청당 PII5건 이상 BLOCK |
| 구현계획741–746행 | RRN·FRN을 따로 세고 전화·이메일·운전면허·여권으로6종을 구성. 카드/계좌가 이 표에 없음 |
| 보안정책382–386행 | 명시20Secret 전부 BLOCK·원문 저장 금지 |
| 구현계획747–750행 | AWS Access Key·GitHub PAT·JWT는 MASK, 개인키는 BLOCK. 같은 문서756행은 보안정책의6/20 전체 등록을 요구 |
| LLD979–1000행 | PII의 FRN/면허 세부 범위가 다르고 Secret은 GCP API·JWT token 등9개와 `10~20 … 등`으로 기재. 정책의 GCP service-account·AI키 등 명시20종과 정확한1:1 목록이 아님 |

이름/개수가 비슷하다는 이유로 같은 규정이라고 취급하거나 구현계획의 MASK를 임의로 BLOCK으로 바꿀 수 없다. 모델 로컬 실행이나 private ACL은 민감정보 검사·저장 금지의 예외가 아니다.

실제 호출 경로에서도 별도의 구현 공백이 있다.

- [owned_runtime.py](../../analyzer/ai/providers/owned_runtime.py)의 `trace_request`는 예산 예약 후 **요청 payload 전체를 먼저 파일에 저장하고**, 실제 transport 호출 뒤 **native response 전체를 파일에 저장한 다음** 호출자에게 반환한다. 고정된 선택 output 디렉터리 아래 `model-session-<UTC>-<id>/native-request-NNN.private.json`과 `native-response-NNN.private.json`이다.
- [observation_briefing.py](../../analyzer/ai/observation_briefing.py)의 출력/근거 검사는 이 반환 뒤 수행된다. 이 위치에서 거부해도 앞선 raw trace 파일은 이미 만들어질 수 있다.
- 현재 저장소에는 재사용할 독립 AIGateway·DLP·PromptGuard·6PII/20Secret tokenizer 구현이 없다. [bounded_analysis_text](../../analyzer/ai/context.py)는 보수적인 알려진 민감 패턴 억제이며 일반 DLP/프롬프트 주입 방어가 아니다. 조치 전용 `PolicyValidator`도 입력 검사기가 아니다.
- 호출자에서 이미 `dispatched=True`로 바꾼 후 wrapper가 전송 전 거부하면 실제 무전송이 UNKNOWN으로 오기록될 수 있다. 또 관측 cache의 `begin()` 뒤에만 검사하면 기존 DRAFT head가 FAILED로 바뀔 수 있다.

## Root Cause

승인 문서의 서로 다른 범주·MASK/BLOCK 표를 하나의 권위 있는 정책 registry로 정합화하지 않았다. 과거 문서의 구현완료 표기와 현재 실행 소스도 구분되지 않았다. 원문 관측 영수증을 남기는 수명 관리 wrapper가 검사보다 앞에 있어, 데이터 최소화와 시도/전송/출력 거부의 책임 경계가 일치하지 않는다.

## Proposed Change

후보020의 **A안을 권고**한다. 사용자가 승인한 뒤에만06정책의 명시6범주·20Secret 및 MASK/BLOCK을 정합 기준으로 채택하고 구현계획/LLD의 다른 표를 명시적으로 정정한다. 정확한6범주·20개 이름과 선택안은 ADR 후보에 있다. 승인 전에는 새 정책 registry나 MASK/BLOCK 행위를 선택해 적용하지 않는다.

다음 공통 사항은 두 선택안 모두에서 기존 승인 원칙을 구현하는 별도 범위다.

1. **미래 호출의 raw trace는 digest-only로 변경**한다. 정책/고정 이유·길이·SHA·시도/전송/수신·모델 identity 등 필요한 metadata만 새 영수증에 남기고 요청/응답 원문·PII 토큰맵을 쓰지 않는다. 옛 native 원문·초안·검토·FAIL/봉인 근거를 소급 편집·일괄 삭제하지 않는다.
2. 실제 provider 전달 전과 응답의 첫 보존/반환 전을 중앙 경계로 삼는다. 거부된 원문을 예외 메시지·telemetry·보고서에 반사하지 않는다. 입력 거부는 dispatch0/예산 소비0, 출력 거부는 실제 dispatch/모델 실행 여부를 사실대로 구분한다.
3. 기존 검토 초안/cache head는 새 생성의 실질 시도 전에 이루어지는 입력 검사 거부로 덮어쓰지 않는다. 새로운 정책이 적용된 준비 입력은 실제 마스킹/정규화 bytes·정책 버전에 결속해야 한다. 기존 source/input/draft/proof/review hash는 원래 의미로 보존한다.

이 공통 기록 보호가 새6/20 탐지·토큰화·NER·인라인 gateway·WORM/SIEM 감사의 완료를 뜻하지 않는다. 별도 서비스·엔드포인트·외부 모델·권한 확대는 제안하지 않는다.

## Requirement Impact

A는 충돌한 표의 기준과 행동을 명시적으로 결정하는 것이므로 승인 ADR가 필요하다. B는 해당 결정을 보류하고 공통 기록 보호만 진행한다. 어느 안도 전체 ANALYSIS/TUNE/E2E/Release 요구를 삭제하거나 정식 원장을 승격하지 않는다. NER/정확한 패턴·중복/겹침 처리·허용된 출력 복원은 후속 구현과 필요한 시험이 남는다.

## Security Impact

민감 원문을 새 영수증으로 복제하는 경로를 줄인다. 토큰맵/암호 키는 세션 메모리의 제한된 수명으로 다루며 파일·native payload·브라우저로 노출하지 않는다. 문자열 해시가 마스킹/암호화나 짧은 값의 익명성 보장을 대신하지 않는다. 검사 불가용·정책 불확실성을 전송 허용이나 다른 모델 fallback의 근거로 삼지 않는다. Core 수집·기존 업무/보고서는 AI 기능 실패와 분리한다.

## Test Impact

구현 묶음 완성 뒤 필요한 좁은 확인만 수행한다. 각6PII/20Secret의 합성 탐지·정상 대조, PII4/5 경계, Secret BLOCK, MASK 뒤 실제 payload/hash 결속, 입력 거부 dispatch/예산/trace0, 출력 거부의 실제 실행 지표·원문 비보존, scanner 오류, 동시 생성·cache/기존 ACCEPT/FAIL 보존을 확인한다. 미구현 NER·새 gateway·정식 WORM/SIEM·전 코퍼스/속도를 이 시험으로 인수하지 않는다. 실제 개인정보·실제 자격증명을 시험 목적으로 수집하지 않는다.

## Migration Impact

승인 전 기존 문서·모델·source/cache/review/evidence를 바꾸지 않는다. 공통 digest-only 영수증은 새 형식/범위를 표시하고 과거 raw 영수증과 의미를 구분한다. 새 정책에 따라 실제 입력이 달라지면 새로운 input/policy 결속으로 생성하고 과거 초안은 원 입력의 보존 자료로 남긴다. 옛 초안을 새 정책 검사에 통과했다고 소급 표기하지 않는다. 원복 역시 과거 자료를 삭제하거나 새 journal을 구 reader에 강제로 연결하는 방식으로 수행하지 않는다.

## Current Result

Status: **DRAFT / 정책 적용 BLOCKED — 사용자 선택 전**. 새 정책 승인·6/20 전체 탐지·실제 모델/게이트 PASS0. 이 검토서와 ADR 후보 외 코드·설치·문서 기준·원장·서비스·VM·모델 변경0, 새 시험0, stage/commit/push0.
