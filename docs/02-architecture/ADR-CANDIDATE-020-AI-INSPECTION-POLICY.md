# ADR-CANDIDATE-020 — 실제 AI 호출 검사 정책의6PII·20Secret 기준

> 후행 결정: 사용자가2026-11-29 A안을 명시 승인했다. 현재 기준은 [승인 ADR-020](ADR-020-AI-INSPECTION-POLICY.md)이다. 아래 DRAFT 문구는 승인 전 검토 기록이며 현재 미결정 상태를 뜻하지 않는다.

Date: 2026-11-29, Asia/Seoul  
Status: **DRAFT — 미승인, 선택 대기**  
Related issue: [DESIGN-ISSUE-014](DESIGN-ISSUE-014-AI-INSPECTION-POLICY.md)  
Decision authority: 사용자. 이 문서는 승인 ADR가 아니며 A/B 어느 안도 선택되었다고 추정하지 않는다.

## Context

[AGENTS §2/§25](../../AGENTS.md)의 충돌·변경관리 규칙을 따른다. [보안정책](06_AI_SECURITY_POLICY.md)365–386행과 [구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md)741–756행의 범주/MASK·BLOCK이 다르고, [LLD](../03-design/08_LOW_LEVEL_DESIGN.md)979–1000행은 정책의 명시20종을 정확히 열거하지 않는다. 상위 구현계획이 같은 문서 안에서 다른 표와06정책의 전체 등록을 함께 요구하므로, 한 표만 골라 새 규칙을 적용하지 않는다.

어떤 선택에서도 승인된 VMware 구조·Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·IDS/SIEM 제품 pin·loopback·Core 생존·원천/판정/AI검토/운영 승인 분리를 유지한다. 기존 immutable source/input/draft/proof/review hash와 이전 FAIL을 변경하지 않는다.

## 선택안

| 항목 | A —06정책의 명시 목록과 행동으로 정합화 **권고** | B — 충돌 결정 보류 |
|---|---|---|
| 기준 | 아래6PII/20Secret을 명시적 정합 기준으로 채택 | 기존 상충 표 중 하나를 새 기준으로 선택하지 않음 |
| PII |6범주 MASK. 한 요청에 PII5건 이상이면 BLOCK | 충돌 해결이 필요한 새 PII 범주/정책 적용 보류. 기존 보호를 임의 완화하지 않음 |
| Secret |명시20종 모두 BLOCK. 원문 저장 금지 | AWS/GitHub/JWT 등의 MASK/BLOCK을 새로 선택하지 않음 |
| 문서 변경 |승인 후 구현계획/LLD의 다른 범주·행동 표를 승인 ADR에 연결해 명시 정정 |원 문서 표를 그대로 두고 충돌/미결정을 표시 |
| 공통 기록 보호 |아래 미래 digest-only trace·입력/출력 첫 기록 경계·기존 hash/초안 보존을 별도 진행 |같은 공통 보호는 진행 가능. raw trace 유지나 민감정보 전송 허용을 승인하는 안이 아님 |
| 구현 결과의 한계 |선택 승인은 구현·NER·인라인 gateway·속도·전체 감사/Release 인수 아님 |민감 정책의 전체 적용·완료가 계속 미결정. 일반 관제/보존 업무는 유지 |

A는 민감정보를 모두 BLOCK으로 바꾸는 안이 아니다. PII MASK/5건 경계와 Secret BLOCK을 구분한다. B도 미검사·불가용 요청을 허용하거나 검사 오류에 fallback하도록 승인하지 않는다.

## A에서 채택할 PII6범주

06정책의 범주를 그대로 명시한다. 괄호의 하위 유형을 별도 범주로 추가 집계하거나 카드/계좌를 삭제하지 않는다.

| 번호 | 범주·하위 유형 | 기본 행동 |
|---|---|---|
| PII-001 |주민등록번호 / 외국인등록번호 | MASK |
| PII-002 |휴대전화 / 유선전화번호 | MASK |
| PII-003 |이메일 주소 | MASK |
| PII-004 |신용카드 번호 | MASK |
| PII-005 |은행 계좌번호 | MASK |
| PII-006 |여권번호 / 운전면허번호 | MASK |

한 요청에서 PII 항목 **5건 이상** 동시 검출 시 MASK를 중단하고 BLOCK하는06정책372행을 유지한다. 생년월일/체크섬·Luhn·도메인/문맥·정상 대조, 겹친 span/반복 항목을 세는 정확한 규칙과 요청 범위는 구현 전에 명시해 시험 기대값으로 고정한다. 예시 정규식 몇 개만으로 모든 유효 유형·오탐/미탐·NER 요구가 충족됐다고 선언하지 않는다.

## A에서 채택할 Secret20종

06정책382–386행의4+4+3+4+5 목록이며 **모두 BLOCK**이다. 키/값 예시나 실제 자격증명은 이 문서에 넣지 않는다.

| 번호 | 분류 | 정확한 이름 | 기본 행동·보존 |
|---|---|---|---|
| SEC-01 |CSP |AWS Access Key |BLOCK / 원문 저장 금지 |
| SEC-02 |CSP |AWS Secret Key |BLOCK / 원문 저장 금지 |
| SEC-03 |CSP |GCP Service Account Key |BLOCK / 원문 저장 금지 |
| SEC-04 |CSP |Azure SAS Token |BLOCK / 원문 저장 금지 |
| SEC-05 |AI 모델 |OpenAI API Key |BLOCK / 원문 저장 금지 |
| SEC-06 |AI 모델 |Anthropic Key |BLOCK / 원문 저장 금지 |
| SEC-07 |AI 모델 |HuggingFace Token |BLOCK / 원문 저장 금지 |
| SEC-08 |AI 모델 |Cohere Key |BLOCK / 원문 저장 금지 |
| SEC-09 |암호 비공개키 |RSA Private Key |BLOCK / 원문 저장 금지 |
| SEC-10 |암호 비공개키 |OpenSSH Key |BLOCK / 원문 저장 금지 |
| SEC-11 |암호 비공개키 |PGP Private Key |BLOCK / 원문 저장 금지 |
| SEC-12 |개발/인프라 |GitHub PAT |BLOCK / 원문 저장 금지 |
| SEC-13 |개발/인프라 |GitLab Token |BLOCK / 원문 저장 금지 |
| SEC-14 |개발/인프라 |Slack Webhook URL |BLOCK / 원문 저장 금지 |
| SEC-15 |개발/인프라 |Slack Bot Token |BLOCK / 원문 저장 금지 |
| SEC-16 |DB/인증 |JDBC Connection String |BLOCK / 원문 저장 금지 |
| SEC-17 |DB/인증 |PostgreSQL Password |BLOCK / 원문 저장 금지 |
| SEC-18 |DB/인증 |Redis Auth |BLOCK / 원문 저장 금지 |
| SEC-19 |DB/인증 |JWT Signing Key |BLOCK / 원문 저장 금지 |
| SEC-20 |DB/인증 |일반 password 문자열 |BLOCK / 원문 저장 금지 |

SEC 번호는 이 후보의 명시적 목록 항목이며 과거 `DLP-SEC-*`/LLD 번호를 같은 ID라고 바꿔 쓰지 않는다. JWT signing key와 JWT bearer token, GCP service-account key와 GCP API key처럼 서로 다른 자료를 이름만 비슷하다고 합치지 않는다. 기존 자료에 나타난 별도 패턴을 삭제할지/부가 탐지로 다룰지는 목록 매핑과 후속 구현에서 명시해야 하며20종 전체 구현을 추정하지 않는다.

## A/B에 공통인 미래 호출의 기록 보호

이 절은 이미 일치하는 원문 로깅 금지 원칙(06정책473–474/1052/1380, 구현계획764행)을 실행 코드에 반영할 범위다. 정책 선택이 보류돼도 이 보호를 미루거나 새 원문 복제를 허용할 근거는 없다.

- 실제 [owned runtime](../../analyzer/ai/providers/owned_runtime.py)의 `trace_request`는 현재 budget 예약→`native-request-NNN.private.json` payload 저장→transport→`native-response-NNN.private.json` 전체 응답 저장→return 순서다. 미래 호출에서는 **원문 대신 digest-only metadata**를 남긴다. 선택 output 아래 세션 디렉터리만 사용하고 credential·원문·토큰맵·복호 키·unsafe 예외 문자열을 새 감사/보고서에 싣지 않는다.
- 입력은 파일 기록·budget 예약·transport 전에, 출력은 첫 파일 기록·호출자 반환 전에 확인한다. 입력 거부는 실제 dispatch0/모델 실행false/예산0과 고정 오류, 출력 거부는 이미 일어난 전송·수신·모델 완료 여부를 정확히 구분한다. 자동 재전송·대체 모델·원문 fallback은 없다.
- [관측 AI cache](../../dashboard/observation_briefing.py)의 `begin()`과 기존 DRAFT 제거 전에 수행하는 preflight가 필요하다. 입력 거부가 온전한 이전 초안/ACCEPT를 실패 head로 덮어쓰지 않아야 한다. 실제 전송 이후 실패와 이전 입력의 초안은 계속 구분한다.
- [prepared hash](../../analyzer/ai/observation_briefing.py)는 준비 문맥·system·schema를 포함한다. wrapper에서 hash 확정 뒤 몰래 MASK/정규화하지 않는다. 새 실제 전송 준비 내용과 정책 version을 결속하고 필요하면 별도 actual-payload SHA를 기록한다. 이 지문과 source/input/draft/proof hash의 서로 다른 범위를 명시한다.
- 옛 raw native 영수증·봉인 증거·초안·검토·FAIL은 원래 bytes/해시로 보존한다. 이 후보는 과거 자료의 일괄 삭제·수정이나 새 정책의 소급 검사/ACCEPT를 승인하지 않는다.

Digest-only 로컬 영수증은 전체 `soc-events-*`/WORM 적재·감사100%·서비스 노출/인증·TC-E2E-002/003 완료의 대체물이 아니다. 정책 검토와 공통 기록 보호 구현의 status도 분리한다.

## 출력·토큰화·보존 계약

A 승인 후 PII 토큰맵은 승인된 세션 수명 안에서 암호화해 제한된 메모리에 두고, 모델에는 비식별 토큰만 보낸다. 원문 맵과 암호 키를 trace/cache/audit 파일에 저장하지 않는다. 복원은 승인된 분석가 화면이라는 원 정책의 범위에서만 다루며 원문을 모델 출력·새 보고서·감사 기록으로 확장하지 않는다. 현재 loopback의 LOCAL_SELF_REPORTED 검토를 인증된 분석가 권한으로 바꾸지 않으며 그 인증/복원 기능은 별도 미완료로 남는다.

06정책451–454행에서 FF1/FF3-1 FPE는 후속 PROPOSED다. 세션 토큰/AES-GCM 사용을 암호학적 FPE 구현완료로 부르지 않는다. 원문 가명화와 해시·암호화를 구분하며 해시만으로 짧은 PII의 익명성이 보장된다고 하지 않는다.

출력은 Secret·새 원시 PII·스키마/근거를 첫 보존과 UI 전달 전에 확인하고 검사 오류는 fail-closed로 처리한다. 어떤 출력 MASK/폐기든 실제 출력/전송 hash와 후속 검토 대상의 동일성을 명시한다. 마스킹으로 인용·관측 의미가 달라지면 기존 AI 검토를 그대로 재사용하지 않는다.

## 재사용과 구현 한계

현재 [context.py](../../analyzer/ai/context.py)의 보수적 패턴 억제, 기존 strict JSON·field allowlist·입력 hash·근거/RAG ACL·모델 identity·예산/동시성 검사를 재사용할 수 있다. 조치 전용 PolicyValidator는 프롬프트 DLP 판정이 아니다. 현재 저장소에는 별도 AIGateway/DLP/PromptGuard/6PII·20Secret tokenizer 구현이 확인되지 않았다.

읽은 host 설치 metadata에는 cryptography가 있고 AESGCM export를 확인했지만 실제 암호 동작을 시험하지 않았다. Presidio/spaCy/전용 tokenization 설치를 확인하지 못했으며 이 후보는 설치·의존성 버전 변경을 승인하지 않는다. 표준 정규식·체크섬·엔트로피·Unicode 도구가 있다는 사실도 NER·난독화/다국어 주입·전 유형 탐지 품질의 구현 증거가 아니다.

## 필요한 후속 확인

구현 묶음 완성 후 필요한 영향 범위만 검사한다. 이 문서 작성 중 시험·모델·VM·서비스·외부 요청은0이다.

1. 6PII 하위 유형/20Secret별 합성 양성·정상 음성·마스킹/차단·개인키 multiline·상충/겹침·PII4/5 경계. 기대값은 native 결과를 보기 전에 고정한다.
2. 정상 구조화 보안 metadata·근거 ID·CVE/IP/버전/시각은 불필요하게 MASK/BLOCK하지 않고 null/역할·인용을 유지하는지 확인한다.
3. 입력 거부 시 provider 호출/예산 소비/새 원문 파일0, 출력 거부 시 실제 실행 지표·고정 사유·원문 비보존, scanner 불가용·오류 반사 방지를 확인한다.
4. 실제 전달된 sanitized prepared/payload SHA·정책 version·모델 proof·출력/검토 결속, 중복/동시 생성 제한, 기존 초안/ACCEPT/FAIL·보고서/원본 hash 보존을 확인한다.
5. 토큰맵/키 수명 종료·새 파일/로그/이벤트에 원문·복호 맵이 없는지 확인한다. 별도 인증/NER/인라인 gateway/WORM·성능을 실행하지 않았다면 해당 범위는 미인수로 남긴다.

이 확인을 위해 실제 개인정보·실제 Secret·public 공격·새 VM·모델 업그레이드나 원문 저장/재조회 인수를 추가하지 않는다. 실제 모델 확인은 별도의 구체적 실행 범위가 정해진 경우에만 수행하며 이 후보가 새 모델 호출을 승인하지 않는다.

## 선택 후 적용과 원복

A가 명시 승인되면 별도 승인 ADR-020에 선택·대체할 문서 표·날짜를 기록하고, 그 뒤 필요한 구현계획/LLD의 해당 부분만 정정한다. B면 후보/issue를 미결정으로 유지하고 공통 기록 보호의 후행 구현만 별도로 기록한다. 이 문서에서 승인문서를 미리 고치거나 코드에 A를 적용하지 않는다.

어느 경우에도 모델/VMware/고정 버전·주소/방화벽·원천 계약·정식 gate는 유지한다. 새 입력/영수증 형식과 구 reader의 호환성을 기록하고 기존 자료를 삭제/덮어쓰기해 원복하지 않는다. 검사 불가용을 무검사 전송으로 원복하지 않는다. Core 수집·기존 사건·업무·보고서는 AI 보호 실패와 독립적으로 제공한다.

## Current Result

Status: **DRAFT / 정책 선택 미승인**. A 권고는 결정이나 적용이 아니다. 새 기능 PASS0·새 시험0·모델/VM/서비스/API/외부 요청0. 이 후보와 관련 issue 외 기존 문서·소스·설치·원장·옛 증거·FAIL·상태 수정0, stage/commit/push0.
