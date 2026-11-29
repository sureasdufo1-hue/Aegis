# ADR-020 — 실제 AI 호출 검사 정책의 PII·Secret 기준 정합화

Date: 2026-11-29, Asia/Seoul  
Status: **APPROVED — A안**  
Decision authority: 사용자의 명시 응답 “A안 승인: PII MASK·Secret 20종 BLOCK (권고)”  
Issue: [DESIGN-ISSUE-014](DESIGN-ISSUE-014-AI-INSPECTION-POLICY.md)  
Review: [후보020](ADR-CANDIDATE-020-AI-INSPECTION-POLICY.md)

## 결정

[06_AI_SECURITY_POLICY](06_AI_SECURITY_POLICY.md) §20–21의 명시 목록과 행동을 정합 기준으로 채택한다. 구현계획 §51의 다른6개 구분·일부 Secret MASK 예시와 LLD의 다른 패턴 목록은 이 결정으로 대체한다. 구현계획 §52의 “정책서의6PII/20Secret 전체 등록” 요구와 일치시킨다.

| PII 범주 | 하위 유형 | 기본 행동 |
|---|---|---|
| PII-001 | 주민등록번호 / 외국인등록번호 | MASK |
| PII-002 | 휴대전화 / 유선전화번호 | MASK |
| PII-003 | 이메일 | MASK |
| PII-004 | 신용카드 번호 | MASK |
| PII-005 | 은행 계좌번호 | MASK |
| PII-006 | 여권번호 / 운전면허번호 | MASK |

한 요청에서 PII 항목5건 이상이면 MASK 대신 BLOCK한다. 같은 범주·같은 값의 서로 다른 위치는 별도 occurrence이며 한 위치의 중첩 탐지는 하나로 센다. 정확한 요청 projection과 범위는 실제 전송 준비 단계에 결속하고 표시용 참조 복사본을 요청 분모에 임의 합산하지 않는다.

Secret은 아래 정확20종 **모두 BLOCK**한다. 원문을 요청·응답·감사·로그·이벤트·토큰맵에 새로 저장하지 않는다.

1. AWS Access Key
2. AWS Secret Key
3. GCP Service Account Key
4. Azure SAS Token
5. OpenAI API Key
6. Anthropic Key
7. HuggingFace Token
8. Cohere Key
9. RSA Private Key
10. OpenSSH Key
11. PGP Private Key
12. GitHub PAT
13. GitLab Token
14. Slack Webhook URL
15. Slack Bot Token
16. JDBC Connection String
17. PostgreSQL Password
18. Redis Auth
19. JWT Signing Key
20. 일반 password 문자열

과거 LLD의 GCP API/Stripe/SendGrid/Telegram 예시를 위 목록의 누락 항목 대신 집계하지 않는다. JWT bearer token과 signing key처럼 다른 대상을 같은 항목으로 재명명하지 않는다. 추가 보수적 탐지는 별도로 설명하며20종 전체 지원/정확도 분모에 혼입하지 않는다.

## 실행 불변 조건

- 입력은 budget 예약·실제 모델 전송·원문 기록 전에 검사한다. 입력 거부는 NOT_DISPATCHED·모델 실행false·예산0과 기존 cache head/초안/검토 보존으로 구분한다.
- 검사 오류/불가용은 fail closed다. MASK 준비·토큰화가 불가용한 상태를 MASK 성공이나 무검사 전송으로 처리하지 않는다.
- MASK는 준비 복사본에 적용해 실제 전송 projection·schema/선택지·정책 version과 새 input/payload hash를 결속한다. 확정된 prepared/payload를 wrapper에서 몰래 고치지 않는다. typed ID·주소·시각·source/reference SHA는 원천 신원을 유지한다.
- 승인된 토큰화는 메모리의 암호화된 세션맵을 사용한다. FF1/FF3 FPE 완료로 표현하지 않는다. 원문 복원 권한·세션 종료·민감 출력/실패 처리와 원문 비보존을 각각 확인한다.
- 출력은 첫 기록·호출자 반환 전에 검사한다. 거부 시 이미 일어난 dispatch/응답/확인된 완료 여부를 정확히 기록한다. 민감한 예외 문자열·매핑/복호 키·원문은 새 영수증에 넣지 않는다.
- 미래 owned runtime 영수증은 원문 대신 bytes/SHA·고정 처리 metadata를 기록한다. 과거 봉인 raw 영수증·원 source/input/draft/proof/review hash·이전 FAIL은 수정/삭제하지 않는다.

## 범위와 후속 인수

이 결정은 문서 충돌을 해결한 승인이다. 코드·Presidio NER·의미 유사도·인라인 gateway8080·직결 우회 차단·JWT/RBAC·WORM/SIEM 감사·정량 성능·실제 마스킹 왕복의 구현/인수 결과가 아니다. 패턴 검사 구성요소만 있으면 그 지원 범위를 명시하고 나머지는 미인수로 남긴다. 현재 고정 모델·VMware/망/제품 버전·기존 원천/판정/AI 검토/운영 승인 분리·Core 생존 조건은 유지한다.

관련 회귀는 후보020의 필요한 확인 목록을 따른다. 기존 과거 입력은 새 정책이 검토했다고 소급 표시하지 않으며, 실제 전송 이후 실패를 이전 ACCEPT로 자동 복귀시키지 않는다. 원복은 이전 원문/미검사 전송을 다시 켜는 방법이 아니라 AI 생성을 비활성화하고 기존 관제·업무·보고서를 제공하는 방식이다.
