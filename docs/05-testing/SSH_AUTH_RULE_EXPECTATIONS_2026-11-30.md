# SSH 인증 시험의 규칙 기대값 정정

기준은 실행 중인 Wazuh4.14.7 Manager의 `/var/ossec/ruleset/rules/0095-sshd_rules.xml`이다. 실제 SHA-256은 `4c360a2693ded4dc272ff91d83e411a674bb185b52b7b6b480f81afe71b3b430`으로 기존 reader pin과 일치한다. 규칙·버전·서비스를 변경하지 않았다.

| 규칙 | 설치된 level | 관측 의미 | 이번 수집 지원 |
|---|---:|---|---|
| 5710 | 5 | 존재하지 않는 사용자 로그인 시도 분류 | 기존 FAILURE metadata 경로에 추가 |
| 5715 | 3 | 인증 성공 분류 | 유지 |
| 5716 / 5760 | 5 | 인증 실패 분류 | 유지 |
| 5712 | 10 | 5710의 동일 소스 반복 상관, frequency8/timeframe120/ignore60 | 단일 실패 metadata로 환산하지 않음 |
| 5720 | 10 | 5716의 동일 소스 반복 상관, frequency8 | 단일 실패 metadata로 환산하지 않음 |

frequency 속성의 숫자와 실제 처리 로그 수·SSH 시도 수는 같은 개념이 아니다. 정확한 상관 경계는 별도 고정 사례로 확인해야 한다. 예를 들어 한 인증 시도에서 여러 로그가 나올 수 있고, 기존 상관 상태와 파생 규칙도 영향을 줄 수 있다.

기존 TC-CORE-002의 ‘잘못된 비밀번호5회 → 5710 brute force’는 사용자 유형과 단일/반복 분류를 혼동한 기대값이다. 정상·단일 실패·반복 실패 양성 범위를 유지하되 각각의 입력·기대 규칙·상관 조건을 구분했다. 이번 수정은 전체 인증 시험 범위를 단일 실패 시험으로 줄이는 결정이 아니다.

## 이번에 확인한 것과 남은 것

- 고정 합성 텍스트를 실제 Manager logtest에 넣은 정상 대조1행은5715/3/sshd, 비존재 사용자 대조5행은 각각5710/5/sshd였다. 운영 SSH를 수행하거나 auth.log에 주입한 결과가 아니다.
- 다섯 분류가 나왔다는 사실을 다섯 인증 시도·무차별 대입 성공·침해·자동 ATT&CK 판정으로 바꾸지 않는다. native rule의 ATT&CK metadata도 조사 판정과 별개다.
- 계정 원문·full_log를 내보내지 않는다. native decoder의 srcuser를 dstuser나 인증된 계정 신원으로 대체하지 않는다. dstuser가 없으면 user_ref는 미제공으로 남긴다.
- 실제 SSH·Agent·Indexer·UI의 같은5710 이벤트, 사전 고정한 반복 실패 양성 상관, 전체 auth catalogue와 Core 게이트는 이번에 인수하지 않았다.

실제 실행과 실패 보존은 [배포 기록](../04-deployment/AUTH_RULE_CLASSIFICATION_EXECUTION_2026-11-30.md)을 참조한다.
