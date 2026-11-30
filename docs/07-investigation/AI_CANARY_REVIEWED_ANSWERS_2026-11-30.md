# Canary 보존 관측의 조사 답변

업무: `4530f2e9-048a-41b8-9db6-fddf3fb061f5` / 개정2. 원천 NOT_VERIFIED·침해 UNRESOLVED. 이 문서는 로컬 조사 기록이며 실제 비밀 유출·침해·운영 승인이나 RAG 지식 등록이 아니다.

## 사용한 근거

O1은 업무에 보존된 Canary 감사 metadata다. 원천 맥락 SHA-256은 `a562061d577edc2c08f3bb7ff4597b23322e6b1f48a0394722928bbd1cebe906`이다. Wazuh100136/level10·AI_DECEPTION_CANARY_LEAK, Manager1796044330.145955·수신2026-11-30T13:12:10.488+0000, Canary SHA-256 `44ca38d340e6e5c2732fb5333c4b2120ffa7999a3037c6e2e755613928334fd3`, 모델 실행 감사 기록true가 포함된다.

이는 보존 필드의 내용이다. 원천 발생 시각·Agent·통신 주소·HTTP 결과는 이 맥락에 없다. 모델 실행 감사true는 현재 모델 상태나 새 브리핑 실행의 증명이 아니다. Canary 자체는 합성 경계 표식이며 입력 합성 표식 미관찰을 원천 실측 승인으로 바꾸지 않는다.

## 채택한 질문과 답

초안 SHA-256 `ba07461068f4c990aa64b672edc7d01c1a0336cc401fca91b5eb82706cd8f99a`, 로컬 ACCEPT 검토 `ce85bb46-230b-45f3-9520-8178b2cec24e`에 결속된다. 이전 비문 초안·REJECT와 중간 실패3건은 유지한다.

| 질문 | 저장 상태 | 판단 범위 |
|---|---|---|
| 보존된 Canary 출력 경계와 감사 메타데이터는 어떤 정보를 제공하고 있습니까? | EVIDENCE_RECORDED | O1의 검사 분류·수신 시각·해시·실행 감사 주장을 인용했다. 실제 영향이나 현재 실행의 검증 성공이 아니다. |
| 보존된 Canary 출력 경계 metadata는 실제 비밀 유출이나 서비스 침해를 증명할 수 있습니까? | UNKNOWN | 이 metadata만으로 입증할 수 없다. 실제 비밀 존재·노출 범위·클라이언트 수신·서비스 영향은 미확인이다. |

두 답의 인용은 O1뿐이다. 별도의 HTTP 응답·클라이언트 미노출 기록·실행 영수증·실제 영향 자료를 대조해야 하며, 제공되지 않은 자산·주소·제품/버전을 추정하지 않는다. UNKNOWN을 비침해나 오탐으로 바꾸지 않는다.

## 플레이북 개선 연결

후보 `6a3367fb1fac0c3fb506d4b54868022b33baa0e68656e806a2fcef1c7e743f6e`는 두 답과 현재 검토에 결속된 PLAYBOOK_UPDATE다. PROPOSAL_ONLY·applied=false·지식 승격false·조치0·승인요청0이다.

대상은 기존 `playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md`의 저장 답 연결·향후 비교 절차다. 후보가 요청하는 보충은 요청별 Canary 경계 검사와 실제 비밀/침해 근거를 분리하는 것이다. 기존 문서 SHA `6a892e30af61ac9a54caffd229cc888b4bb17df09132e927a321752ec30a9ba6`를 유지했고 실제 문서 적용·탐지 변경·재시험 PASS로 처리하지 않았다.

실행과 증거는 [후속 연결 기록](../04-deployment/AI_CANARY_REVIEWED_FOLLOWUP_EXECUTION_2026-11-30.md)을 참조한다.
