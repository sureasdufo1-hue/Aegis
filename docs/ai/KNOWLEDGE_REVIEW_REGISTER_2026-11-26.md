# KR-20261126-01 — 실측 기반 지식2문서 검토·등록

검토자: **Codex 증거 대조 검토(사용자 위임)**. 검토 유형: AI agent의 문서·보존 근거 대조. 사용자가 지식2문서의 검토·등록을 요청했고, 별도 응답에서 **30일** 유효기간을 선택했다. 사람 분석가의 추가 서명·관리자 개인키 서명·tenant ACL 인증을 받았다고 표시하지 않는다.

범위는 **보존 사례의 읽기 전용 조사 참고 지식**이다. 새로운 탐지·침해 판정·공식 ATT&CK 매핑·튜닝·운영 조치를 승인하는 기록이 아니다.

| 등록 ID | 원천 사례·검토 내용 | 등록 문서 |
|---|---|---|
| `web-marker-packet-context` | web-sql-20261125: 승인된 HEAD 표식의 BENIGN과 의도한 탐지,66B ACK/payload0 첨부와 전체 요청, SQL 성공/T1190 매핑의 미확인 구분 | [웹 패킷 문맥](../06-detection/knowledge/WEB_MARKER_PACKET_CONTEXT_V1.md) |
| `diagnostic-classification-boundary` | diagnostic-20261124: ICMP3건의 BENIGN 트래픽과 당시 Wazuh100101/T1046 분류 FALSE_POSITIVE를 분리. 현재 배포/튜닝 효과·원사건 분석가명은 추정하지 않음 | [진단 분류 경계](../06-detection/knowledge/DIAGNOSTIC_CLASSIFICATION_BOUNDARY_V1.md) |

## 검토와 원천의 경계

웹은 EV-ANALYSIS-005의 명시적 후속 판정과 EV-PCAP-005·EV-E2E-006의 제한된 실측을 대조했다. 초기 캡처 당시 UNRESOLVED 기록을 수정하지 않았고 후속 BENIGN을 과거 모든 경보로 일반화하지 않았다. 진단은 EV-ANALYSIS-003의 metadata·summary·event/document 연결을 대조했다. 다른 SYN 탐색 행동에만 적용된 T1046을 정상 ICMP에 옮기지 않았으며 별도 튜닝 재시험의 수치를 이 baseline에 붙이지 않았다. 서로 독립된 agent의 읽기 검토에서도 새 차단 문제를 발견하지 못했다.

문서 전체 bytes·SHA·revision과 검토에 사용한 원천6파일의 SHA는 [고정 catalog](reviewed-knowledge-2026-11-26.json)에 기록했다. 원천 pin은 이번 검토의 이력이며 매 검색 때 전체 원천/현재 SIEM을 다시 검증했다는 뜻이 아니다. RAG는 등록된 지식 문서 원문 bytes를 매 조회 다시 확인한다. catalog는 코드의 publication SHA에 결속하며 임의 파일 탐색·자동 승인·원본 수정은 하지 않는다.

## 유효기간·검색 범위

- 검토·효력 시작: `2026-11-26T02:46:44.140473Z`(KST11:46:44).
- 만료: `2026-12-26T02:46:44.140473Z`(KST11:46:44). 사용자 선택30일을 적용했다. 자동 연장하지 않는다.
- 전체 등록 조회 scope는 `retained-case-analysis`다. 특정 사건의 모델 입력 준비에는 해당 case ID를 지정해 문서1건으로 좁힌다. 다른 사건이나 전역 등록 scope를 사건별 준비에 잘못 사용하면 거부한다.
- 기본 `KnowledgeStore()`는 여전히 승인 문서0개다. 기존 앱이 이 catalog를 명시적으로 선택하고, catalog 오류·원문 변조·만료/접근 불일치 때 해당 지식을 사용하지 않는다. 승인 표시·관련도 점수·SHA는 원천의 진실성이나 관리자 인증·전체 ACL 인수의 증명이 아니다.
- 해당3파일의 Git text 변환을 끄고 정확한 등록 bytes를 보존한다. 내용 변경 시 새로운 검토와 publication pin 갱신이 필요하다.

## 실제 모델 연결 준비

[기존 provider 연결 명세](../04-deployment/LOCAL_MODEL_CONNECTION_PREPARATION_2026-11-26.md)·[비실행 JSON](local-model-connection.preparation.json)을 사용한다. `prepare_reviewed_case()`는 provider를 선택·조회·호출하지 않고 허용된 사건 facts와 해당 지식 인용을 JSON 입력으로 준비한다. 이 결과는 모델 실행 승인이나 분석 결과가 아니다.

모델/runtime 권위·정확한 버전/태그·manifest와 weight digest·실제 서버/호스트 자원은 별도 확인 전 **BLOCKED/NOT VERIFIED**다. 실제 모델 설치·pull·기동·추론·자동 조치와 VMware·고정 버전 변경은 이번 등록에 포함하지 않는다.
