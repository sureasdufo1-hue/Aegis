# EV-INTEL-033 — 관측 원천 기반 브리핑·실행 구간·오프라인 참고

Evidence ID: EV-INTEL-033  
Requirement: 원천 근거/의미 품질/AI 검토/운영 승인 분리, 숫자 성능 관측, 기존 조사 환류·보존  
Design: 승인 VMware·고정 모델/버전, ADR-020, 기존 관측/검토/보고서 계약  
Implementation Phase: 비인증 명시 생성의 compact source-ID·두 모델 질문·실행 구간·기존 조사 참고 연결  
Test: 첫447 PASS/16 FAIL(실제 consumer 결함11·Snort 주석 시험 fixture 불일치5)·분리 소스05 실패 보존; 최종 분리 소스132 PASS와 별도 subtest9 PASS/실패0  
Scenario: 기존 미검토 SSH SYN 빈도 관측1건의 실제 모델 요청1회, 두 기존 업무의 Snort 오프라인 참고 조회  
Timestamp: 2026-11-29 KST; 실행 착수04:19:24Z, 보존 감사04:32:40Z, 배포 후 조회04:33:42Z  
Component: 관측 generator·정책별 cache/feedback·숫자 성능 helper·검토 저장기·관제 UI/보고서  
Expected: 원천 사실과 모델 질문을 구분하고 기존 초안/검토/FAIL을 보존하며 새 출력의 품질·시간을 실제 측정  
Actual: 실제 요청은 COMPLETED_OUTPUT_REJECTED / OBSERVATION_AUTH_QUESTION_INVALID, 새 초안·검토0. native120652.4443ms, 요청·응답120786.0541ms. 보호11/cache9 동일, 두 참고 카드·실패 상태/API·보고서 확인  
Result: **FAIL — 실제 새 질문 출력 수용·15초 SLA**. 회귀·보존·조회 연결의 한정 PASS와 구분  
PCAP: 새 수집/공격0; EV-SNORT-011의 보존 runtime PCAP prefix를 별도 오프라인 참고로 연결  
Rule: 이번 AI 경로의 운영 Suricata/Wazuh 규칙·조치 변경 없음. Snort 대응2규칙의 실제 반영·오프라인 결과는 EV-SNORT-011 별도 범위이며 같은 사건/패킷 결속 미입증  
Incident: 원천 NOT_VERIFIED·승인 경보 제외·침해 UNRESOLVED 유지. SYN/POST 빈도를 인증 실패나 침해로 승격하지 않음  
ATT&CK: 새 매핑 없음  
Git Commit: 이 문서를 포함한 전달 commit; SHA는 Git 이력 참조

[공개 요약](summary.json)·[소스 해시](source-hashes.json), [실행 기록](../../docs/04-deployment/OBSERVATION_GROUNDING_PERFORMANCE_EXECUTION_2026-11-29.md)과 [Snort 실행](../../docs/04-deployment/AUTH_SNORT_COUNTERPART_EXECUTION_2026-11-29.md)을 따른다. private 원문·credentials·모델 출력은 이 공개 metadata로 복사하지 않는다.

원천 요약 S1·미확인 U번호는 서버가 제공한 문장으로 해석한다. 두 질문/이유만 모델이 작성하며 고정 질문이나 앱의 수정 문장으로 대체하지 않는다. 기본 순수 prepare 및 기존 인증 입력·ACCEPT는 유지했다. 새 모드 cache/개선 후보는 canonical SHA·정책 marker·입력/검토/질문/답변·플레이북 핀 검사를 모두 통과해야 한다.

실제1회는 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/8192, 입력1837tokens·생성273tokens였다. 적재4316.369ms, 입력 처리66239.778999ms, 생성50076.539ms다. numeric AVAILABLE은 metadata 가용성이며 품질·SLA PASS가 아니다. compact request10060B는 legacy10004B보다56B 커 입력 압축·속도 향상을 주장하지 않는다.

원문 비저장 때문에 정확히 어느 질문 세부 조건이 실패했는지는 **NOT VERIFIED**다. 당시 두 질문의 `\?$` schema는 이미 있었다. 물음표 schema 누락을 원인으로 단정하지 않는다. 새 FAILED head만 기록했고 추가 요청·자동 재시도·GPU 설정 변경·새 검토0이다. 소유 서버 exit1/cache 보존, 후행11434 listener0이며 정상 exit0으로 표현하지 않는다.

실제 IAB/API는 두 Snort 참고 카드와 생성 실패를 표시했다. 선택 SID0/1과 HTTP 전체 경보1/2를 구분한다. `SAME_RULE_REVISION_OFFLINE_REFERENCE`는 같은 사건·패킷 증명이 아니며 기존 AI 입력/출력/검토에도 포함되지 않는다.

기존 보호11파일/cache9파일·인증 ACCEPT·자산 all 보고서82539B/SHA `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`를 보존했다. 기존 loopback8878 콘솔은 같은 설정으로 재기동했고 모델 NOT_REQUESTED다. 정식10 PASS/4 BLOCKED와 runtime-gates SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`는 그대로다. 전체 **IMPLEMENTATION IN PROGRESS**이며 [EV-INTEL-032 FAIL](../EV-INTEL-032/metadata.md)을 덮어쓰지 않는다.
