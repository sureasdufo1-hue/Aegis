# EV-INTEL-018

Evidence ID: EV-INTEL-018

Requirement: 표준 관제의 보존 관측 업무를 자산·관련 사건·근거 기반 실제 AI 초안·로컬 검토·질문·보고서로 연결

Design: [묶음B 계획](../../docs/04-deployment/OPERATIONAL_SOC_INTELLIGENCE_DELIVERY_PLAN_2026-11-28.md), [보존 관측 인텔리전스 계약](../../docs/03-design/RETAINED_OBSERVATION_INTELLIGENCE_2026-11-28.md), [표준 실행](../../docs/04-deployment/STANDARD_EXECUTION_AND_DEPLOYMENT.md), 승인 ADR-013/019

Implementation Phase: 기존 관측 접수 위의 자산 인텔리전스·승인 모델 조사 흐름 연결. 정식 전체 release gate와 별도.

Test: 순수 영향 검사, 실제 보존 관측 API/화면, CLI 소유 고정 모델 1회 생성, 로컬 자기기재 검토, UNKNOWN 질문 2개 저장, 보고서 내려받기/API byte 대조, 모델 없는 새 프로세스 재조회

Scenario: operational-observation-intelligence-20261128-01. EV-INTEL-017의 정상 웹 INFO 접수 업무를 사용. 새 공격·원천 실측 admission·침해 성공 시험 아님.

Timestamp: 실제 관측 2026-11-28T14:05:20.203592+0000; 모델 소유 서버 기동 14:44:48.0569249Z; 모델 출력 후 proof 관측 14:48:46.306542Z; 로컬 검토 23:49:31 KST; 업무 revision2 저장 14:50:01.993487Z; 표준8878 화면 재열기 23:53:35 KST. 시계 동기화나 현재 자산 신원은 추정하지 않음.

Component: 기존 VMware/IDS/Wazuh 기준 유지. Host bootstrap·WorkStore·등록 자산·고정 KEV·기존 reviewed retriever·승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·로컬 review·보고서.

Expected: 미검토 관측은 미검토로 유지하며 주소 후보·과거 참고·KEV/지식을 분리한다. 실제 모델 원문과 별도 검토/질문을 보존하고 종료 후 모델 없이 다시 읽는다. HTTP는 모델/경로/원천 facts를 선택하거나 조치를 실행하지 못한다.

Actual: soc-victim 주소 후보1개·과거 사례3개만 연결, 다른 생산자의 Debian/patch 자료 병합0. 현재 자산 CVE 근거 미제공·INFO SID에 적용되는 검토 지식0. native 요청1회/131.7초/HTTP200, 실제 입력1546·출력317tokens, O1 요약·질문2개·제공된 미확인 문장2개. CUA에서 LOCAL_SELF_REPORTED ACCEPT와 메타데이터 범위를 명확히 한 수정 의견을 별도 기록했다. 원 모델 초안 SHA 유지. 질문은 UNKNOWN2개이며 원 업무1→2 개정만 추가. 13,395B 브라우저 다운로드와 API UTF8/SHA 동일. 소유 모델25236 종료 후11434 listener0, 새 no-model 프로세스와 표준8878 PID23816에서 동일 초안/검토/질문/보고서와 안정된 인텔리전스 hash를 다시 읽었다. 화면의 생성 버튼은 비활성이다.

Result: **PASS — 이 한 보존 관측의 인텔리전스·실제 초안·로컬 검토/질문/보고서·모델 없는 재열기 범위만**. 원천 승인·자산 동일성·제품 영향·침해·모든 모델 출력·positive native 지식 인용·전체 E2E/Release 판정이 아니다.

PCAP: 새 capture/replay/carving0. AI는 PCAP·HTTP 본문·서버/DB 로그를 직접 분석하지 않았다. 원문 요약의 ‘TCP 패킷 전송됨’ 표현을 보존하고, 검토자가 접수 메타데이터 범위라는 수정 의견을 별도로 남겼다.

Rule: 탐지 규칙 변경0. Suricata INFO SID2034636/rev2, Wazuh100100을 기존 접수값으로 사용.

Incident: source_origin NOT_VERIFIED, accepted=false, incident_verdict UNRESOLVED, source_binding UNAVAILABLE 유지. work50b41d07-a8ae-4058-805e-4ccac64b38cb. 원천/AI 검토/업무 상태/운영 승인 분리. 자동 조치·승인 요청0.

ATT&CK: 신규 매핑 없음. INFO 서명으로 기법·공격 성공을 추론하지 않음.

Git Commit: main / 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. 이번 stage·commit·push 없음.

[선별 실제 결과](summary.json), [실제 초안과 별도 로컬 검토](briefing-reviewed.json), [private 증거 SHA](artifact-hashes.json), [실행 기록](../../docs/04-deployment/OBSERVATION_INTELLIGENCE_EXECUTION_2026-11-28.md)을 따른다. 원 native 요청/응답·전체 보고서·복구 사본·초기66FAIL은 private runtime에 보존한다. 수정 후 영향109검사와 후행 캐시/CLI24검사는 서로 겹치므로 합산하지 않는다. 외부 PTY shell 종료코드1도 보존하며 CLI0 종료로 주장하지 않는다. 별도 runtime 영수증의 PASS는 소유 lifetime/cleanup에 한정된다.

이전 업무 원12개 records·다른2업무 전체 이력·기존 AI review 파일·EV-INTEL-017·승인 모델 lock·정식 gate 원장 SHA를 보존했다. 정식 gate9 PASS/5 BLOCKED와 이전 FAIL을 변경하지 않는다. 전체는 IMPLEMENTATION IN PROGRESS다. 다음은 조사 결과의 플레이북·탐지 개선 후보 연결이며 운영 적용과 재시험은 별도다.
