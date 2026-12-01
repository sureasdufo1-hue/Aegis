# v2.0 마감 실행 기록과 남은 작업

2026-11-30 KST. 사용자 선택은 **Option A / 경로 1**이다. ANALYSIS·TUNE·E2E·PORTFOLIO를 마감하고 v2.0을 확정한 뒤 v3.0의 기만·AI Canary를 구현한다. 현재 릴리스는 미확정이다.

## 이번에 적용한 수정

- 포트폴리오 생성기의 호스트·패킷 전달 설명을 VMware 환경에 맞췄다.
- 보고서의 게이트 수를 고정된 성공 문구 대신 실제 evaluator의 14행에서 집계한다. 선언·참조 파일 검토 수치이며 실행한 시험 수가 아니다.
- 일부 게이트가 BLOCKED여도 구현 자체는 IN PROGRESS로 표시한다. 게이트의 FAIL/BLOCKED·미확인 릴리스 승인은 그대로 보존한다.
- 최종 평가서의 잘못된 “15개 전수 통과” 표를 현재 10 PASS/4 BLOCKED로 정정했다. 과거 설계·예시·전체 완료 서술은 현재 실측으로 사용하지 않도록 두 보고서 첫머리에 표시했다.
- 원 `runtime-gates.json` 및 과거 실패·실측 원문은 수정하지 않았다. 이 작업으로 새 runtime PASS를 만들지 않는다.

## 이번 실제 실행

`scripts/run_ai_gateway.py`에 `--port`를 추가했다. 기본8080과 고정 bind127.0.0.1·TLS1.3·인증은 유지한다. 8080은 조회 당시 PID4612/TNSLSNR.EXE가 점유해 그대로 두고, 시험은 명시한18080에서 수행했다. 실행 예시는 `python scripts/run_ai_gateway.py --config C:/OPERATOR_PRIVATE/gateway.json --port 18080`이다.

기존 시험 신뢰 구성·CA/인증서를 사용하고 모델은 구성하지 않았다. 새 로컬 감사 파일에 기록했으며 기존 감사 파일은 변경하지 않았다. `/v1/prompt/inspect`의 정상 합성 입력은200/ALLOW, 주입 합성 입력은403/BLOCK이었다. 실제 TLS 요청이며 입력 출처는 SYNTHETIC_TEST_INPUT이다. 감사6건의 backend_attempted/backend_response_received/model_executed는 모두false였다. 이 검사 API는 모델을 호출하는 chat 경로와 다르므로 실제 모델 backend에 대한 우회 불가 증거로 확대하지 않는다.

측정한 전체 요청 시간은 정상2378.671ms·주입2077.081ms였다. 연결 비용·이름 해석·HTTP 왕복을 포함하며 검사 함수만의 지연과 구분한다. **50ms 조건 충족을 주장하지 않는다.** 감사→SIEM 전달도 미확인이다. 따라서 전체 TC-E2E-002는 미인수다.

최초 잘못 지정한 `/v1/inspect` 요청2건은404였다. 이 호출 오류·원 FAIL 영수증을 보존하고 정확한 소스 경로에서 위 두 결과를 새로 확인했다. 새 서비스는 Ctrl+C 후 세션 종료(exit1)를 관측했고18080 리스너가 없음을 확인했다. 정상 종료코드0으로 바꾸어 기록하지 않는다.

보고서 회귀21건과 Gateway 구성/포트 회귀21건은 별도 합성 소프트웨어 시험으로 통과했다. 재실행한 보고서21건을 중복 합산하지 않는다. 네 소스/시험 파일의 Ruff는 통과했다. [EV-V2-001](../../evidence/EV-V2-001/metadata.md)에 native 결과와 원본 해시를 연결한다.

## ANALYSIS: 기존 조사에서 닫힌 판단과 남은 주장

| 사례 | 재사용할 근거 | 이미 기록된 결론 | 별도로 남겨야 할 사항 |
|---|---|---|---|
| RECON-CASE-20261124-01 | [정찰 조사](../07-investigation/RECON_CASE_INVESTIGATION_2026-11-24.md), EV-ANALYSIS-003 | 승인 SYN 활동 BENIGN, 실제 다중 포트 관측의 T1046 | 전체 공격 catalogue·침해 성공·전체 AI/E2E가 아님 |
| diagnostic-20261124 | [EV-TUNE-002](../../evidence/EV-TUNE-002/metadata.md) | 유효 진단 이벤트와 잘못된 Wazuh 정찰 분류를 구분; 오분류3→0·정보3→3·SYN1→1 | 이 표본을 전체 workload의 오탐률로 확대하지 않음 |
| web-sql-20261125 | [웹 조사](../07-investigation/WEB_MARKER_CASE_INVESTIGATION_2026-11-25.md), EV-ANALYSIS-005 | 승인 무해 HEAD 표식의 BENIGN; 같은 흐름 PCAP/EVE/Snort/SIEM 연결 | SQL 실행·서버 침해는 입증하지 않음 |
| INV-AUTH-20261129-01 | [호스트 인증 조사](../07-investigation/INV-AUTH-20261129-01.md), EV-INTEL-021 | 시험 활동 BENIGN, 단일 실패 분류 정확, 침해 UNRESOLVED | 호스트 로그 조사에 미수집 PCAP/EVE를 만들어 붙이지 않음; 전체 auth catalogue가 아님 |
| ELK 웹 업무 af72c23f-57de-4b03-b0ca-501bcd32a12d | [실제 조사·보고서 연결](../04-deployment/ELK_WEB_INVESTIGATION_EXECUTION_2026-11-30.md), EV-ELK-012/013/015 | 개정2 WAITING, 원천 NOT_VERIFIED, 침해 UNRESOLVED; Manager/EVE/ES 근거는 별도 메모 | 정상 원복 재시험은 미완료; 복구 ONLINE26으로 원 실행 BLOCKED를 덮지 않음 |

이 표는 기존 판정의 추적 연결이다. 대표 사례 5행을 전체 ANALYSIS의 새 분모로 정하지 않는다. UNKNOWN/UNRESOLVED를 허용하되, 해당 조사에 없는 동일 패킷·자산 신원·침해·모델 성능을 주장하지 않는다.

전체 요구와의 대응은 [기존 요구 대조](ANALYSIS_REQUIREMENT_COVERAGE_2026-11-29.md)의 TEST 22개·IT-01~08·NEG-01~13·TC-E2E-001~007을 유지한다. 이 중 자동 상관·모델·권한·집행의 미완료를 조사 문서만으로 충족시키지 않는다.

## TUNE: 해결된 이력과 실제 잔여

원장에 남은 `NOT CREATED`는 2026-11-28 발행 당시 기록이다. 실제 commit `0d0449ff7f0be6623ba7d6f0843f8ecf67cddb1e`에는 Wazuh100101 범위 축소와100121 정보 분류가 들어 있다. 이번에도 Git 객체를 확인했다. [후행 소스 정합화](CORE_ACCEPTANCE_RECONCILIATION_2026-11-29.md)와 함께 읽는다.

기존 진단 튜닝을 다시 구현할 필요는 없다. 남은 것은 전체 조사·튜닝 대상의 명시 대응과 적용한 규칙의 정상/대상 결과 연결이다. 정확한 단일 인증 실패를 오탐으로 바꾸거나 변경할 이유가 없는 규칙에 튜닝을 추가하지 않는다.

## E2E: 실제 실행으로 닫을 항목

| 시험계획 ID | 필요한 전체 결과 | 기존 개별 결과로 대신할 수 없는 것 |
|---|---|---|
| TC-E2E-001 | 같은 run의 탐색→EVE/색인→15분 상관 인시던트→AI5항목/T1046→UI·15초 미만 측정 | 서로 다른 날짜의 PCAP·AI 출력 합치기 |
| TC-E2E-002 | 실제 gateway 주입403·backend 도달0·보안 이벤트/감사→SIEM,50ms 측정 | pytest 입력 검사만으로 실제 TLS 서비스/감사 적재 판정 |
| TC-E2E-003 | 합성 PII/Secret→가명화→승인 모델→허용 복원/UI·누출 검사 | 마스킹 함수 검사만으로 모델 전체 왕복 판정 |
| TC-E2E-004 | 역할 JWT→RAG ACL 사전필터→비인가 검색0→모델/감사 | 검토된 문서 존재만으로 권한별 경로 판정 |
| TC-E2E-005 | 정책/티켓·서명/Nonce1회→실제 gateway 룰→3600초 TTL·복귀/replay 검사 | 초안 ACCEPT·로컬 의견을 운영 승인·실제 집행으로 취급 |
| TC-E2E-006 | 지정 AI/gateway 장애 구간의 투입량·수집/색인/UI, 손실·중단 분모 | 모델 OFF 상태에서 보존 보고서를 읽은 사실 |
| TC-E2E-007 | 동일 run의5원천→15분 단일 인시던트→AI→승인→차단 연결 | 다른 보존 사건을 같은 공격으로 합치기 |

위 ID는 시험계획의 식별자다. 현재 legacy `run_e2e_scenarios.py`의 E2E-01~07과 이름·숫자만으로 동일시하지 않는다. 구현 가능한 기존 경로는 `run_soc_console.py`, `run_ai_gateway.py`, 기존 상관·모델·감사·승인 모듈을 재사용한다. 새 검증 프레임워크나 기만 기능을 추가하지 않는다.

우선 실행할 것은 TC-E2E-002의 기존 TLS gateway 입력 차단 경로다. 정상 대조와 주입 거부·backend 미도달을 확인하고, 감사→SIEM 전달이 빠져 있다면 그 실제 연결을 구현한다. 그다음 TC-E2E-001의 상관 인시던트와 실제 모델/UI 경로를 연결한다. 모델 호출의 성능 실패를 다른 표본의 성공으로 덮지 않는다.

## PORTFOLIO: 최종 확정 때 필요한 것

현재 보고서 정정은 완료 서술의 오류를 바로잡는 작업이다. 위 기능·실행이 닫힌 뒤 실제 인수 결과를 다시 반영하고, 구현·합성 시험·실측·미확인 표기를 구분한 최종 보고서와 릴리스 기록을 작성한다. 현재 문서 수정이나 오프라인 게이트 검토를 v2.0 릴리스 확정으로 표시하지 않는다.
