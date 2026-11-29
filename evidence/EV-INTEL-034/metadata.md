# EV-INTEL-034 — 관측 V2 질문 계약·수집 조회 이력

Evidence ID: EV-INTEL-034  
Requirement: 근거 있는 한국어 질문·민감 원문 비보존·원천/AI 검토/운영 승인 분리  
Design: 승인 VMware·고정 모델/버전·ADR-020·기존 관측/검토/보고서 계약  
Implementation Phase: 새 비인증 GENERATE의 V2·정책별 cache/feedback·process 수집 조회 이력  
Test: 마지막 G 실행 전217 passed/경고2/16.41초; reader100 passed/경고1/4.58초. 이전295/9/171/197/201/210 passed와 중간154 passed/setup ERROR2·192 passed/FAIL3 전부 보존; 중복 합산 금지  
Scenario: 기존 미검토 SSH SYN 빈도 업무 개정2, 구체적 변경별 별도 최대1회 intent의 A~G 수동 요청7회·자동 재시도0. 추가 CPU 재시도 종료; 실제 reader 단절 주입 없음  
Timestamp: 2026-11-29 KST; G 종료14:55:19.357005+09:00, 최종 API05:58:29.934641Z·브라우저 조회14:58:57 KST와 후행 조사 업무 실패 표시 확인  
Component: 관측 generator·cache/feedback·UI/보고서·reader process 이력  
Expected: 실제 질문과 source-ID 요약을 구분하고 전송 포함/생략 ID·고정 진단·마지막 성공/실패를 정확히 표시  
Actual: A~G 모두 FAIL/native75935.3532~142232.8444ms. G는 done=true/stop·응답599B·native90364.1159ms, CONTEXT_QUESTION/UNREFERENCED_ALIAS 거절. 수치/완료 metadata만 보존하여 정확한 실패 문안 미확인. 실제 reader CONNECTED·이력 SUCCEEDED와 화면 표시 확인  
Result: **FAIL — A~G 실제 출력 미수용·15초 초과**  
PCAP / Rule: 새 수집·공격·규칙 변경 없음. 기존 오프라인 Snort 참고와 원천 판정은 별도 유지  
Incident / ATT&CK: NOT_VERIFIED·승인 경보 제외·UNRESOLVED 유지, 새 기법/침해 판정 없음  
Git Commit: 이 문서를 포함한 전달 commit; SHA는 Git 이력 참조

[실행 기록](../../docs/04-deployment/OBSERVATION_V2_READER_HISTORY_EXECUTION_2026-11-29.md)의 A~G 수치·판정과 이전 [EV-INTEL-033 FAIL](../EV-INTEL-033/metadata.md)·모든 FAIL/head 사본을 보존한다. F/G body10680B>legacy10004B로 최적화 성공을 주장하지 않는다. [GPU ADR021](../../docs/02-architecture/ADR-CANDIDATE-021-BOUNDED-VULKAN-TRIAL.md)은 미승인·미적용이다. 최종 보호11/cache9/G source9 일치·기존 인증 ACCEPT/자산 보고서82539B·원장 불변과11434 listener0을 확인했다. 이는 질문 품질 성공과 별도다.

## Phase Result

Phase: V2 질문·전송 범위·수집 조회 이력. Status: **FAIL — A~G 미수용·시간 초과**.  
Completed / Tests: V2·32개 고정 진단·실제 metadata/ref/필드 역할 결속·정책별 소비자·이력 보완,217 passed와 reader100 passed 별도 확인. 원 V1/auth·중간 실패 보존.  
Runtime / Evidence: Qwen2.5 7B Q4_K_M/Ollama0.33.3/8192·640토큰·CPU·7개 intent/result. 표준 콘솔 PID24396→21228/같은 설정·loopback8878/model NOT_REQUESTED, 최종 reader CONNECTED·이력 SUCCEEDED. 새 대상 draft 없음/이전 생성 실패 표시.  
Issues / Changes: 질문 유용성·15초 미달, 실제 단절/복구·GPU 효과 미인수. 최종 화면의 조회 성공 이력·실패 초안 없음·원천/침해 미확인·Snort 별도 참고를 확인했다. PCAP·공격·서비스 설정 변경/원문 저장·복원0; 원천/AI/조치 승인 분리. Git: main·전달 commit/Git 이력.  
Gate / Next Phase: 공식10 PASS/4 BLOCKED 유지. CPU 재시도 종료 후 Core 사건/AI 유용성에 집중하며 원문·수신 재인수로 확장하지 않는다.

[선택 결과](summary.json)·[소스 해시](source-hashes.json)·[private 영수증 해시](private-artifact-manifest.json)는 원문을 포함하지 않는다. 각 PASS의 범위와 전체 FAIL을 구분한다.
