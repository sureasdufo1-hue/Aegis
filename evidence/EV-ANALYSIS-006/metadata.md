# EV-ANALYSIS-006 — 웹 사건의 범위 조사 종결

Evidence ID: EV-ANALYSIS-006  
Requirement: AGENTS §19의 근거·판정·대응 구분, 기존 조사 업무/체크리스트/타임라인 계약  
Design: 승인 VMware·고정 IDS/SIEM/모델·LOCAL_SELF_REPORTED 조사 기록, 새 조치 없음  
Implementation Phase: 기존 웹 업무의 분석가 의견·종료 요약·보고서 및 사건 질문 UI 표식 정합화  
Test: 실제 UI 저장2회·재열람·다운로드 대조; 질문 UI29 passed, 관측 영향20 passed, JS syntax. 최초26 passed/3 fixture failures 보존  
Scenario: 보존 사례 web-sql-20261126-01, 업무 cf22b265-d06c-4a0c-b1e1-6308073f2005의 revision8→9→10  
Timestamp: 의견 저장2026-11-29T06:08:22.477721Z, 종료 저장06:08:51.742711Z. 원 사건 발생2026-11-26T10:53:43.474708Z 유지  
Component: 기존 WorkStore·관측 비교·체크리스트·원 보고서·정적 콘솔  
Expected: 조사 한계를 밝힌 종료와 기존 원천/답/검토 보존, 종료 후 읽기 전용 조회  
Actual: CLOSED/revision10, 원 활동 BENIGN·SQL/침해 UNRESOLVED·질문 EVIDENCE_RECORDED/UNKNOWN. 보고서34681B의 실제 다운로드/API bytes 동일, 원 보고서 bytes 불변. 기존 journal22행의 개별 bytes 유지·새2행만 추가. 다른 보호 파일10개 동일  
Result: **PASS — 이 로컬 조사 기록·보존·화면/보고서 경로만**  
PCAP: 기존 EV-E2E-007/008 참조; 새 수집·재생·공격0  
Rule: 기존 Suricata9010001/rev3·Snort9100010/rev5 참조; 새 배포·엔진 시험0  
Incident / ATT&CK: 기존 판정·매핑 상태 유지. SQL 실행/침해/현재 안전·새 기법 판정 없음  
Git Commit: 이 문서를 포함한 실제 전달 commit; SHA는 Git 이력 참조

[조사 종결 기록](../../docs/07-investigation/WEB_CASE_BOUNDED_CLOSURE_2026-11-29.md), [선택 결과](summary.json), [소스 해시](source-hashes.json), [private 영수증 해시](private-artifact-manifest.json)를 참조한다. 보고서 SHA256은 `d7fe221a562e4ae23c0ed3d0cc9c992feec860d321e94594b8ca18b33ae68e2b`다. 원 보고서 SHA `6c70cb3939cacf1e02cebe4c650771a915ee3da7e720c9db962215d3ac56acf5`와 원 bytes를 보존했다.

실제 사건 질문 GET의 `REVIEWED_RETAINED_CASE_AI_QUESTIONS` 표식을 UI가 거부한 오류를 [TRB-021](../../docs/09-troubleshooting/TRB-021-CASE-QUESTION-SCOPE-TAG.md)에 기록했다. 정확한 사건 표식만 허용했고 source/binding/ref/권한·CLOSED 쓰기 거부를 유지한다. 최종 브라우저에서 두 보존 답·상태·종료 안내·유효 편집 불가·저장 비활성을 확인했다.

원 SQL/침해 미확인과 이전 FAIL을 보존한다. 원문 재인수·새 모델·규칙/서비스 변경·VM/네트워크 변경·지식 승격·운영 승인0이다. 공식 **10 PASS / 4 BLOCKED**, 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`는 그대로이며 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.
