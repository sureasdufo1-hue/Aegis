# EV-INTEL-032 — PII 마스킹 준비와 검토 교훈의 명시 선택

Evidence ID: EV-INTEL-032  
Requirement: 승인 PII MASK/5건 BLOCK·Secret BLOCK·토큰 범위·기존 검토 보존·검토 지식의 명시 재사용  
Design: 승인 ADR-020, 기존 VMware·Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·표준 host 콘솔·30일 auth publication  
Implementation Phase: 세 AI 브리핑의 실제 전송 준비와 업무별 지식 선택  
Test: 첫497 PASS/7 FAIL 보존·범위에 맞춘 fixture 정정·최종 분리 소스86건·HTTP guard60건·native 합성 입력1회·실제 UI/API  
Scenario: 제조한 이메일의 마스킹 왕복과 실제 보존 인증 업무의 교훈 선택/해제; 새 실제 공격/침해 시험 아님  
Timestamp: native2026-11-29T03:35:46–03:37:39Z, 선택03:38:00Z/재시작03:38:51Z/해제03:39:51Z, 최종03:43:53Z  
Component: 공통 준비·세 generator·출력/검토·선택 CAS·UI/보고서  
Expected: 원천 식별자·해시 보존, 허용 텍스트 토큰화·새 지문, PII5건/Secret/미발급 토큰 거부, 선택 변경 시 검토 분리  
Actual: 마스킹2위치/1토큰·요청 body 지문 일치·출력 원 이메일 없음, 선택 재시작 보존/해제 후 기존 ACCEPT 복원. native 요약의 HTTP 요청 단정은 근거 부족으로 FAIL·최종 validator가 같은 보존 문구를 거부  
Result: FAIL — native 요약 근거 품질. 마스킹·선택/보존·거부 재현의 한정 PASS와 구분  
PCAP: 새 수집/재생 없음  
Rule: IDS/Wazuh 규칙 변경 없음  
Incident: 합성 native 입력을 실제 사건으로 집계하지 않음. 원 인증 관측 NOT_VERIFIED/침해 UNRESOLVED 유지  
ATT&CK: 새 매핑 없음  
Git Commit: 이 증거를 포함한 기능 commit; source-hashes.json 참조

[공개 요약](delivery-summary.json)과 [검사된 합성 출력](native-inspected-synthetic-output.json)은 마스킹 왕복 PASS와 요약 품질 FAIL을 분리한다. 이전 native 드라이버의 PASS는 검사·구조 범위였고, 이후 읽기 검토와 좁은 guard 거부 재현을 추가했다. 같은 실패를 성공으로 덮어쓰거나 추가 추론하지 않았다.

모델 요청은 정확1회·추가 다운로드/자동 재시도0이었다. 소유 서버20148은 exit1/cache 보존/listeners=[]이며 정상 exit0으로 표시하지 않는다. 지연95189.3905ms는15초 SLA를 충족하지 않는다. 최종 표준 콘솔은 모델 비활성으로 기존8업무·11보호 파일·원 AI 초안/검토·82539B 자산 보고서를 보존한다. 새 교훈 선택 sidecar1개는 해제 상태로 남으며 보고서는 별도 선택 주석을 덧붙인다. 실제 인증 업무의 새 AI 생성·검토·원천/조치 승인0이다.

최종86건은 앞 묶음과 중복이다. 최초7개 실패는 시험이 제공되지 않은H1·5760 전용 화면·고정 reason 선택지 등을 벗어난 자료를 넣은 경우였으며 제품 보호를 넓히지 않고 정정했다. 잘못 지정한 시험 경로·누락 helper의 collection 오류도 보존한다. 전체 DLP/NER·의미 정확도·원문 복원 인증·Gateway/영속 SIEM 감사·E2E/Release는 별도이며 정식10 PASS/4 BLOCKED와 기존 FAIL을 유지한다.
