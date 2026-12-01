# EV-INTEL-009 — 자산별 CVE와 KEV 공개 참고 연결

Evidence ID: EV-INTEL-009  
Requirement: 자산 취약점 CVE·CISA KEV 연결과 통합 카드/AI 브리핑 반영  
Design: [자산 KEV 계약](../../docs/03-design/ASSET_KEV_REFERENCE_2026-11-27.md)  
Implementation Phase: 읽기 전용 projection·카드·결정적 참고 주석·보고서 부록  
Test: [검사 요약](implementation-checks.json), [실제 등록 자료](actual-application-checks.json), [브라우저 관측](browser-observations.json)  
Scenario: 고정 공개 사본과 기존 등록 자산3개의 현재 선택 범위; 새 공격·스캔·모델 실행 없음  
Timestamp: 2026-11-27 KST; 각 관측 JSON UTC 참조  
Component: asset_kev·자산 API/보고서·AI 참고 주석·console  
Expected: 원 자산 출처/판정/초안/검토를 보존하고 공개 등재와 자산 영향을 분리  
Actual: 보존 대응CVE1개 미등재, 미확인 Debian332개 중1개 등재, SOC 명시CVE0개. 자산 영향/침해는 KEV 연결에서 NOT_EVALUATED  
Result: PASS — 로컬 구현과 등록 보존 자료의 공개 참고 연결 범위만  
PCAP: 새 수집/카빙 없음  
Rule: 변경/배포 없음  
Incident: 기존 사건/생산자 판정과 업무·AI 검토/후보 상태 보존  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

모델 원문·v9 입력/검토 해시는 그대로다. KEV 요약과 추가 질문은 `DETERMINISTIC_PUBLIC_REFERENCE_ANNOTATION`이며 `NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT`/`EXISTING_MODEL_DRAFT_ONLY`로 표시한다. 공개 등재를 실측 자산 취약성·현재 침해·운영 승인·새 AI 추론으로 확대하지 않는다.

330개는 시험 ID별 최신 fixture 관측이다. 최초2개 시험 실패와 실제 브라우저의 사본 크기 검증 실패, 수정 후 필요한 재확인을 모두 구분한다. [실행 기록](../../docs/04-deployment/ASSET_KEV_EXECUTION_2026-11-27.md)에 범위·한계·원복을 기록했다. 원 HTTP/상태·JUnit은 private runtime에 보존하고 공개본에는 비밀 없는 요약과 SHA를 둔다. [구현 pin](implementation-file-pins.json) · [artifact manifest](artifact-manifest.json).
