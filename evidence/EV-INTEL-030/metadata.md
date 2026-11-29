# EV-INTEL-030 — 등록 자산의 CVE 원천·수집 시점 대조 전달

Evidence ID: EV-INTEL-030  
Requirement: 등록 자산·취약점·KEV·관측 근거를 분리한 조사 지원  
Design: [자산 근거 대조](../../docs/03-design/ASSET_EVIDENCE_COMPARISON_2026-11-29.md)  
Implementation Phase: 기존 표준 host 콘솔의 자산 조사 기능  
Test: 전용 projection/원천/HTTP/UI 및 기존 영향 경로; 실제 등록 자료·화면·다운로드  
Scenario: assessment-debian-1ec96d5f의 등록 CVE 332개 중 KEV 우선16개 표시  
Timestamp: API 2026-11-29T01:54:20.017665Z; 다운로드·브리핑·journal 대조 01:56:12.916533Z  
Component: 기존 통합 자산 카드·AI의 별도 앱 주석·통합 보고서  
Expected: 원천/생산자 판정/KEV/같은 자산의 실행 정보 분리, 원 context·AI·기존 보고서 보존  
Actual: 선택16개 원천 결속, 생략316개 명시, Debian 실행 정보 미제공·현재 신원 미확인 유지  
Result: PASS — 등록 자료 읽기·주석·화면·보고서 전달 범위만  
PCAP: 이번 묶음 신규 생성/검사 없음  
Rule: 변경 없음  
Incident: 새 침해 판정 없음  
ATT&CK: 새 매핑 없음  
Git Commit: 이 증거를 포함한 기능 commit; exact 소스는 [해시 목록](implementation-hashes.json)

[실측 요약](actual-delivery-summary.json)은 실제 상세/보고서 HTTP200, 기존 Heartbleed 검토·AI 초안·context 불변, 82539B 실제 브라우저 다운로드와 API bytes 일치, 기존 두 자산 보고서·22개 journal 기록 불변을 담는다. Debian 원 출처는 NOT_VERIFIED이며 수집 시점 자료가 없는 상태다. KEV는 기존 고정 사본이며 현재 feed 갱신 증거가 아니다. AVAILABLE은 선택한 원천 기록의 읽기 가용성이다.

첫 묶음은133 passed/1 failed/1 skipped였다. 새 UI 시험이 기존 읽기 전용 근거 이동 버튼까지 금지한 오류를 고친 뒤 해당 파일21개가 통과했다. 두 실행은 중첩되므로 합산하지 않는다. Windows 계정이 symlink를 만들 수 없어 기존 시험1개는 계속 skip이다. 원 실패 XML은 private 보존했으며 PASS로 바꾸지 않았다. JS 구문·새/변경 Python lint는 통과했고 기존 app.py의9개 지적은 전후 동일하다.

원 DB·실제 보고서·시험 원출력·작업 사본은 제한 ACL의 private 작업 디렉터리에 보존한다. 모델 호출·운영 조치·VM/네트워크/버전 변경0이다. 기존 모델 입력에 새 주석이 포함됐다고 표시하지 않으며 정식10 PASS/4 BLOCKED와 이전 FAIL은 유지한다. 전체332개 평가·Debian 현재 영향·모델 품질·E2E/Release는 인수하지 않았다.
