# EV-INTEL-010 — CVE-2014-0160 원천 대조

Evidence ID: EV-INTEL-010  
Requirement: KEV 등재 CVE의 package/version/time 대조·자산 영향 검토 표시  
Design: [원천 대조 계약](../../docs/03-design/HEARTBLEED_SOURCE_IMPACT_2026-11-27.md)  
Implementation Phase: 별도 source 추출·현재 영향 미확인·카드/AI 주석/보고서  
Test: [270영향 검사](implementation-checks.json), [실제 원천 대조](actual-source-review.json), [브라우저](browser-observations.json)  
Scenario: 등록된 미확인 Debian source의 finding83/observation75·고정 공개 기준; 새 스캔/모델 실행 없음  
Timestamp: 2026-11-27 KST; 실제 source 기록은2026-11-22 UTC, 각 JSON 참조  
Component: assessment_impact_source·asset_impact·registry 별도 메서드·자산 API/console  
Expected: package/version/time·원 판정·현재 영향·KEV/AI 검토/조치 권한 구분  
Actual: libssl3:amd64/source openssl3.0.22-1~deb12u2/bookworm·기록 관측00:01:33.362219Z·원 판정 package_patch_confirmed; source와 현재 영향 NOT_VERIFIED 유지  
Result: PASS — 원천 결속·읽기/표시 구현만. 실제 자산의 영향/안전/침해 판정은 미인수  
PCAP: 새 수집/카빙 없음  
Rule: 변경/배포 없음  
Incident: 기존 사건/생산자 판정·AI 초안/검토·업무/후보 상태 보존  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

관측/import/run/판정/advisory 시각을 분리하고 누락 시 대체하지 않는다. 원천의 수정 기준 충족 기록과 보존 OpenSSL3의 공개 범위 차이는 현재 실행 자산의 영향이나 패치 완료를 확정하지 않는다. 애플리케이션 작성 참고 주석은 모델 입력·출력 및 기존 AI 검토 범위 밖이다. [실행 기록](../../docs/04-deployment/HEARTBLEED_SOURCE_IMPACT_EXECUTION_2026-11-27.md) · [보존](preservation-checks.json) · [공식 자료 취득](external-reference-acquisition.json) · [구현 pin](implementation-file-pins.json) · [artifact manifest](artifact-manifest.json).
