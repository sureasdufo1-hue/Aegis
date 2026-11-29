# EV-REPO-031 — 후행 SIEM 화면 근거의 최소조건 반영

Evidence ID: EV-REPO-031  
Requirement: 각 PASS의 실측 근거와 gate의 현재 미완료 사유를 정합화한다.  
Design: 승인 VMware profile·동일4문서 SIEM 최소조건·범위/실패 보존 정책  
Implementation Phase: 기존 실측의 원장 등록  
Test: 기존 evaluate_quality_gates(candidate/canonical), 원문 의미/identity 검토  
Scenario: SIEM003 SYN1/진단3와 SIEM005의 같은 native Wazuh Table/JSON  
Timestamp: native GUI2026-11-26T09:51:11.303Z–09:52:16.575Z, 게시 시각은 canonical-publication.json  
Component: 과거 EVE/Manager/검색 API/native GUI와 현재 정식 원장  
Expected: 기존9개 entry 불변·충분한 SIEM4문서 최소조건만 추가·미충족4개/이전 FAIL 보존  
Actual:10 PASS / 4 BLOCKED, 전체 BLOCKED. 원 manifest54개 bytes/hash 및4개 EVE/Manager UTF8/packet·GUI identity 대조  
Result: PASS — 한정 기존 증거 검토·등록. 새 runtime/전체 SIEM/Release 인수 아님.  
PCAP: 기존 SIEM003 연결만. 신규 PCAP/트래픽0  
Rule:9000005r1/100101level6·9000020r2/100121level3, 기존 원문 그대로  
Incident: 기존 각 사례 판정 유지  
ATT&CK: SYN의 저장 T1046·진단의 실제 MITRE 부재 보존. 신규 매핑0  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.

[원장 프리이미지](runtime-gates-before.json)·[원문 검토](siem-source-review.json)·[무결성 대조](siem-candidate-integrity.json)·[옛 원장 pin remap](siem-source-pin-remap.json)·[후보 평가](candidate-offline-evaluation.json)·[게시/평가](canonical-publication.json).

원 manifest·native 자료·실패 기록은 수정하지 않는다. 옛 원장 SHA는 보존한 동일 bytes로만 해석하며 현재 원장과 혼동하지 않는다. 다섯 번째 웹 GUI·음성 SIEM0건·원문 저장·전체 catalogue/조사/튜닝·목적 commit·AI/현재 서비스 건강/Release는 이 최소조건에 포함하지 않는다.
