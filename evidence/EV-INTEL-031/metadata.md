# EV-INTEL-031 — 실제 AI 호출 보호·명시 교훈 입력

Evidence ID: EV-INTEL-031  
Requirement: 호출 전 검사·민감 원문 기록 금지·기존 검토 보존·검토 지식의 명시 재사용  
Design: 승인 ADR-020 A안, 기존 locked local provider·표준 host 콘솔·별도 지식 publication  
Implementation Phase: AI for Security 조사 지원과 Security for AI의 실제 호출 경계  
Test: 합성 구성요소/생성기/서비스/HTTP/UI 및 기존 영향416개, 실제 보존 업무의 새 준비본·고정 모델1회  
Scenario: auth5760 보존 업무에 명시 선택한 D1을 참고로 추가; 새 실제 공격/침해 시험 아님  
Timestamp: 지식 등록2026-11-29T02:39:33.839903Z, 새 입력 확인02:47:55Z, native 세션02:49:14–02:54:22Z, 표준 재기동 보존03:00:17Z  
Component: 세 브리핑 경로·general provider·owned transport·검토/보고서 UI·독립 지식 registry  
Expected: 입력 거부의 전송/예산0·기존 head/검토 보존, 출력 실행 불확실성 구분, 미래 digest-only 기록, 정상 경로 보존  
Actual: 최종416개 통과, 새 prepared/native 요청1·구조/역할 검증, 원문 없는 request/response 영수증, 보호11파일·8업무/기존 ACCEPT·82539B 보고서 보존  
Result: PASS — 위 구성요소·한정 native/전달·보존 범위만  
PCAP: 새 수집/재생 없음  
Rule: IDS/Wazuh 규칙 변경 없음  
Incident: 원천 NOT_VERIFIED/침해 UNRESOLVED 유지  
ATT&CK: 새 매핑 없음  
Git Commit: 이 증거를 포함한 AI 호출 보호·지식 전달 commit; exact source-hashes.json 참조

[공개 요약](delivery-summary.json)과 [검증된 compact 출력](native-validated-briefing.json)은 정상 모델 호출1회와 실제 API/UI 보존을 제한적으로 뒷받침한다. 입력에는 D1이 포함됐지만 출력 인용은 O1/A1/H1이며 D1의 실제 인용·분석 영향까지 입증하지 않는다. 새 출력을 앱 cache/검토에 저장하거나 ACCEPT하지 않았다. 요약/첫 질문의 서버 선택과 추가 질문의 모델 작성을 구분한다.

Native 지연238340.1927ms는 이 보존 입력의 값이며 전체/같은run15초 SLA가 아니다. 소유 server24656 종료 시 exit1·cache 보존·listener 없음이 기록됐고 정상 exit0으로 주장하지 않는다. 모델·VMware·제품 pin과 기존 FAIL·정식10 PASS/4 BLOCKED는 유지한다.

첫 묶음408 passed/4 failures/4 setup·teardown errors를 보존했다. 실제 URL decoder 우회는 수정했고, 애매한 email fixture·긴 pytest ID·바뀐 template 중 과거 ACCEPT를 current로 기대한 시험을 정정했다. 최종416·후속35/86은 중첩되므로 합산하지 않는다. 원 XML·native 출력/영수증·사본은 private 보존한다.

Git index만 분리한 전달 확인에서는 helper 누락 collection error1건과 Windows 임시경로 failure1건을 보존했다. 실제268자 임시경로는 생성 실패했고 같은 디렉터리의 독립207자 임시경로는 성공했다. helper 포함 및 임시명만 단축한 뒤 새8파일162개가 통과했다. 초안 최종 이름·내용·잠금/identity/원자적 교체와 OS 설정은 유지했다. 03:16:02Z 최종 표준 재기동 후 기존 bootstrap·보고서·11파일·8업무·로컬 ACCEPT 보존과 모델 비활성을 재확인했다. 이 cache 이름 수정 뒤 추가 native 요청은0이며162와416을 합산하지 않는다.

PII MASK 구성요소와 AES-GCM 메모리 vault는 한정 로컬 검사 범위다. 실제 masked prepared/모델 왕복은 아직 미구현이며 현재는 MASK 준비가 없으면 fail closed다. Presidio NER·전체 gateway/우회 방지·JWT/RBAC·영속 SIEM/WORM 감사·일반 품질/전체 E2E/Release는 인수하지 않았다. UI 보안 주석은 현재 process의 별도 metadata이고 원 draft/검토 이력이 아니다.
