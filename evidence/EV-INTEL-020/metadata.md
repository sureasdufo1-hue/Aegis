# EV-INTEL-020 — 실측 웹 서비스 관측의 조사 연결

Evidence ID: EV-INTEL-020  
Requirement: 실제 수집 기록을 기존 관제·조사·자산 인텔리전스·보고서에 연결하고 미확인/승인 경계를 유지한다.  
Design: SERVICE_OBSERVATION_INTAKE_2026-11-29, 기존 observation/WorkStore 계약  
Implementation Phase: 표준 host 콘솔의 운영 연속성·서비스 관측 접수  
Test: tests-summary.json의 실행 묶음과 실제 CUA/API·HEAD/journal/Manager 대조  
Scenario: 승인 Lab의 무해 HEAD1회, Agent002 정보성100130·same source intake/duplicate/expiry/restart  
Timestamp: 2026-11-28T15:42:36.816240Z부터 후행 기록까지; KST2026-11-29  
Component: 기존 Wazuh4.14.7 Manager/Agent·표준8878·로컬 WorkStore  
Expected: 원천 구분·실제 현재 조회 안내·동일 업무 접수·만료 거부·보존/보고서, 자동 조치0  
Actual: native-source-summary/native-expiry/restart-preservation/final-standard-api/runtime-final 참조  
Result: PASS — 아래 한정 범위만. 전체 SIEM/E2E/Release는 미인수.  
PCAP: 이번 작업 미수집. 패킷/IDS 대조 PASS로 사용하지 않는다.  
Rule: 기존 Wazuh100130/level3, 변경0. TCP22 관측·인증 실패와 무관.  
Incident: 실제 침해 UNRESOLVED. 접수 origin unverified, source NOT_VERIFIED, accepted=false.  
ATT&CK: 매핑 없음; 단일 무해 HEAD의 연결을 공격 기법으로 강제 매핑하지 않는다.  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 변경은 worktree, commit/push 없음.

## 인정 범위

1. 정확한 UTC index/KST 날짜·검토 기한·선택 최근 Manager 시각과TTL의 실제 화면 안내.
2. Agent002/journald/decoder soc-lab-python-http/100130의 안전 scalar metadata만 Manager identity로 접수.
3. 실제 HEAD200 한 건의 journal/Manager·수집 UI·업무/자산 후보·동일 다운로드·중복·실제60초 만료 후 거부와 보존.
4. 표준8878 재실행 후 새 업무/revision1과 기존13records·B/C14933B 보고서·private 자료5파일·모델 lock·정식 원장 보존.

## 한계와 실패 이력

- index/document_id·원천 발생 시각은 null이며 새 Indexer 문서 인수나 원문 저장 인수를 주장하지 않는다. Agent IP는 목적지 패킷 IP·현재 자산 신원이 아니다.
- 실제 서비스 AI 생성0, 운영 적용/조치0. 새 입력 준비·기존 흐름 연결의 소프트웨어 확인을 native 모델 품질 PASS로 확대하지 않는다.
- 실제 인증 실패/정상 대조·현재 자산 영향·다음 운영일 reader 범위·전체 수집/시나리오·Release는 미인수다. 정식9 PASS/5 BLOCKED와 이전 FAIL을 유지한다.
- 최초 시험260통과/2실패, 추가 UI 첫32통과/1실패와 초기 stdin EOF의 Gateway SSH 인증 실패를 원본/명시 기록으로 보존했다. 수정 후262, UI15, 잠금 분리10 통과는 중복을 합산하지 않는다.
- 원문·URL·계정 비밀은 public 자료에 포함하지 않는다. 공개 hash는 해당 bytes/맥락의 결속이며 원천 진실성·사람의 인증 서명이 아니다.

[실행 기록](../../docs/04-deployment/SERVICE_OBSERVATION_EXECUTION_2026-11-29.md) · [구현 계약](../../docs/03-design/SERVICE_OBSERVATION_INTAKE_2026-11-29.md)
