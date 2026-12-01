# EV-REPO-026 — 근거 없는 판정과 합성 E2E 승격 차단

Evidence ID: EV-REPO-026  
Requirement: AGENTS.md17–20 / 합성·실측 구분 / 증거 없는 확정·PASS 금지  
Design: DESIGN-ISSUE-009 / 실측 전용 콘솔 계약 / 승인 VMware·고정 버전 유지  
Implementation Phase: Python 소비자와 레거시 결과 생성 경로 수정  
Test: Root 통합26모듈492사례 / 로컬 합성 fixture와 in-memory API  
Scenario: 중립 볼륨·역순 시각·엔진/rev 충돌·근거 위조·기존 관측 보고서/콘솔·원장 변조  
Timestamp: 2026-11-26 KST; 실제 JUnit·선택 수치의 관측 시각을 따름  
Component: core/batch/interpreter/RulesManager, XAI/hypothesis/matrix, API, legacy E2E runner  
Expected: 없는 근거를 인증·침해·점수·관측 지표·runtime E2E PASS로 만들지 않음  
Actual:492 PASS / failure0 / error0 / skip0; 기존 Starlette 경고1건 유지  
Result: PASS — 명시한 로컬 소스·회귀 범위  
PCAP / Rule / Incident / ATT&CK: 새 live packet·native 탐지·인증·실제 침해·기법 인수 없음  
Git Commit: 없음; main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d

소유 엔진을 확인한 Suricata gid1의9020001/9020010 및 Wazuh100103은 중립적인 네트워크 볼륨 관측으로 남긴다. 과거 BRUTE/ATT&CK 문구가 있어도 이 경보를 Stage2 근거로 쓰지 않는다. 원천 경보를 보존하되 사건·캠페인의 단계·대상·심각도·playbook·시각/ID에는 actionable 관측만 사용한다. 역순 도착의 표시 시각은 그 관측들의 min/max를 사용한다. 중립 경보를 추가해 웹 후보가 SSH playbook이나 더 높은 우선순위로 바뀌지 않는지 검사했다.

알려진 빈도 규칙의 번역은 SYN 패킷·HTTP POST 요청 관측으로 정정했고 고유 로그인 시도·계정/비밀번호 조합·인증 성공/실패로 해석하지 않는다. 사건 해석도 상관 후보와 추가 확인 필요를 표시한다. 캐시 키는 출력에 사용하는 문맥을 포함한다. **기존 C2/유출의 확정 분기·30/60분 창·네 키/900초/Redis 요구 차이는 이 수정으로 해결하지 않았다.**

규칙 파일은 SOURCE_ONLY, 명시된 ATT&CK metadata는 RULE_DECLARED다. SID/SSH 문자열로 누락된 기법을 추정하지 않는다. hit는 owning engine/native ID/gid/revision과 명시 RUNTIME 출처·regular source 경계를 확인한 loaded subset만 세며, Suricata 건수를 Wazuh에 빌려주지 않는다. 미확인·읽기 오류·불명확 revision은 null/NOT VERIFIED다. 이 집계는 raw byte attestation·엔진 배포·전체 미탐지·실제 SIEM 연결의 증명이 아니다.

검증된 서버 측 evidence/feature provider가 없는 XAI·가설 API와 template 보고서 경로는 고정 HTTP503/BLOCKED를 반환한다. caller의 주소·시나리오·자기 선언 evidence로 점수·PROVEN·PAM 통계·PCAP 근거를 만들지 않는다. 실제 관측 보고서·현재 콘솔 경로는 유지했다. ATT&CK matrix는 명시된 저장소 선언만 보여주고 hit/active/last_seen/coverage는 null이다. 이는 실제 AI 기능 구현 완료가 아니라 근거가 없는 기능을 미준비 상태로 명확히 표시한 것이다. 향후 confidence 척도와 provider 계약은 미인수다.

`scripts/run_e2e_scenarios.py`의 자기 주입 ATT&CK·상수·문자열만으로7개 E2E PASS를 만들던 실행을 읽기 전용 상태 보고로 교체했다. 기본은7개 BLOCKED/실제 실행0/exit2이며 자동 승인·ActionExecutor·새 증거 파일·트래픽·방화벽 경로가 없다. 명시 원장의 오프라인 선언/해시 검토가 PASS여도7개 runtime 판정은 BLOCKED다. 변조 검토 FAIL은 exit1이다. 이 도구가 실제 E2E validator를 구현했다고 주장하지 않는다.

## Phase Result

Phase: 증거와 판정의 소비 경계 수정. Status: PASS — 로컬 구현·회귀.

### Completed

- 수정 전 사본·차이·SHA를 보존하고9개 운영 소스와 관련 시험을 수정했다.
- 독립 교차 검토와 Root 통합 실행을 수행했다.
- 실제 AI 기능과 배포·runtime 인수를 미준비 상태로 구분했다.

### Runtime Values

새 운영 서비스 관측·Python reload·VM/망 변경 없음. 관측 환경의 기존 VMware·고정 버전 및 원장9개 최소 PASS/5개 BLOCKED를 유지했다.

### Tests

- Root 최종492 PASS/26모듈/17.77초. 합성·mock·in-memory API·거부 감사 subprocess 범위이며 실제 Lab 공격·인증·모델 추론은0이다.
- 소비자 최종94, XAI/콘솔303, legacy 관련95는 서로 다른 실행 범위로 보존한다. 이를 더해 프로젝트 시험 수로 만들지 않는다.
- 초기 낡은 수량 기대값3 FAIL/2 PASS와 fixture keyword 오류·초기 수집/기대 오류를 보존했다. 수량49는 수정 전 parser에서도 같았음을 별도 대조했다. 최종 수량 시험은 명시 fixture에 자급하며 private runtime 입력에 의존하지 않는다.
- 새 legacy runner의 audit 시험은 socket/process/파일 쓰기와 실행기 import를 거부한 환경에서 sentinel의 byte/mtime 보존을 검사했다.

### Evidence

- [선택 수치](source-boundaries-selected.json), [Manifest](artifact-manifest.json): 최종 소스·시험·실제 출력/JUnit·복구/검토 사본 핀.

### Issues

실제 인증 안전성/상관, C2 확정·창/키/Redis, native GUI, AI provider/실제 추론, 전체 SIEM/ANALYSIS/TUNE/E2E/Release는 BLOCKED다.

### Changes

로컬 소스·시험·증거만 변경했다. IDS/SIEM canonical 후보 배포, 운영 서비스 재시작, 버전·망·권한 정책 변경은 없다. 과거 증거·원장·기존 사용자 변경은 보존했다.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD와 manifest 파일 핀. stage/push 없음.

### Gate

Gate: 이번 로컬 소비 경계 회귀. Result: PASS. 전체 runtime gate와 프로젝트 완료 판정으로 승격하지 않는다.

### Next Phase

기존 자원 조건을 유지한 전체 규칙14사례를 끝낸 뒤, 최신 복구 사본·설정 검사·원복 계획을 갖춰 후보 배포와 같은 실제 EVE/Wazuh 사건을 대조한다. 이번 API unavailable를 실제 AI 평가의 완료로 대체하지 않는다.
