# EV-REPO-025 — 인증 탈취 오판 제거의 로컬 회귀

Evidence ID: EV-REPO-025  
Requirement: AGENTS.md19·20, 증거 없는 침해 확정 금지  
Design: DESIGN-ISSUE-009; 기존 VMware·고정 버전 유지  
Implementation Phase: Python 상관 엔진의 좁은 결함 수정  
Test: pytest-auth-python-01 / consumer-regressions-01 / before-after-01  
Scenario: SYN·POST 요청량·host SID/문구와 성공 레이블의 합성 입력, 실제 인증0회  
Timestamp: 2026-11-25T14:17:05Z–14:17:10Z의 pytest 관측, publication 같은 KST 날짜  
Component: analyzer/detection/correlation_engine.py, tests/test_correlation.py  
Expected: 근거 없는 계정 탈취 확정·강제 CRITICAL을 제거하고 기존 소비자·승인 보호 유지  
Actual: 전용31사례·소비자78사례 PASS, 보존된 수정 전 소스로 재현한 오판3종이 수정 후 NO_INCIDENT  
Result: PASS — 명시한 로컬 합성 회귀·수정 전후 대조만  
PCAP / Rule / Incident / ATT&CK: 새 실측·native 규칙 검증·실제 침해 판정·기법 인수 없음  
Git Commit: 없음, main 기준3db8b8af434e824f664f72f4a31957a8afa9f00d

## 변경과 검증 범위

인증 SID·자유 문자열이 Incident를 생성하거나 계정 탈취 확정/CRITICAL을 강제하던 두 분기를 제거했다. 기존 원천 경보는 수정하지 않는다. 기존 recon/web/C2 분류·창 생성자의 AST가 수정 전과 같음을 대조했다. **기존 C2/유출의 확정 분기 전체가 안전하다고 검증한 결과는 아니다.**

전용 파일은8개 시험 함수와 parameterized를 합친 실제31사례다. 전용 fixture는 SYNTHETIC으로 명시한다. 소비자78사례는 별도7파일의 로컬 parser/CLI·batch·정책/이중승인·알림 시험이며 중복 합산한 전체 프로젝트 시험 수가 아니다. 테스트 기본 저장소는 별도 작업 디렉터리로 격리했다. 실제 VM·인증·외부 알림·방화벽 실행은 없다. 기존 Starlette/httpx deprecation warning1건은 보존하고 패키지를 바꾸지 않았다.

독립 수정 전후3종은 SYN→성공(실패0), 성공 먼저 유입→SYN(실패0), 서로 다른 대상의 SYN→성공(실패0)이다. 수정 전3종은 CRITICAL/CONFIRMED_COMPROMISE, 수정 후 모두 NO_INCIDENT다. 이 비교는 새 host 인증 기능을 입증하지 않는다.

별도 create-only 후보는 Suricata 두 rev3의 중립 volume 의미·Wazuh100103 exact selector/자동 MITRE 제거·후보100110/100111 비활성화를 준비했다. 원 조건·무관6개 rule byte·원 source identity 보존 등의 정적9항목은 PASS다. 실제 엔진·상속 metadata·negative/positive logtest·배포는 BLOCKED다. 이는31/78 시험 수에 합산하지 않는다.

## Phase Result

Phase: Python 인증 확정 오판 제거  
Status: PASS — 로컬 범위

### Completed

- 현재 파일 사본·SHA 확보 후 두 소스 파일만 수정했다.
- 역순·다른 대상/출발지·위조 문구·다른 엔진 SID·실패/성공 레이블·중복 레이블과 기존 후보의 비승격을 검사했다.
- 보호 자산 거부·PENDING·DRY_RUN·이중 승인/TTL의 기존 로컬 회귀를 통과했다.

### Runtime Values

새 운영 관측 없음. Python 변경은 소스에만 반영했으며 기존 미리보기·서비스를 재시작하지 않았다. Suricata/Wazuh canonical 파일과 정식 gate 원장의 byte/hash는 사본과 같다.

### Tests

31 PASS + 별도78 PASS. 수정 전후3개 합성 비교 PASS. 실제 native 인증 상관·전체900초/네 키/Redis·새 규칙·재배포: BLOCKED.

### Evidence

[Manifest](artifact-manifest.json)에 소스·보존된 수정 전 파일·시험 원문/JUnit·비교 receipt의 SHA와 bytes를 연결했다. 보호된 runtime의 원문은 공개 raw 데이터로 복사하지 않았다.

### Issues

안전한 실제 인증 시험, Wazuh100103/100110/100111와 Suricata9020001/9020010의 의미 정합화, 기존 C2 확정 분기·상관 창/키 drift는 후속이다. 새 양성 인증 상관을 추정해 복구하지 않았다.

### Changes

두 Python 파일과 새 증거/문서·미배포 후보만 준비했다. 네트워크·VM·권한·방화벽·PAM·버전 변경 없음.

### Git

Branch: main. Commit: 없음. SHA: 위 기준 HEAD 및 manifest의 파일 핀.

### Gate

Gate: 이번 Python 로컬 오판 회귀. Result: PASS. 전체 SIEM/ANALYSIS/TUNE/E2E/Release 인수와 원장9 PASS/5 BLOCKED는 유지.

### Next Phase

격리된 후보의 고정 엔진 native 설정 검사·독립 logtest·정상 대조 후 배포 여부를 판단한다. 실제 실패 로그인은 별도 안전 조건이 입증되기 전 수행하지 않는다.
