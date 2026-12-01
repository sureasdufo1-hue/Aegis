# EV-INTEL-022 — 수집 시점 Victim 실행 정보와 관제 조사 연결

Evidence ID: EV-INTEL-022  
Requirement: AGENTS§9/16/17/19, 후속 운영 계획의 자산 근거·AI 입력 연결(부분 범위)  
Design: docs/03-design/ASSET_RUNTIME_OBSERVATION_2026-11-29.md  
Implementation Phase: 표준8878 관제·등록 자산·선택 인증 조사 연결  
Test:205개 묶음204 PASS/1 SKIP, 후행29개/23개 한정 재검사(중복, 합산 금지), native SSH 읽기·API·CUA·다운로드/원복 준비  
Scenario: 기존 인증 업무2e236805-04ad-450c-94fb-2759323cb68b와 수집 시점 SSHD 맥락; 새 공격 시험0  
Timestamp: 수집2026-11-28T21:32:17.507020+00:00; 배포/화면 확인 시각은 실행 영수증과 구분  
Component: 기존 VMware Victim·신뢰된 host 설정·자산 카드·관측 인텔리전스·AI 입력 준비·보고서  
Expected: 수집 시점 결속만 표시하고 원 자산/사건/AI/승인을 변경하지 않음  
Actual: VMX/SMBIOS·고정 SSH 키·boot/PID/시작 ticks/실행 파일 전후 일치, 패키지 설치 상태/전체 버전과 매핑 파일/소유 패키지 구분, 표준 카드/업무/보고서에 같은 주석 연결  
Result: PASS — 위 선택 수집·전달·소프트웨어 확인 범위만  
PCAP: 새 수집0; 기존 PCAP·원 FAIL 유지  
Rule: 기존 Wazuh5760은 조사 맥락이며 규칙 변경0  
Incident: 기존 관측 NOT_VERIFIED·침해 UNRESOLVED·accepted=false 유지  
ATT&CK: 새 매핑 없음; NOT VERIFIED  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 commit/stage/push 없음

실제 값은 [수집 주석](observed-runtime.json)·[native 읽기 범위](native-collection-summary.json), 표준 전달/기존 보고서 보존은 [실행 확인](standard-execution-check.json)·[최종 확인](followup-checks.json)을 따른다. [AI 입력 준비](ai-input-preparation.json)는 새 모델 생성 증거가 아니다. H1은 COLLECTION_TIME_HOST_OBSERVATION이며 현재/사건 시점 신원·CVE 영향·패치·침해를 입증하지 않는다. Debian/patch 자산과 합치지 않았다.

[시험 범위](tests-summary.json)·[이전 실패](regression-history.json)를 보존한다. 최초 UI35FAIL과 기존 인텔리전스503을 성공으로 덮어쓰지 않았다. 상세 원인·전환·원복·현재 한계는 [실행 기록](../../docs/04-deployment/ASSET_RUNTIME_OBSERVATION_EXECUTION_2026-11-29.md)에 있다. 신규 고정 source pin은 [최종 구현 SHA](implementation-final-hashes.json)를 따르며 최초 [구현 snapshot](implementation-hashes.json)도 수정하지 않았다. 이 hash 목록은 역사 기록이며 향후 코드 기동의 가변 파일 pin 조건이 아니다.

실제 native H1 모델 생성·의미 검토·현재 자산 영향·전체 운영 인수/Release는 NOT VERIFIED다. 최종 정식 원장10 PASS/4 BLOCKED와 이전 FAIL을 유지하며 전체 상태는 IMPLEMENTATION IN PROGRESS다. 원 native SMBIOS/VMX/SSH 영수증·보존 업무/AI/전체 보고서는 접근 제한된 runtime에만 있고 이 공개 묶음에 credentials·원 로그·raw 경로를 넣지 않았다.
