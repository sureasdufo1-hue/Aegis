# EV-INTEL-059

Evidence ID: EV-INTEL-059

Requirement: 실제 질문의 판단 범위·읽기 전용 조사 근거와 향후 대응 계획 구분

Design: docs/03-design/READ_ONLY_INVESTIGATION_REFERENCE_2026-12-01.md

Implementation Phase: Gateway 조사 입력·질문 초점·앱 출처 표시

Timestamp: 2026-12-01 KST

Component: 기존19종 참고 / Gateway / 고정 모델 / 감사·Canary

Expected: 질문의 판단 범위를 유지하며 기존 기록과 대조 목적을 제안하고, 대응·재시험 문안은 별도로 유지

Actual: Gateway용19종 기록 참고와 질문 발췌, 사용자 질문·모델 제목·앱 조사 참고 표시를 구현. 기존 문안·SHA·관측 AI 브리핑 유지. 실제2리비전×3질문에서 새 부하 시험 제안은 제거됐지만 제목·대조 목적 등의 의미 품질은 미충족.

Tests: 최종356 PASS·기존 warning1개, Ruff 통과. 소프트웨어/기존 인증 ASGI HTTP 경계 검사이며 실제 공격 성공률이 아님.

Result: FAIL — 전체 모델 답변 품질. 제공문 분리·기존 기록 제안은 실제6응답에서 확인했으며 앱 표시부는 이후 소프트웨어 검사로 별도 확인.

Native Evidence: 같은 합성 질문6건·각 HTTP200·실제 모델 실행. 각 응답 SHA/FINAL 감사 일치·Canary CHECKED. 원 응답과 이전 FAIL 보존, 재작성/자동 채택/조치0. 마지막 앱 표시부는 추가 native 생성·브라우저 확인을 하지 않음.

Runtime: 소유2수명은 종료 후 자식/리스너0·추가 다운로드0. 기존8878·journal·검토25파일 유지. ELK 기동·SIEM 재전달·VMware/버전 변경0.

PCAP / Rule / Incident / ATT&CK: 새 공격 트래픽·PCAP·규칙·판정 없음. 실제 공격/경보·전체 E2E 인수가 아님.

Evidence: summary.json; private 원 응답·감사·runtime 영수증·검사 로그는 runtime/investigation-evidence-focus-2026-12-01/에 보존하며 커밋 제외.

Git Commit: 이 증거와 함께 전달되는 소스 이력 참조

Previous FAIL: EV-INTEL-055/057/058과 이번 v2/v3 전체 품질 FAIL을 그대로 보존.
