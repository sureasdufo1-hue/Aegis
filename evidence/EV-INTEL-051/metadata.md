# EV-INTEL-051

Evidence ID: EV-INTEL-051

Requirement: 관측 간 제공/누락 필드의 비교와 근거 기반 조사

Design: INVESTIGATION_TIMELINE_2026-11-29 · 2026-12-01 보존 필드 비교 확장

Implementation Phase: 기존 타임라인/API/화면/보고서의 읽기 전용 비교표

Test:86 PASS 합성 회귀, 실제 보존 업무의 API·CUA·다운로드/API 보고서 SHA 일치

Scenario: ff905cba-82d0-484b-8ea5-4ad50f079db3 ↔ 저장 선택58be8912-7ab2-424d-a59c-386730ecbd5d revision3

Timestamp: 2026-12-01KST 기능 확인; 비교 대상 원천 시각은2026-11-29이며 새 트래픽 아님

Component: 기존8878 관제 콘솔·WorkStore 보존 snapshot

Expected: 제공된 동역할 값·누락과 보존 개정의 정확한 비교

Actual: 네트워크 값5개 일치, 원천 시각차−0.001588초, Manager 기록 시각차0, 동일 사건 NOT_ESTABLISHED

Result: PASS — 보존 비교 기능/표시/보고서만

PCAP: 새 캡처 없음; 원 paired 캡처 FAIL 보존

Rule: 기존 원천 metadata만 읽으며 규칙 변경 없음

Incident: source NOT_VERIFIED·기존 원천/분석가 판정·AI 검토·조치 승인 유지

ATT&CK: 새 귀속 없음

Git Commit: 기반73bf7d7; 최종 실제 Git 이력 참조

값 일치와 근접 시각을 동일 흐름·사건·침해나 현재 자산 신원으로 해석하지 않는다. source/전체 상관/E2E 인수·AI 질문 품질은 별도다. 상세 범위와 원장 보존·보고서 hash는 배포 기록/result.json을 따른다.
