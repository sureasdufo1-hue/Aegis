# 오픈소스 참고 운영 대시보드 적용

2026-12-01 KST. Tabler 실제 화면과 Wazuh/Grafana 공개 프로젝트를 검토하고 기존 콘솔에 운영 로그 화면을 추가했다. [설계·출처](../03-design/OPERATIONS_DASHBOARD_DESIGN_2026-12-01.md)에 참고 범위와 MIT 아이콘5개의 원 라이선스·고정 commit을 기록한다.

## Phase Result

- Phase: 운영 중심 대시보드 UI·기존 로그/조사 연결
- Status: **PASS — 아래 구현·소프트웨어 검사 및 실제 데스크톱 표시/조회/이동 범위**
- Completed: 상단5지표, 읽기 상태4종, 제한 시간 분포, SSH/HTTP 분류, 업무 분포, 필터 표, 기존 업무 바로가기. 사례·자산·AI는 펼치기 영역에 유지
- Runtime Values: 같은 localhost8878·private config·모델off. 표준 콘솔만 graceful 재기동. VMware·ELK·모델·고정 버전 변경 없음
- Tests: 영향 검사119 PASS·기존 경고1. 이후 눈금/분류 문구 수정 관련37 PASS·경고1, 최종 독립 UI/정적 파일 계약10 PASS·경고1, Node 구문 검사 및 새 테스트 Ruff 통과. 실행 수는 합산하지 않음
- Evidence: [EV-UI-010](../../evidence/EV-UI-010/metadata.md)
- Issues: 실수신 최근15분의 제한 반환 집합0건. 양성 SSH/HTTP 그래프의 실측 비영(非零) 인수는 아님. 전체 요청 수·세션·전체 수집량은 미수집. 모바일 CSS 재배치만 구현했고 기기 실측은 미확인
- Changes: 기존 정적 파일 허용 목록에 정확한7경로 추가, 읽기 작업의 대시보드 접근 허용. 쓰기 권한·TTL·원천 분류 변경 없음
- Git: main; 작업 전 기준 cd35b94. 기존 다른 작업의 수정은 보존
- Gate: 공식 완료 게이트 변경 없음. 전체 프로젝트 IMPLEMENTATION IN PROGRESS
- Next Phase: 정상 운영에서 새 인증·웹 기록이 생기면 현재 그래프를 대조한다. 양성 수치를 보이게 하려고 합성 값이나 보존 값을 현재 집계에 주입하지 않는다. 전체 이력/세션 패널은 별도 수집 범위를 확정한 뒤 확장한다.
