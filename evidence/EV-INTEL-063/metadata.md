# EV-INTEL-063 — 계획 선택·근거별 결손·검토 연결

- Requirement: 기존 조사 가이드·근거별 결손을 연결하고 모델이 계획 선택과 이유 설명을 수행한다.
- Design: `docs/03-design/OBSERVATION_PLAN_SELECTION_2026-12-01.md`
- Implementation Phase: 관측 인텔리전스 계획 선택·검토·보고서. 전체 프로젝트 IN PROGRESS.
- Test: 최종 관련23파일369 PASS·경고1개·60.21초. 이전366/84 검사와 중복 합산하지 않는다. 합성 fixture 검사와 실제 모델 의미 품질을 구분한다.
- Scenario: 동일 보존 인증 `539998cf-4f88-4307-a6a7-3c9dc5957708`·웹 `3b8504e5-71f8-490c-a32b-c2c1599c8953`. 새 트래픽·원천 로그 확보·PCAP 인수는 하지 않았다.
- Timestamp: 2026-12-01 KST. 실제 생성·정리 UTC는 private 원 영수증과 요약에 기록한다.
- Component: 기존 VMware·ELK·Wazuh·고정 모델 유지. 새 원격 서비스나 버전 변경 없음.
- Expected: 앱 작성 계획·근거별 결손을 보존하고 모델 이유가 미확인을 결론으로 바꾸지 않는다.
- Actual: 최종 두 요청 모두 HTTP200·계획 P1/P3 선택. 인증106.341초·웹124.625초. 인증 이유는 실제 인증 거부를 전제한 것으로 읽히며, 웹 이유는 신원 미확인을 불일치로 단정했다. 두 설명을 기각했다.
- Result: 계획 선택·결손·작성 주체 구분·실제 기각→보고서·모델off 재조회는 PASS. 모델 설명 품질은 FAIL. 실제 UI 화면은 NOT VERIFIED. 최종 채택·새 AI 체크리스트 저장·조치0.
- Preservation: 원 AI 파일32개 복사. 불변/무관28파일·과거 모든 초안·검토 원장 prefix 보존. 조사 원장과 공식 게이트 byte-identical. 이 묶음의5개 모델 요청은 모두 공개하며 이전 FAIL·중간 기각 초안을 보존한다.
- Runtime: 소유 모델 세션3개 CLI exit0·잔여 소유 자식/리스너0·캐시 보존. 모델 비활성 콘솔로 복귀. ELK3종8.19.20 실행·localhost9201/5602 유지. 운영창 미래 종료 성공은 미확인.
- PCAP / Rule / Incident / ATT&CK: 새 실증·판정·매핑 없음. 기존 근거와 FAIL 유지.
- Git: `main`, 시작 HEAD `c980db2453d80465c014c522c43be348dba4cc11`. 실행 source pin은 관측 working-tree 바이트 기준이며 Git blob SHA와 구분한다.

원 설정·자격증명·전체 모델/복구 자료는 private runtime에 보존하며 커밋하지 않는다. 모델이 선택한 앱 질문을 모델 작성 문장으로 집계하지 않는다. LOCAL_SELF_REPORTED 검토를 실제 외부 분석가 인수나 운영 조치 승인으로 바꾸지 않는다.
