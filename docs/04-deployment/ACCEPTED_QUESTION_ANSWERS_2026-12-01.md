# 인증·웹 채택 질문의 실제 조사 답 반영

기존 채택 질문4개에 대해 Manager 원 레코드와 Victim 로그·journal·현재 인터페이스를 읽고 자체 검토한 답을 저장했다. 새 모델 생성이나 원천 사본 수정은 없다.

인증 원 레코드의 SHA가 접수 근거와 일치하고 원 메시지가 Victim auth.log 및 같은 PID·메시지의 journal에 각각1건 일치한다. 실제 인증 비밀번호 실패·반복 공격·침해 판정은 하지 않았다. 원천 발생 시각을 새 조회 근거로 확보했으나 Manager가 원천보다0.748918초 앞서는 원인은 미확인이다.

웹은 보존 EVE의 목적 IP·MAC과 현재 Victim 인터페이스가 일치하며 동일 무해 HEAD 표식의 보존 journal이 있다. 하지만 관측 당시 주소 할당 이력과 불변 자산 식별정보의 결속은 확보하지 못해 해당 답을 UNKNOWN으로 남겼다. 현재 신원 연결 근거를 사건 당시 신원의 완전한 확정이나 침해 판정으로 바꾸지 않는다.

## Phase Result

- Phase: 채택 질문의 실제 근거 조사·답변 검토·체크리스트/보고서 연결
- Status: **PASS — 근거 대조 및 저장·표시·보고서 반영 범위**
- Completed: 인증2개 EVIDENCE_RECORDED, 웹 자산 신원1개 UNKNOWN·시각 대조1개 EVIDENCE_RECORDED
- Runtime Values: 기존 localhost8878, 인증 업무 개정4·웹 개정5. source NOT_VERIFIED·침해 UNRESOLVED·업무 WAITING 유지
- Tests: 실제 원문/로그 대조, 저장 후 질문/전체 답 재조회, 실제 브라우저 상태 확인, 다운로드 보고서 SHA 대조. 신규 테스트 도구/소프트웨어 변경 없음
- Evidence: [EV-INTEL-066](../../evidence/EV-INTEL-066/metadata.md)
- Issues: 사건 당시 자산 할당 이력·시계 역전 원인 미확인. Sensor 직접 EVE 조회는 크기 제한으로 중단. 해당 실패와 기존 FAIL 보존
- Changes: 조사 답 저장2회, 원장89→91개 record. 기존 prefix·AI38파일 동일. 새 모델·조치·지식 승격0
- Git: main; 소스 기준 de0ca68. 이 작업의 저장 답/원문/전체 보고서는 private runtime에 보존
- Gate: 공식 게이트 및 전체 인수 상태 변경 없음
- Next Phase: 사건 시점 주소 할당/자산 식별 근거와 원천·Manager 시계 정합성 자료를 확보하면 별도 조사 답 개정으로 반영한다. 과거 기록을 소급 보정하지 않는다.
