# Canary 보존 인텔리전스·콘솔 실행창 정합화 — 2026-11-30

## Phase Result

Phase: Canary 조사 인텔리전스503 수정·기존 reader의 현재 유한 실행창 연결

Status: PASS — 아래 보존 인텔리전스·문서/수집기 조회 범위. 클러스터 건강·새 Canary 모델 브리핑·전체 Release의 PASS가 아니다.

### Changes / Completed

Canary 업무의 인텔리전스 API가 실제503을 반환했다. 기존 관측 투영기가 Agent와 Indexer 문서 ID를 필수로 요구한 것이 원인이었다. 접수 당시의10필드 Canary 맥락과 요청별 해시·실행 감사 기록을 엄격히 확인하는 `RETAINED_GATEWAY_CANARY_METADATA_ONLY` 분기를 추가했다. Agent·주소·문서 ID는 null로 남기며 자산·CVE·KEV를 추정하지 않는다. 기존 보존 맥락 hash·원천 NOT_VERIFIED·침해 UNRESOLVED·AI 검토·조치 승인은 그대로다.

O1 참고는 고정 이벤트 종류·규칙·Manager 기록·Canary 해시·모델 실행 감사 기록의 역할을 설명한다. 출력 경계 판정, 같은 요청의 HTTP/감사/모델/수신 대조, 권고와 운영 승인 분리의3개 조사 질문과 미확인 사항을 제공한다. 원문 없는 보존 안내이며 현재 모델 실행이나 실제 유출의 증명이 아니다. 기존 조사 화면과 보고서에 연결했다.

Canary 전용 모델 브리핑 계약은 아직 구현하지 않았다. 기존 네트워크 브리핑 준비가 Canary 필드를 버리거나 이를 네트워크/자산 분석으로 해석하지 않도록 명시적인 미지원 사유로 거부한다. 기존 웹·인증 브리핑은 유지한다. 이번 작업은 모델 호출0이며 새 AI 초안 생성·채택을 주장하지 않는다.

### Runtime Values / Evidence

실제 업무 `4530f2e9-048a-41b8-9db6-fddf3fb061f5` revision1에서 인텔리전스 API503→200, 브라우저 Canary 경계/해시·미확인·질문 표시와 보고서 다운로드를 확인했다. 부록8612바이트와 API 보고서는 동일하며 SHA-256은 `41e24fd077f9e7997749a6e7db31cc2307ed21cad3bfe09bcf96b8ddce7b4441`이다. 기존55개 업무 기록의 파일 hash가 그대로이며 새 업무나 판정을 추가하지 않았다. 이전6413B 부록은 당시 결과로 보존한다.

이전 콘솔의 ELK reader 검토기한12:15Z가 만료돼 실제 ELK 실행 중에도 불가용이었다. 같은 CA·credentials·exact backing·role·15분 조회 범위를 유지하고 현재 세션의13:36:10.449557Z 종료 시각에 결속한 새 private 설정을 선택했다. 동일8878 포트·저장소의 표준 콘솔을 재기동했고 모델은 시작하지 않았다. 서버/API와 실제 화면에서 선택 기간의 문서2건, ELK3종 Running, ingress/sink 누계를 확인했다. source review·현재 자산 신원·전체 수집 건강과는 별도다. 현재 선택 설정은 `runtime/ai-canary-elk-2026-11-30/console-current.private.json`이며 기한을 자동 연장하지 않는다.

클러스터 건강 API는 기존 metadata reader에서403이며 앱 health는503/UNAVAILABLE를 반환했다. 권한을 넓히지 않았고 문서 조회200/CONNECTED·수집기200/AVAILABLE와 구분했다. 처음 운영 확인은 health까지 모두 성공해야 한다는 과도한 assertion으로 중단됐으며 각 capability를 분리해 실제 결과를 보존했다. 이것을 클러스터 건강 PASS로 바꾸지 않는다.

수집기 오류 출력 누계2건도 조사했다. 이번 요청이 아닌 이전 native 요청 `969aaf31-0669-4e15-86f5-3a1104ac3670`·`6e2b59fd-4706-455e-b148-9d8f3d454784`의 Manager 완성 레코드 SHA와 일치했고, 사유는 `ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS`였다. 과거 이벤트를 현재 실측으로 재생하거나 오류를 지우지 않았다. 이번2요청의 정상 색인과 별개다.

### Tests / Issues / Next

최신 영향 시험60 PASS, Ruff·JS 구문 검사 통과. 합성 fixture의 정상/차단·모델 true/false/미제공·합성 표식, 잘못된 입력 거부, 기존 UI 연결과 네트워크 브리핑 오해 방지를 확인했다. 최초4 FAIL은 새 테스트가 기존 BriefingUnavailable 대신 ValueError를 기대한 오류였으며 테스트만 수정하고 최초 출력도 보존했다. 시험을 실측 데이터로 세지 않았다.

ELK 실행창 종료 확인은 EV-AI-CANARY-004의 별도 종료 기록을 따른다. 기존 VMware·모델·고정 버전과 이전 FAIL·공식 gate registry는 유지한다. 다음 구현 범위는 Canary 전용 AI 브리핑 입력/출력 계약과 근거가 붙은 조사 권고다. 현재 읽기 전용 인텔리전스 안내·로컬 결론·실제 AI 생성·조치 승인을 구분한다.

최종22:36:31 KST 종료 후 events/runtime API는503·UNAVAILABLE·count=null, 보존 인텔리전스는200·PARTIAL을 확인했다. 실제 수집 화면에서도 수치·접수 가능 여부 미확인과 프로세스·누계 UNAVAILABLE를 표시했고 과거2건이나0건을 현재 값으로 대신하지 않았다. reader 기한을 연장하거나 ELK를 재기동하지 않았다.
