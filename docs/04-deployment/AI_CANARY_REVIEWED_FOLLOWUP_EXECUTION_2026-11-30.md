# Canary 검토 답변과 미적용 개선 후보 연결

Status: **PASS — 보존 답변·미적용 후보·보고서 연결의 제한 범위**. 실제 비밀 유출·침해·원천 승인·전체 릴리스 완료는 아니다. VMware·모델·IDS/SIEM 고정 버전과 이전 FAIL을 유지했다.

## 구현과 수행

기존 개선 후보 서비스의 일반 자산/제품 버전 중심 문구를 Canary 원천에 한해 조정했다. 요청별 합성 경계 표식·Manager 기록·실행 감사 주장을 설명하고 실제 비밀 노출·침해 근거와 구분한다. 기존 계약·저장 형식·고정 플레이북 경로는 유지하며 다른 사건의 문구와 후보를 덮어쓰지 않는다.

2026-11-30 23:18:25 KST 브라우저에서 채택 질문의 답2개를 기존 업무 개정2에 저장했다. 첫 답은 EVIDENCE_RECORDED/O1, 실제 비밀·서비스 영향은 UNKNOWN/O1이다. ‘근거 기록’은 검증 성공이 아니다. 업무 최신 개정을 다시 조회한 뒤 기존 개선 후보 화면을 열었다.

23:20:23 KST PLAYBOOK_UPDATE 후보 `6a3367fb1fac0c3fb506d4b54868022b33baa0e68656e806a2fcef1c7e743f6e`를 명시 생성했다. CURRENT 결속·PROPOSAL_ONLY·applied=false를 실제 UI와 API에서 확인했다. 모델 호출0·규칙 변경0·운영 조치0·승인요청0이며 RAG 지식으로 등록하지 않았다.

기존 업무·질문·후보 보고서19,437B를 브라우저에서 내려받았다. 후보 ID·UNKNOWN·applied=false와 답변이 포함된다. 원천은 NOT_VERIFIED·침해 UNRESOLVED로 유지한다. 상세 [조사 기록](../07-investigation/AI_CANARY_REVIEWED_ANSWERS_2026-11-30.md).

## 확인과 보존

구현 묶음 뒤 영향 시험59 PASS·0 FAIL·0 SKIP(1 warning), Ruff 통과. 합성 CHECKED/LEAK와 입력 출처·실행 감사값을 구분하는 후보 생성 계약과 기존 일반 관측 경로를 확인했다. 실제 모델을 새로 실행한 증거로 집계하지 않는다. 이전119건과 합산하지 않는다.

설정·기존 review/draft·기존 후보를 복사했다. 원 journal 사본과 API 응답의 로컬 파일명이 겹친 문제를 발견해, 이전에 확보한55건 journal baseline을 현재 journal의 처음55건과 전부 대조한 뒤 별도 이름으로 보존했다. 이55건은 그대로이고 대상 업무 개정2 한 건만 추가되어 총56건이다. 기존 draft/review와 후보 파일은 바이트 불변이다.

기존 보충 플레이북 SHA와 `evidence/runtime-gates.json` SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`는 불변이다. 모델 비활성 표준 콘솔8878을 유지하고 ELK는 중지 상태다. 기존 Wazuh 경유 수집의 새 인수나 ELK 실시간 가동 PASS를 부여하지 않는다.

Evidence: [EV-AI-CANARY-008](../../evidence/EV-AI-CANARY-008/metadata.md).

다음 구현은 Canary 경계 관측·미확인 영향·미종결 조사와 미적용 후보를 관제 홈에서 구분해 볼 수 있도록 기존 업무 집계에 연결하는 것이다. 새 원문 저장 인수·모델 추가·Track A 배포로 확장하지 않는다.
