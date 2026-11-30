# 일반 보안 관측의 조사 안내·AI 입력 연결

Status: FAIL — 실제 모델 질문 품질은 미인수다. 구현·선택 로컬 검사·실제 인텔리전스 화면/보고서 연결은 아래 범위에서 PASS다. 전체 E2E나 프로젝트 완료를 주장하지 않는다.

## 구현

새 UA 규칙9000010/11r3 경보는 Wazuh100100으로 수신됐으나, 기존 맞춤 조사 안내는 웹100102·웹 접근100130·인증 규칙만 지원했다. 정확한 Sensor001/soc-sensor/100100/level3·Manager 이름·ELK 계약을 만족하는 경우 일반 보안 관측 안내를 추가했다. 100100은 여러 IDS 경보의 일반 규칙이므로 UA 전용 분류로 쓰지 않는다.

안내는 판정 대상→같은 요청과 다른 공격 단계의 구분→자기신고 문자열의 의도·영향 한계다. UA만으로 실제 Nikto/ffuf 실행·정찰을 확정하지 않고, 같은 요청의 UA·SQL 표식을 별도 단계로 합산하지 않는다. 사본에 없는 SID·서명·원 발생시각·Manager ID를 채우지 않는다. 기존 인텔리전스 카드·후속 조사·보고서의 질문3개로 이어지고, AI 준비의 허용 종류에도 포함했다. 원문 저장/재조회 인수·새 인프라·새 검증 프레임워크는 추가하지 않았다.

실제 첫 모델 질문은 여러 설명문과 어색한 어미가 섞였다. 출력 schema를 통과했지만 로컬 품질 검토에서 반려했다. 원인은 기존 V2의 본문 접두문/필드명/문장 순서 강제가 자연스러운 질문 작성을 방해할 수 있다는 것이다. 일반100100 경로에만 자연스러운 단일 의문문 system/schema를 적용하고 복수 물음표·설명문 뒤 질문을 거부했다. 정확한 참조 배열·등록 후보 필드/주소 역할·시각·원천 주장·조치 금지 검사는 그대로 수행한다. 다른 웹·인증·Canary 계약은 유지한다. system/schema는 기존 input SHA에 결속돼 이전 초안·반려를 새 초안의 채택으로 승계하지 않는다.

## 확인과 보존한 실패

최종 영향 검사142 PASS/1 기존 deprecation warning, Ruff/whitespace 통과다. 최초67 PASS/3 FAIL은 새 질문 종류가 AI 입력 허용 목록에서 빠진 실제 구현 결함이었고 함께 수정했다. 중간141 PASS/1 FAIL은 새 후보 역할 테스트가 목적 IP가 없는 기본 fixture로 후보 없음 분기를 실행한 문제였다. 목적 IP와 후보 존재 assertion을 명시한 뒤 최종142에서 참조·주소·역할·조치·문장 검사와 인증/Canary 회귀를 확인했다. 중간 건수를 합산하지 않으며 첫 실패 로그를 보존한다.

실제 보존 업무 `0ea51157-b89e-4c09-911f-ac48973575b0`의 인텔리전스·입력 준비에서 질문3개와 LOCAL_RULE_CATALOG_GUIDANCE_NOT_EVENT_CLASSIFICATION 역할을 확인했다. 최초 입력 SHA는 `5c49b18a0117917ede1f0e8921fae888f9f49bb8d6dfecf13c34867df9950be9`이며 수정 후 system/schema 입력 SHA는 별도 preparation-summary02에 기록한다. 실제 화면에서 자산 후보·과거 사례·미확인·일반100100 질문·후속 안내를 확인했다. 과거 웹 사건이 현재 UA와 같은 사건이라고 연결하거나 새로운 관계 판정을 저장하지 않았다.

고정 Qwen2.5 7B Q4_K_M/8K·Ollama0.33.3의 기존 소유 runtime으로 두 번의 별도 유한 세션에서 각1회만 생성했다. 다운로드·버전·캐시 위치 변경·자동 재시도·fallback은 없다. ELK는 이번 모델 확인 중 기동하지 않았으므로 동일 ELK 부하 성능 대조가 아니다.

|실제 요청|관측|판정|
|---|---|---|
|첫 생성|HTTP200,138.664초,고정 모델 신원 확인,초안 반환|한국어 질문이 불명확해 로컬 REJECTED·품질FAIL|
|자연어 질문 계약 수정 후|HTTP503,117.597초,실제 응답/후행 신원 확인|CANDIDATE_FIELD_ROLE_MISSING으로 출력 거부·품질FAIL|

첫 초안 SHA738d72b639eccd885487beff3c2476dc41e20fe6fdf4e02a7331c7a5c79e5991과 명시 반려를 private 보존했다. 둘째는 COMPLETED_OUTPUT_REJECTED이며 새 채택 초안을 만들지 않았다. validator를 완화하거나 모델 출력을 사람이 고친 문장으로 바꿔 성공 처리하지 않았다. 첫 API 준비 요청의 local-review 헤더 누락403도 모델 dispatch 전 기록으로 보존하며 실제 모델2회에 더하지 않는다. 각 요청의 시간은 이 실행의 요청 구간이며 냉기동/재사용 SLA나 성능 개선률이 아니다.

## 화면·보고서와 정리

기본 콘솔로 돌아온 뒤 실제 UI는 이전 생성 실패·현재 초안 없음·생성 비활성을 표시했다. 실패를 안전 판정이나 채택으로 표시하지 않았다. 새 일반 관측 안내를 포함한 업무·AI 보고서13902bytes를 실제 브라우저에서 내려받았다. 과거 반려 원본과 별개이며 해시는 cleanup-summary/manifest에 기록한다.

조사 원장77개는 변경 전과 바이트 동일(SHA3bad49b4a830fff458de53599df99d423a8665157cd3e9b16bdf6aa7f728aec6)이다. 원천NOT_VERIFIED·침해UNRESOLVED·accepted=false·업무CLOSED revision2를 유지했다. 새 원 판정·조치·승인·개선 후보를 만들지 않았다. 모델 검토만 LOCAL_SELF_REPORTED 반려1건이다.

소유 모델 세션 두 개의 runner는 exit0으로 종료했고, 두 native lifetime 영수증은 각 generate1/listeners_after=[]/remaining_owned_children0을 확인했다. 영수증의 lifetime PASS를 질문 품질 PASS로 세지 않는다. 기본127.0.0.1:8878은 model/ELK reader off로 복구했다. VMware·IDS/SIEM/ELK·모델 고정 버전과 기존 FAIL은 유지했다.

## Phase Result

Phase: 일반 관측 조사 안내·AI 입력·실제 질문 품질 확인
Status: FAIL — 실제 모델 질문 품질 미인수
Completed: 맞춤 일반 안내·질문3개·AI 입력 누락 수정·단일 의문문 계약·실제 UI/보고서·반려/거부 보존
Runtime Values: 기존8878·Qwen2.5 7B Q4_K_M8K/Ollama0.33.3·원장77개 불변
Tests:142 PASS(합성 영향 검사);실제2생성 모두 품질FAIL;화면/보고서 연결PASS
Evidence: EV-INTEL-047
Issues: 주소 역할을 유지하는 자연스러운 실제 모델 질문 생성이 남음;새 웹/UA 관계 확정·전체 E2E 미인수
Changes: 기존 handoff·AI 준비/질문 계약·영향 검사·설계/실행 문서
Git: 기반b732c88;최종 실제 커밋 참조
Gate: 전체 승격0·기존 및 이번 FAIL 유지
Next Phase: 후보 필드 역할을 유지하는 질문 생성의 결함을 수정하되 무제한 모델 재시도와 검사 완화를 피한다. 인텔리전스 안내는 독립적으로 계속 사용하며 Track A는 v3.0 유지.
