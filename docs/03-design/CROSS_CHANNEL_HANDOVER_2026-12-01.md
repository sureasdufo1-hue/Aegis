# 관측 채널별 교대 요약과 보존 비교

기존 WorkStore·handover endpoint·timeline·보고서를 사용한다. VMware·모델·고정 버전·원 판정·조치 승인·journal 저장 스키마는 변경하지 않는다.

교대 요약은 최신 저장 업무를 읽고, 미종결 업무를 SSH 인증·웹 서비스·AI Canary/Gateway·ELK 수신 사본·보존 사건·자산 조사·기타 관측으로 나눈다. 인증/웹/ELK는 명시된 source_scope, Canary는 고정 signature/rule 쌍과 token digest의 존재로만 분류한다. 제목·IP·규칙 번호만으로 다른 자료 종류를 추정하지 않는다. 채널은 고유 사건·침해·전체 수집 건강의 집계가 아니다.

합성 기본 제외는 context의 synthetic/SYNTHETIC뿐 아니라 보존 observation의 strict boolean synthetic_marker_present=true도 따른다. 원천 NOT_VERIFIED는 그대로 유지한다. unknown_marker_present=true는 입력 출처 미확인 선언이며, false나 model_executed=false를 실측/합성 판정으로 바꾸지 않는다. 명시적으로 합성 포함을 선택하면 해당 업무를 ‘합성 입력 선언’으로 표시한다. 원 기록을 다시 쓰지 않는다.

응답에 channel_counts(전체 미종결 업무 기준), synthetic_excluded_count와 행별 channel/input_origin을 추가한다. 반환 행은 기존 최대50개다. UI 채널 버튼은 반환된 목록만 필터하며 전체 채널 건수와 실제 표시 건수를 구분한다. 추가 조회·자동 접수·모델 호출·상관 저장을 하지 않는다. 범위 변경 시 기존 내려받기 스냅샷을 폐기하고 명시 재조회한다. 보고서는 UI 필터와 관계없이 받은 교대 스냅샷 전체이며 해당 응답의 정확한 Markdown을 내려받는다.

교대 카드에서 기존 업무로 이동한 뒤 기존 timeline에서 다른 업무를 최대8개 명시 선택한다. 서로 다른 시각의 인증·웹·Canary·ELK 자료를 비교하더라도 같은 요청·공격·자산·인과관계를 자동 확정하지 않는다. ELK 사본은 별도 채널이며 원천과 합산한 고유 경보 수가 아니다. 시각 역할·현재/보존 상태·별도 LOCAL_SELF_REPORTED 의견과 원 판정은 기존 계약대로 구분한다.

이번 변경은 timeline의 저장 projection·digest·검증 규칙을 바꾸지 않는다. 과거 선택/보고서/AI 검토를 재계산해 덮어쓰지 않으며, 현재 원천이 만료/미구성인 비교는 RETAINED_WITH_CHANGES로 보존한다. 구현·실제 확인 범위는 EV-INTEL-039에 별도로 기록한다.
