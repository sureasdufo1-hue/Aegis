# 상관 후보의 출처·심각도·사건 식별

기존15분 event-time 상관과24시간 batch의 판단 정확성 수정이다. VMware·IDS/SIEM·모델·고정 버전·UnifiedSecurityEvent·WorkStore schema·운영 조치 경계를 바꾸지 않는다.

직접 CorrelationEngine 호출도 같은 source IP에서 선언 provenance별·입력 표현형별로 별도 창을 계산한다. 합성·미확인·RUNTIME 선언 자료와 명시 metadata/NormalizedAlert가 서로의 단계·critical·창 끝점을 제공하지 않는다. RUNTIME 선언은 실측 승인·신원 증명이 아니다. 기존 CLI/API/telemetry의 caller별 출처 분리도 유지한다. 같은 선언 출처의 여러 대상은 기존처럼 후보에 포함될 수 있으나 같은 자산·공격·침해를 확정하지 않는다.

최고 심각도는 실제 actionable 입력의 INFO/LOW/MEDIUM/HIGH/CRITICAL 중 최댓값이다. metadata에 제공된 심각도가 없으면 null을 유지한다. INFO/LOW를 MEDIUM으로, batch INFO를 LOW로 올리지 않는다. 중립 volume/진단은 원 관측에 남아도 단계·dwell·심각도·MITRE·플레이북의 근거로 사용하지 않는다. 배치의 입력 범위는 명시 reference_time을 포함한 `[reference_time-lookback, reference_time]`이며 미래 이벤트는 제외한다.

새로 계산하는 legacy 후보 ID는 `INC-{src}-{declared-provenance}-{last-actionable-epoch}` / `CMP-{src}-{declared-provenance}-{first-actionable-epoch}`다. 출처가 다른 같은 IP·시각 후보의 ID 충돌을 줄이며 현재 결과/캐시의 식별 키다. 암호학적 원문 증명·UUID trace ID·자산 신원은 아니다. 과거 저장 ID·journal·보고서를 재작성하거나 IP 접두어로 새 ID에 연결하지 않는다.

사건 상세·해석·legacy AI 생성/캐시 조회는 정확한 ID가 유일할 때만 선택한다. 미등록 ID404, 중복 정확 ID409, 잘못된 ID422다. 해석/AI 경로는 첫 번째 객체나 같은 IP의 다른 사건을 대신 쓰지 않는다. 합성 단위 AI 처리 뒤 동일 ID가 중복/변경되면 초안을 게시하지 않고, 캐시 조회도 모호한 원천을 무효화한다. 이미 봉쇄된 legacy HTTP 쓰기는 다시 열지 않는다. 실제 원 판정·AI 검토·조치 승인은 변경하지 않는다.

기존 한국어 수동 조사·관측 인텔리전스·타임라인은 별도 계약을 유지한다. 이 수정은 전체 ANALYSIS/TUNE/E2E 인수가 아니며 실제 패킷·모델·색인 성능의 새 증거를 만들어내지 않는다.
