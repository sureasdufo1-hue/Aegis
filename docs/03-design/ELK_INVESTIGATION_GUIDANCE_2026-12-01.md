# ELK 보존 관측의 조사 안내

기존 ELK 업무·인텔리전스·AI 준비·보고서에 같은 조사 질문을 연결한다. 새 원천 수집·원문 저장·모델·운영 서비스·검증 체계를 만들지 않는다.

validate_elk_native 계약을 만족하는 미검토 관측과 soc-wazuh-manager, 정확한 Agent ID/이름·규칙·숫자 level 조합에만 안내한다. Sensor001/100102/10은 웹 탐지, Victim002/100130/3은 웹 접근, Victim002/등록된 RULE_OUTCOMES의 정확 level은 인증 규칙 조사 안내다. 앞자리0이 다른 규칙 ID·다른 Agent·미지원 규칙은 기존 일반 안내를 유지한다.

안내의 근거 역할은 LOCAL_RULE_CATALOG_GUIDANCE_NOT_EVENT_CLASSIFICATION이다. 규칙 목록은 동작·서명·SID·인증 결과·실제 영향의 관측 증거가 아니다. 과거 판정/PCAP/Snort와 다른 요청을 합치지 않는다. 보존 metadata는 현재 reader가 만료돼도 조사에 쓸 수 있으며 source UNAVAILABLE·원천 NOT_VERIFIED·UNRESOLVED를 유지한다.

후속 조사는 판정 대상→같은 요청의 실제 영향 근거→필요한 탐지를 유지하는 개선 검토로 이어진다. 질문은 O1 참고이며 새 실측 결과나 개선 후보 등록이 아니다. 재시험 기준은 PLANNING_ONLY/results_available=false다.

AI 입력은 ELK 출처·Manager 기록/ELK 수신 시각 역할·선언 출처를 유지한다. O1에 없는 발생 시각·Manager ID·SID는 null이다. 맞춤 질문은 별도 investigation_guidance로 전달하며 system은 규칙 안내를 관측 사실로 취급하지 않도록 구분한다. 동일 마스킹·입력 검사·참조·모델/검토 계약을 유지한다. 입력/인텔리전스 hash 변경은 이전 초안·채택을 현재 근거의 승인으로 재사용할 수 있다는 뜻이 아니다.

고정 VMware·모델·런타임·ELK/IDS/SIEM 버전과 기존 FAIL을 유지한다. 이번 묶음은 실제 모델 생성 품질이나 전체 E2E를 인수하지 않는다.
