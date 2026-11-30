# ELK 보존 관측의 조사 안내

기존 ELK 업무·인텔리전스·AI 준비·보고서에 같은 조사 질문을 연결한다. 새 원천 수집·원문 저장·모델·운영 서비스·검증 체계를 만들지 않는다.

validate_elk_native 계약을 만족하는 미검토 관측과 soc-wazuh-manager, 정확한 Agent ID/이름·규칙·숫자 level 조합에만 안내한다. Sensor001/100102/10은 웹 탐지, Victim002/100130/3은 웹 접근, Victim002/등록된 RULE_OUTCOMES의 정확 level은 인증 규칙 조사 안내다. 앞자리0이 다른 규칙 ID·다른 Agent·미지원 규칙은 기존 일반 안내를 유지한다.

후속 일반 보안 관측 안내: Sensor001/soc-sensor/100100/level3은 `security-observation` 안내를 사용한다. 100100에는 여러 IDS 경보가 연결되므로 이 조합을 UA 탐지의 식별자로 쓰지 않는다. 별도 근거에서 UA 관측을 확인한 경우의 도구 자기신고 한계, 같은 요청의 UA·웹 표식을 별도 공격 단계로 합산하지 않는 기준, 원문 해시와 흐름·트랜잭션의 관련성 확인 질문을 제공한다. ELK metadata 계약은 그대로 유지하고 SID·서명·발생 시각을 채우지 않는다. 이 질문도 기존 AI `investigation_guidance`의 허용 종류로 전달하며 관측 사실·원천 검토·AI 채택·조치 승인으로 승격하지 않는다.

일반 관측의 한국어 질문 계약: 위의 정확한100100 조합과 기존 grounding V2에서만 자연스러운 단일 의문문을 허용한다. 질문 본문에 고정 근거 접두문이나 raw 필드 이름을 강제하지 않는다. 실제 참조 배열·등록 후보의 주소/필드 역할·허용 시각·원천 주장·조치 금지 검사는 그대로 수행한다. 복수 물음표와 설명문 뒤 질문을 붙이는 출력은 거부한다. 일반 규칙 안내를 관측 사실로 전이하지 않으며, schema 통과만으로 한국어 품질 PASS를 주지 않는다. system/schema는 기존 input SHA에 결속되므로 수정 전 초안과 검토를 새 입력의 채택으로 승계하지 않는다. 다른 웹·인증·Canary 계약은 변경하지 않는다.

후속 역할 누락 수정: 같은 trusted `candidate_link_targets` 중 해당 질문이 인용하는 후보만 골라, 생성 schema의 context_question에도 실제 주소 필드의 자연어 역할을 요구한다. 목적 IP 후보라면 목적 IP/목적지 IP/대상 IP 등 기존 후행 검사가 인정하는 표현을 허용하며 문장 내 위치는 자유다. 후보가 없으면 역할을 새로 만들지 않는다. 다른 주소 역할·허위 주소·시각·명령을 거부하는 후행 검사는 그대로 유지한다. 참조·질문·모델·출력 필드는 추가하지 않고 schema와 검사 사이의 누락 기준만 정합화한다.

안내의 근거 역할은 LOCAL_RULE_CATALOG_GUIDANCE_NOT_EVENT_CLASSIFICATION이다. 규칙 목록은 동작·서명·SID·인증 결과·실제 영향의 관측 증거가 아니다. 과거 판정/PCAP/Snort와 다른 요청을 합치지 않는다. 보존 metadata는 현재 reader가 만료돼도 조사에 쓸 수 있으며 source UNAVAILABLE·원천 NOT_VERIFIED·UNRESOLVED를 유지한다.

후속 조사는 판정 대상→같은 요청의 실제 영향 근거→필요한 탐지를 유지하는 개선 검토로 이어진다. 질문은 O1 참고이며 새 실측 결과나 개선 후보 등록이 아니다. 재시험 기준은 PLANNING_ONLY/results_available=false다.

AI 입력은 ELK 출처·Manager 기록/ELK 수신 시각 역할·선언 출처를 유지한다. O1에 없는 발생 시각·Manager ID·SID는 null이다. 맞춤 질문은 별도 investigation_guidance로 전달하며 system은 규칙 안내를 관측 사실로 취급하지 않도록 구분한다. 동일 마스킹·입력 검사·참조·모델/검토 계약을 유지한다. 입력/인텔리전스 hash 변경은 이전 초안·채택을 현재 근거의 승인으로 재사용할 수 있다는 뜻이 아니다.

고정 VMware·모델·런타임·ELK/IDS/SIEM 버전과 기존 FAIL을 유지한다. 이번 묶음은 실제 모델 생성 품질이나 전체 E2E를 인수하지 않는다.
