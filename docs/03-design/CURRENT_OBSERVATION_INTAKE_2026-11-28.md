# 현재 수신 관측과 로컬 조사 접수

2026-11-28. [후속 전달 계획](../04-deployment/OPERATIONAL_SOC_INTELLIGENCE_DELIVERY_PLAN_2026-11-28.md)의 묶음A 구현 계약이다. 기존 실측 경보 admission·통합8도메인 이벤트 스키마·판정/조치 승인·모델/VMware/버전 기준은 변경하지 않는다.

기존 [조사 업무](INVESTIGATION_WORKFLOW_2026-11-27.md)의 case/asset 허용 조건은 그대로 두고 별도 subject_type `observation`을 추가한다. 이 대상의 origin은 `unverified`, source_origin은 `NOT_VERIFIED`, signals는 빈 배열로 한정한다. 보존 실측 case로 등록하거나 기존 승인 경보 집계에 포함하지 않는다. 접수는 조사를 위한 로컬 업무 작성이며 원천 검토/침해 판정이 아니다.

기존 ReaderProfile/VerifiedWazuhReader/LiveConsoleAdapter로 선택한 정확한 인덱스·Sensor Suricata alert·제한 metadata 응답을 재사용한다. 신규 `received` 목록은 이 조회 결과의 미검토 관측이며 기존 `current.alerts`는 독립 commitment를 만족한 행만 유지한다. synthetic/UNKNOWN 표식이 관찰되면 그대로 표시하고 미관찰을 실측 증명으로 사용하지 않는다. 완전한 응답만 표시하며 한도 초과/부분 응답은 실패로 비운다. 건수/그래프는 같은 Manager 시각 조회창의 수신 목록만 계산한다. EPS/전체 사건 수/센서 건강/위험도/차단 수를 추정하지 않는다.

관측 ID는 index/document/Manager event ID 조합의 SHA로 안정화한다. 이 해시는 중복 구분이며 원문 무결성·인증 증거가 아니다. HTTP는 이 opaque ID와 분석가 메모만 제출하고 서버의 최신 cache가 사실·원천 식별자·source_context_sha256을 만든다. context hash는 원천 identity/metadata에 결속하고 조회 시각만 바뀔 때에는 변하지 않는다. 원천 사실이 바뀌면 기존 업무의 결속을 재확인 대상으로 표시한다.

신규 접수는 reader 검토기한과 응답 freshness 안에서만 허용한다. 자료 만료/연동 단절 후 새 접수는 거부하지만 이미 기록한 업무·개정 이력·metadata 보고서는 남긴다. 업무 재조회가 자동 Indexer 쿼리나 모델 호출을 일으키지 않는다. 원천 binding CURRENT는 cache의 같은 metadata와 일치한다는 의미이며 실측 승인/패킷 가시성/현재 침해를 뜻하지 않는다.

표준 host 설정은 기존 v1을 호환하고 선택 `indexer_reader` 선언을 추가한다. 운영자가 지정한 private JSON·credential/CA SHA·leaf pin·정확한 index·UTC review expiry를 검사해 기존 reader를 구성한다. 시작 시 네트워크/모델/VM 호출은 없다. 선택 reader의 실패/만료는 해당 기능만 UNAVAILABLE로 처리하고 수집 로그·기존 사건·검토·업무를 유지한다. 신규 정보성 웹 규칙100130은 기존 수집 로그 경로에서 계속 확인하며 Suricata 전용 reader의 DLS를 넓혀 섞지 않는다.

첫 화면 범위는 현재 관제를 기본으로 하고 보존 실측은 기존 범위 전환으로 제공한다. 원천 미검토 관측·실측 승인 경보·보존 사건을 시각적으로 구분한다. 기존 loopback/동일 origin 쓰기 보호·로컬 자기기재 검토자 표시를 유지하며 새 외부 endpoint/원격 collector/자동 조치를 추가하지 않는다.

기능 확인은 묶음 완성 후 실제 제한 조회·같은 metadata의 접수/중복/보고서·만료 후 업무 보존과 필요한 영향 검사로 한정한다. 관측 metadata의 연결을 전체 SIEM/E2E 인수로 확대하지 않는다.
