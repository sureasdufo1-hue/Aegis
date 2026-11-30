# DESIGN-ISSUE — ELK 경유 탐지 좌표 누락

Original Design: 승인 Wazuh metadata fragment는 Manager 시각·규칙·Agent·주소와 JSON 정수 포트만 전송한다. 원문·payload·자유 서명은 HASH_ONLY 정책으로 제외한다. ELK 등록 관측은 SID/rev/발생시각 미제공을 강제했다.

Observed Problem: 기존 실제 Manager 레코드에서 EVE timestamp·event_type·proto·포트·SID/rev는 제공되지만 숫자는 Wazuh가 문자열로 디코딩했다. 투영기는 포트를 버리고 EVE 좌표는 선택하지 않아 이후 상관분석의 원천 발생시각/SID 조건을 충족할 수 없었다. Manager 시각이나 Wazuh 규칙 ID로 대체할 수 없다.

Decision: 기존 envelope·stream·create-only ID·HASH_ONLY 정책은 유지한다. JSON decoder, suricata 그룹, alert 구조가 있는 원천에서만 선택적인 `wazuh.suricata` 좌표 fragment를 전송한다. 별도 `SURICATA_ALERT_COORDINATES_V1` 계약으로 발생시각·SID·rev를 구분하고 protocol은 제한된 라벨만 전송한다. 포트와 좌표 정수는 원 JSON 정수 또는 정확한 정규 십진 문자열만 범위 검사 후 정규화한다. ES의 암묵 coercion은 계속 끈다. 누락·잘못된 선택 좌표는 생성하지 않고 생략을 기록한다.

Time Policy: @timestamp는 기존 Manager 기록 시각, event.ingested는 실제 수신 시각으로 유지한다. 선택 EVE timestamp는 별도 필드이며 ONLINE에서는 기존 ±10분 조건을 적용한다. OFFLINE_REPLAY는 명시된 역사 시각을 유지한다.

Security Impact: 원문·payload·자유 서명·사용자/토큰은 새 ES에 복사하지 않는다. 선택 fragment는 실제 Suricata 신원·실측 승인·침해를 인증하지 않는다. 엄격 매핑/FLS는 새 좌표 필드만 명시 추가한다. reader/조사 관측은 같은 계약 marker를 검증하고, 과거 marker 없는 관측의 None·해시·FAIL을 그대로 보존한다. 누락 좌표를 과거 문서에 보충하거나 재색인하지 않는다.

Migration Impact: VMware·모델·Wazuh·Suricata·ELK 버전/포트/볼륨/망/기존 UnifiedSecurityEvent 계약은 변경하지 않는다. 기존 metadata envelope에 선택 하위 계약을 추가하는 수집 경로 보완이다. 같은 원 레코드는 기존 create-only ID를 유지하므로 기존 문서를 덮어쓰지 않는다. 새 문서의 좌표 전달은 별도 실제 실행 결과가 있을 때만 PASS로 판정한다. 배포 전 사본·구문 검사와 적용 매핑/role 범위를 확인한다.
