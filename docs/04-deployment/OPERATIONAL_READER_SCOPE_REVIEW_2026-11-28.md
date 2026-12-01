# 표준 관제 reader의 명시적 날짜 범위 검토

2026-11-28 KST. 실제 관제 연결을 위한 수동 운영 변경 검토다. 과거 [reader 검토](CURRENT_READER_AND_CASE_REVIEW_2026-11-26.md)의 자동 날짜 확대 금지·최소 권한·원복 조건을 유지한다. 애플리케이션에 자동 갱신·와일드카드·admin fallback을 추가하지 않는다.

적용 전 TLS CA/hostname/leaf를 검증한 조회로 기존 reader sole role·빈 backend roles와 기존 index permission 두 항목(.24/.25, .26)을 확인했다. 실제 `wazuh-alerts-4.x-2026.11.28`의 UUID와 CORE23개 필드 materialization도 확인했다. 이 사전 조회의 security mutation/data write는0이다. 과거 application 검토는 만료 상태다.

이번 적용 대상은 이 구체적 `.28` 한 인덱스의 CORE23 scalar leaf 읽기 entry 하나다. 기존 user/password/mapping·과거 permission·cluster/tenant 권한은 유지한다. DLS는 Sensor001/name·Manager·json decoder·EVE경로·alert의6조건, 행위는 GET/Search만 그대로다. full_log/raw/packet/임의 parent·새 서비스 원천·쓰기 권한은 부여하지 않는다. 중간 object 응답을 leaf grant로 삼지 않는다.

표준 앱은 `.28`만 최근15분/최대100행·5초 요청 간격·freshness60초로 조회한다. 현재 정상 웹 요청에서 관측한 Suricata INFO 경보도 미검토 관측으로 표시하며 실측 승인/침해로 승격하지 않는다. 정보성 웹 규칙100130은 별도 기존 수집 로그에서 조회한다. 검토 종료는 이전과 같은 다음09:00 KST 일일 경계인 **2026-11-29T00:00:00Z**다. 이 날짜/기한은 이번 검토의 고정 입력이며 다음 날짜 권한을 생성하지 않는다.

소프트웨어 묶음 확인 후 적용 직전에 전체 role/mapping hash·index UUID·scalar mappings를 재확인하고 intent 사본을 남겨 한 entry만 PATCH한다. 결과 불명확/충돌 시 자동 재시도하지 않는다. 결과 role이 예상한 한 entry 외에 같아야 하며 기존 계정/자격/mapping을 바꾸지 않는다. 실제 reader auth·원문 projection 비노출·다른 source/다음 날짜/관리 API 거부를 필요한 범위에서 읽기만 확인한다. 데이터 write probe는 수행하지 않는다.

원복은 먼저 표준 앱의 optional reader를 해제하고, 현재 role hash가 이번 적용 결과와 같은 경우 새 entry만 제거한다. 기존 permission/user/mapping 전체를 이전 사본으로 덮어쓰거나 자료를 삭제하지 않는다. 기능 실패/과거 FAIL은 남긴다. 이 문서는 적용/운영 PASS가 아니며 후행 실행 기록이 실제 결과를 정한다.
