# User-Agent 관측과 공격 단계의 경계

소유 Suricata GID1/SID9000010·9000011(명시 metadata 경로의 GID미제공 포함)은 User-Agent에 스캐너 이름이 실린 것을 관측한다. 임의로 설정할 수 있는 UA 문자열은 도구 실행·URI 탐색·다수 포트 스캔의 증거가 아니다. 같은 HTTP 요청의 UA 표식과 SQL URI 표식을 서로 다른 공격 단계로 계산하지 않는다.

기존 CorrelationEngine의 중립 관측 처리에 해당 SID를 추가한다. 원 경보는 창에 보존하며 Generic Security Activity로 분류해 공격 단계·CRITICAL 단독 승격에서 제외한다. 실제 다른 지원 단계의 상관 경로·provenance 분리·15분 창·원 판정은 유지한다. Wazuh의 포괄 규칙100101 전체를 중립화하거나 불명확한 외부 GID까지 소유 규칙으로 취급하지 않는다.

규칙9000010은 Suricata 문법 content:"Nikto"; nocase;로 정정하고 rev3으로 올린다. 9000010/11 모두 설명을 UA 문자열 관측으로 고치고 rev3·stage Observation으로 둔다. UA만으로 T1595를 확정하지 않아 해당 자동 metadata를 제거한다. 원 과거 규칙/FAIL은 기존 이력·시험 입력에 남으며 현재 운영 센서에 자동 배포하지 않는다.

정적 기존 검사기는 Wazuh의 연속 group fragment를 단일 XML 문서로 오판하지 않도록 고친다. 둘째 root에 해당하는 XML 오류만 전체 wrapper 재파싱하며, 잘못 닫힌 fragment·중복 ID는 계속 오류다. 정적 검사 성공은 native 전체 규칙 문법 인수를 대신하지 않는다.
