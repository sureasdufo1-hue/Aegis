# auth 배포 준비의 추가 읽기 관측

Date:2026-11-26 KST. Status:**PASS — 보충 사실 수집만**.

필수 requirement/design/scenario 등은 [증거 metadata 부록](../../evidence/EV-HOST-030/evidence-fields.json)에 연결했다. 원 seal은 변경하지 않았다.

[HOST030](../../evidence/EV-HOST-030/metadata.md)에서 기존 critical27경로·별도 auth·설치 패키지1,725행·PSI some/full을 실제 Sensor에서 읽었다. 모든 보호 파일은 본문 대신 전체 SHA/메타데이터를 반환하며, 원래 manifest의 범위를 확장하거나 STATE/client.keys를 반출하지 않는다. 실제 source·전후 경로 집합·4FD/ancestor·native 원문·host 표본·두 전체 가드·SSH 종료를 결속했다. 38개 fake 회귀는 실제 수집과 구분한다.

Suricata8.0.6/Wazuh Agent4.14.7을 유지했다. 운영 파일 쓰기·잠금·서비스 제어는0이다. 자세한 실제 값·한계·검사·Git·gate는 [Phase Result](../../evidence/EV-HOST-030/metadata.md)를 따른다.

이 수집은 [Root 통합 계약](../../runtime/auth-rule-promotion-2026-11-26/ROOT_INTEGRATION_CONTRACT_01.md)의 누락 사실을 얻는 단계다. 원자 snapshot·옛 baseline 동등성·Gateway·fresh VALIDATION 사본·Root admission/core·운영 배포의 인수는 남아 있다. [서비스 readonly 관측](AUTH_SERVICE_READONLY_EXECUTION_2026-11-26.md)과 합산해 운영 제어 권한을 만들지 않는다. **IMPLEMENTATION IN PROGRESS**.
