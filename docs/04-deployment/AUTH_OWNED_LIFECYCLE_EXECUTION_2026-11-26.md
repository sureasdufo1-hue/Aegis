# 운영 제어 전 소유 unit의 실제 lifecycle 관측

Date:2026-11-26 KST. Status:**PASS — owned sleep unit06의 좁은 관측만**.

필수 requirement/design/scenario 등은 [증거 metadata 부록](../../evidence/EV-HOST-029/evidence-fields.json)에 연결했다. 원 seal은 변경하지 않았다.

[HOST029](../../evidence/EV-HOST-029/metadata.md)에서 기존 시험용 파일을 정확히 대조·재사용하고 시작/정상 stop을2회 관측했다. 같은 연결의 RefUnit/UnrefUnit을 유지했고 inactive 후 InvocationID·ExecMainPID·시작 시각 기록의 보존을 확인했다.39명령·6process 표본에는 exec 전 `(sleep)`/systemd-executor에서 정확한 sleep argv/inode로 바뀌는 과정도 남겼다. 준비 중 표본은 성공으로 정규화하지 않았다.

01–05의 중단과05의 timeout·별도 terminal readonly 증거는 보존했다.05에는 proc 실패 원문이 없으므로06의 전이로05 원인을 소급 확정하지 않는다.119개 fake 회귀·실제 native 관측·각 독립 검토를 구분한다. 모든 실제 값·정리 predicate의 원문 한계·변경·Git·gate는 [Phase Result](../../evidence/EV-HOST-029/metadata.md)를 따른다.

별도 운영 Suricata typed ExecStart/ExecStop readonly 원문은 공백으로 합쳐진 CLI 문자열의 인수 모호성을 피하는 비교 계약의 입력이다. 새로운 typed policy/ServiceIO02·Root admission/core/operator와 운영 정상 stop/start·배포·복구는 아직 인수하지 않았다. sleep의 Code2/Status15를 Suricata의 Code1/Status0 기준으로 전용하지 않는다.

[HOST028](../../evidence/EV-HOST-028/metadata.md)의 실제 ServiceIO readonly·ABI, [HOST030](../../evidence/EV-HOST-030/metadata.md)의 critical27/패키지/PSI와 연결하되 합산으로 운영 권한을 만들지 않는다. 다음은 새 ServiceIO02의 읽기 검사와 실제 Root 통합이며, fresh 양 role VALIDATION finalize·사본·자원을 운영 제어 전에 다시 충족한다. **IMPLEMENTATION IN PROGRESS**.
