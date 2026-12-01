# 실제 서비스 읽기 backend와 systemd ABI 확인

Date: 2026-11-26 KST. Status: **PASS — 실제 읽기 관측만**.

[HOST028](../../evidence/EV-HOST-028/metadata.md)에서 frozen FDIO/ServiceIO와 별도 readonly wrapper를 실제 Sensor에서 실행했다. PID48708·UID110, `8.0.6 RELEASE`·AF_PACKET_DEV/workers, native loaded52,601/failed0/skipped0,ens38무L3와 source12/state/fullguard를 원문에 연결했다. YAML 설정 경로5개를 SC의 파일별 활성화 증명으로 확대하지 않는다.

설치된 systemd255.4-1ubuntu8.18와 libsystemd의 FD 해시·10개 symbol·두 method introspection도 별도 읽기 조회로 확인했다. 각 run의3requests는2fullguards와1probe이며, 두 run 모두 SSH를 닫았다. source·서로 다른 증거 범위·실패 이력·전체 Phase Result는 [증거 기록](../../evidence/EV-HOST-028/metadata.md)을 따른다.

후속 [실행 기록](AUTH_OWNED_LIFECYCLE_EXECUTION_2026-11-26.md)·[HOST029](../../evidence/EV-HOST-029/metadata.md)에서01–05의 중단을 보존하고06의 소유 sleep unit 두 normal stop과 같은 연결 Ref를 관측했다. [옛 계획](../../runtime/auth-lifecycle-observation-2026-11-26/PLAN.md)은 작성 당시의 이력이다. 운영 Suricata의 기동 시간·재시작 정책·준비 완료·auth 배포는 인수하지 않았으며, typed command policy와 Root admission은 별도다.

[Component 구현](AUTH_RULE_PROMOTION_COMPONENT_EXECUTION_2026-11-26.md)의 Root admission/core/operator·fresh 양 role/VALIDATION 사본·운영 교체/복구·원 EVE/Wazuh·GUI·전체 gate는 남아 있다. VMware·고정 버전·원장9개 최소 PASS/5개 BLOCKED를 유지하며 **IMPLEMENTATION IN PROGRESS**다.
