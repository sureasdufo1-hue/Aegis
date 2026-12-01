# C2 상관 후보와 실제 침해 판정의 경계 수정

Date: 2026-11-26 KST. Status: **PASS — 저장소·로컬 합성 회귀만**.

[REPO027](../../evidence/EV-REPO-027/metadata.md)에 따라 C2/유출 분류만으로 침해를 확정하던 core 분기를 제거하고 batch 문구를 미해결 상관 후보로 교정했다. 조사 우선순위·플레이북·대상·시각·분류와 기존 스키마는 유지했다. 실제 운영 배포·침해 판정 provider는 미검증이다.

집중98개와 관련27모듈503개 회귀를 각각 통과했다. 두 실행의 테스트를 합산하지 않는다. 최초3개 legacy 문구 assertion 실패와 수정 전후에 동일한 기존 lint43건을 보존했다. 새11개 회귀는 합성 이벤트만 사용했으며 공격·원격·AI 실행은0이다. 구현·시험·증거·제약과 전체 Phase Result는 [증거 기록](../../evidence/EV-REPO-027/metadata.md)을 따른다.

한편 [HOST026](../../evidence/EV-HOST-026/metadata.md)에서 Sensor의 최신 source6/support2/auth·unit/proc·ONLINE15 guard와 별도 auth/state 호스트 사본을 확보했다. 이 읽기 수집과 C2 로컬 수정은 서로 다른 범위다. 양 role의 새 VALIDATION 사본·실제 Root transaction·운영 기동/복구·Wazuh 연동 인수는 [제한 승격 준비](AUTH_RULE_PROMOTION_PREPARATION_2026-11-26.md)에 따라 별도로 진행한다.

VMware·고정 주소·monitor 무L3·고정 버전·원장9개 최소 PASS/5개 BLOCKED를 유지한다. **IMPLEMENTATION IN PROGRESS**.
