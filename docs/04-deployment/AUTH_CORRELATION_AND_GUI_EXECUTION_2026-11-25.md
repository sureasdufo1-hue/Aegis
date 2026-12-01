# 인증 오판 수정과 native Wazuh GUI 준비 결과

Date: 2026-11-25, Asia/Seoul. Project: **IMPLEMENTATION IN PROGRESS**.

이번 작업은 [DESIGN-ISSUE-009](../02-architecture/DESIGN-ISSUE-009-AUTH-VOLUME-CORRELATION.md)의 **인증 증거 없는 Python 탈취 확정**을 제거했다. 현재 사본/SHA를 확보한 뒤 인증 SID·문자열을 이용한 Incident 생성·강제 CRITICAL·Confirmed Account Takeover 두 분기를 없앴다. 원문 관측은 보존하고 새 positive 인증 adapter를 추정하지 않았다. 기존 recon/web/C2 동작·모델·호출부·승인 경로는 유지한다.

[REPO025](../../evidence/EV-REPO-025/metadata.md)의 전용31·별도 소비자78 로컬 사례와 독립 수정 전후3종은 한정 PASS다. 실제 인증 시험·900초/네 키/Redis 전체 구현·C2 확정 경로 전체 검증·운영 배포는 완료하지 않았다. 실행 중인 console과 운영 서비스를 재시작하지 않았다. source-only 수정과 서비스 적용을 구분한다.

## 별도 volume 후보

보호된 `runtime/auth-correlation-2026-11-25/candidates-01/`에 create-only 후보와 diff를 만들었다. Suricata9020001/9020010의 검사 조건은 그대로이고 두 rev3의 표시를 SYN 패킷/POST 요청량으로 한정했다. Wazuh100103은 정확한 두 SID만 선택하고 자동 ATT&CK를 제거했으며, 근거가 부족한100110/100111은 후보의 active XML에서 제외했다. 다른6개 rule 노드는 byte 동일하다. 정적9개 검사는 준비 범위의 PASS이며, 실제 엔진의 문법·상속된 분류·logtest·배포를 검증한 결과는 아니다. canonical 파일은 변경하지 않았다.

## native GUI

[SIEM004](../../evidence/EV-SIEM-004/metadata.md)에서 기존 SYN1·진단3·새 SQL1의 정확한 index/doc/Manager ID·원천 시각·tuple·SID/rev를 고정했다. 실제 Dashboard443의 CA·hostname·leaf 검증만 PASS이며, 브라우저는 CA 경고를 표시하고 Chrome Wazuh 세션은 로그인을 요구한다. native GUI5개 문서 확인은 **BLOCKED**다. API/자체 console의 선행 결과를 native 화면 증거로 대신하지 않는다.

컴퓨터 유즈 [SKILL.md](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/skills/computer-use/SKILL.md)와 [Windows guidance](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/docs/guidance.md)의 “Do not automate user authentication dialogs.”, [confirmation 규칙](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/docs/confirmations.md)의 “[15] Bypass Windows/browser/web safety barriers” 사용자 hand-off 요구에 따라 경고 처리와 로그인은 직접 조작을 요청한다. 자격 값은 문서·대화·증거에 복사하지 않는다.

## 다음 순서

1. 사용자가 IAB의 Wazuh 인증서 경고·로그인을 처리하고 제어를 반환하면 고정5개 문서와 표시 시각/timezone을 화면 대조한다.
2. 독립 준비한 인증 volume 후보를 운영과 분리해 고정 Suricata8.0.6 `-T`, Wazuh4.14.7 `analysisd -t`·독립 logtest로 검사한다. 성공 종료만으로 분류·상관 의미가 검증됐다고 판정하지 않는다.
3. 후보가 인수되면 최신 소스/서비스/복구 사본과 정상 대조를 확보하고 제한 배포·재검증한다. 실패 로그인·잠금/차단 변경은 안전 조건이 증명될 때까지 보류한다.

VMware 네 역할·세 zone·고정 주소·무L3 passive monitor·고정 버전은 유지했다. ADR018·새 ES/Trial/writer 활성화, 과거 UTF8 FAIL과 원장9/5는 변경하지 않았다. 전체 SIEM/E2E/Release는 BLOCKED다.
