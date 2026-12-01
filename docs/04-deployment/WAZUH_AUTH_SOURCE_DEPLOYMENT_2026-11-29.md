# 인증 빈도 오분류 수정의 정식 소스·Manager 반영

2026-11-29 KST. [표준 경로](STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 기존 Manager와 [EV-WAZUH-009](../../evidence/EV-WAZUH-009/metadata.md)의 정확한 후보를 사용했다. 새 상관 엔진·모델 호출·공격 트래픽은 없다. 증거는 [EV-WAZUH-012](../../evidence/EV-WAZUH-012/metadata.md)다.

## 변경과 실제 적용

- `wazuh/rules/local_rules.xml`: 3908B/SHA `da0fb41f32441ada34d674b94db1765c08a074998a06f52d0857f95d3ec754f7`에서 검토 후보와 같은3312B/SHA `b911deaf8225f4e84cce53541a7881e0d178e32d59b0358917eb5560e1b9c9be`로 변경했다. 파일을 같은 열린 경로에 쓰고 Manager의 read-only bind bytes가 같은지 확인했다.
- `100103`은 정확한9020001/9020010만 선택한다. level8은 유지하고 설명을 SYN/HTTP login-request **빈도 관측·인증 결과 미확정**으로 바꾸며 T1110 선언을 제거했다. 약한 빈도로 host 인증·탈취를 승격하는100110/100111은 비활성 주석으로 남겼다.
- 나머지6개 rule node bytes와 별도 정보성 웹100130·decoder·512 옵션·Compose는 유지했다. **100104의 C2/셸 확정 표현은 아직 수정하지 않았다.**
- 고정4.14.7 native 구성 검사와 Compose quiet 검사를 통과한 뒤 정확한 기존 Manager 안에서 `wazuh-control restart`를1회 실행해 exit0을 확인했다. analysisd PID가 바뀌었으며 Manager/Indexer/Dashboard의 container ID·image·StartedAt·mount·port·network는 그대로다. 컨테이너 재생성은0이다.

## 관측과 판정 범위

변경 전 SYN fixture는100103/8과 Brute Force/T1110으로 분류됐다. native 명령은 exit0/Unit test OK였지만 네트워크 빈도를 인증 공격으로 단정하는 의미는 **FAIL**로 보존한다. fixture의 시각·주소는 합성 입력이며 실제 요청/발생 시각이 아니다.

적용 후 고정 binary의 sandbox에서 합성7입력을 확인했다.

| 입력 | 실제 rule/level | 인정 범위 |
|---|---|---|
| SYN 빈도9020001 / POST 빈도9020010 |100103/8|중립 설명, 잘못된 인증 확정·MITRE 없음|
| 미정의9020999 |100100/3|빈도 규칙의 범위 밖|
| 정상 진단9000020 |100121/3|정보 분류 유지|
| 정찰9000005 |100101/6|기존 정찰 분류 유지|
| SSH 성공 / 단일 실패 |5715/3 /5760/5|vendor 인증 결과 분류 유지|

vendor5715가 가진 T1078/T1021은 이 수정에서 바꾸지 않았다. 해당 native metadata가 정상 로그인의 침해·비인가 사용을 증명하지 않는다. [공식 logtest](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html)의 sandbox 결과를 실제 Agent 전송이나 Indexer 적재로 확대하지 않는다. 실제 고정 버전은 이번 binary 출력으로 확인했다.

후행 관측2026-11-28T22:49:31.931734Z에 필수 daemon10개 실행과 Sensor001/Victim002 Active를 확인했다. key/설정5파일의 hash·길이와 소유권/mode/device/link를 보존했다. 소유 재시작 이후 `client.keys` inode만840710→2112354로 바뀌었고 bytes/권한은 같다([기존 원칙](../09-troubleshooting/TRB-011-WAZUH-OWNED-RESTART-CLIENT-KEYS-INODE.md)). host bind의 편집 전 inode를 이번에 별도 기록하지 않았으므로 그 값의 전후 불변은 주장하지 않는다.

최초 사전 관측은 선택 비활성 daemon을 포함한 `wazuh-control status` exit1을 무조건 실패로 취급해 중단했다. 선택5개를 켜지 않고 필수10개의 정확한 실행 상태와 구성상 선택 비활성을 대조해 후속 관측을 진행했다. 첫 중단 영수증은 보존했다.

## 복구와 한계

편집 전 source/native 사본과 private 영수증은 접근 제한된 `runtime/wazuh-auth-source-2026-11-29/`에 있다. 원복이 필요하면 이후 변경을 먼저 대조하고 이전 XML bytes를 같은 bind에 복원해 native 검사 후 정확한 Manager 서비스를 재시작한다. 원래 오분류가 되살아나는 의미도 함께 기록해야 한다. 이번에는 원복 실행·전체 queue 복구 시험을 수행하지 않았다. key·private env·원문 자료를 공개 증거에 복사하지 않는다.

실제 인증 공격·900초/네 키/Redis 상관·새 PCAP→EVE→Indexer→화면 전송·전체 SIEM/E2E·장기 부하는 이번 범위가 아니다. 기존 FAIL·AI 실패와 정식10 PASS/4 BLOCKED를 유지한다.

## Phase Result

Phase: 중립 auth volume 후보의 canonical source 및 기존 Manager 적용  
Status: PASS — 위 소스·배포·합성 native 분류 범위만.

Completed: 정확한 후보 반영·불필요한 인증 승격 제거·복구 사본·native 검사·소유 재시작1회·후행 보존 대조.  
Runtime Values: Wazuh4.14.7, 필수 daemon10, Agent001/002 Active, 컨테이너 재생성0.  
Tests: 영향80 passed; 합성 sandbox7입력; native 구성 검사 전후 exit0. 의미 FAIL인 변경 전 입력은 보존.  
Evidence: EV-WAZUH-012, 원 EV-WAZUH-009, private before/apply/post 영수증.  
Issues: 100104·전체 인증 상관·auth AI V2 native·최종 조사/튜닝/E2E/Release는 미완료.  
Changes: local_rules.xml과 소스 회귀·설명 문서. VMware·IDS/SIEM·모델 pin·방화벽 변경0.  
Git: main, HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/commit/push 없음.  
Gate: 기존 정식 원장10 PASS/4 BLOCKED 유지. IMPLEMENTATION IN PROGRESS.  
Next Phase: 기존 관측 조사에서 모델 실패와 독립된 수동 조사 안내/기록 연결, 이어100104의 근거 없는 침해 확정 수정.
