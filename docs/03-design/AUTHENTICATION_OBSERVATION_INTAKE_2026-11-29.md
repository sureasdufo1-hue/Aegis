# SSH 인증 관측의 조사 접수

2026-11-29 KST. 기존 표준 host 콘솔·Wazuh Agent/Manager·WorkStore를 재사용한다. VMware4역할/3zone/무L3 Sensor·고정 IDS/SIEM/모델 버전·기존 웹/Suricata 수집 권한은 유지한다. 이 계약 자체는 runtime PASS가 아니다.

## 원천과 분류

기존 수집 GET의 Manager alerts.json 마지막64KiB·완성된20행 안에서 Manager soc-wazuh-manager·Agent002/soc-victim·location `/var/log/auth.log`·decoder sshd만 별도로 선택한다. journald 사본은 접수하지 않는다. 전체 로그량·전체 인증 시도 수를 이 제한된 반환량으로 표시하지 않는다.

authentication_observations는 MANAGER_SSH_AUTH_METADATA_ONLY 범위이며 실제 수신 시각 전15분/미래 제외·응답 cache60초를 적용한다. 세 고정 규칙은 native 4.14.7의0095-sshd_rules.xml SHA `4c360a2693ded4dc272ff91d83e411a674bb185b52b7b6b480f81afe71b3b430`에 근거한다.

| 규칙/level | 분류 | 주체 |
|---|---|---|
|5715/3|SUCCESS|고정 Wazuh sshd 규칙과 해당 메시지 형식|
|5716/5|FAILURE|동일|
|5760/5|FAILURE|동일|

메시지 검사는 child 내부에서만 수행하며 full_log·원문·계정명·명령·credential을 반환하지 않는다. data.dstuser는 확인한 원천 내 안정적인 user-sha256 가명으로만 제공한다. 이 값은 익명화·인증된 신원·다른 자산의 같은 사람을 의미하지 않는다. 계정 정보가 없으면 null이다. raw 계정이 포함될 수 있는 sshd 일반 설명도 공개하지 않는다.

index/document_id·원 발생 시각은 null이다. Manager 수신 시각·요청자 IP/port·Agent 등록 IP를 구분하며 Agent IP를 패킷 목적지 주소로 바꾸지 않는다. WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT를 명시하고 단일 실패·TCP22 연결을 무차별 대입/침해 판정으로 해석하지 않는다.

## 조사·AI·보존

Manager event/source identity로 obs-SHA256을 생성한다. HTTP는 기존 ID와 로컬 작성자의 메모만 제출한다. 신규 접수는 명시 수집의 유효 cache에서만 가능하고 접수/보고서가 수집이나 모델을 실행하지 않는다. 실패·만료·다른 source로 식별자를 대체하지 않는다. Sensor cache는 서비스 수집 잠금과 독립이다.

WorkStore는 auth scope·명시 Manager/Agent002/sshd/observation/unverified 조합의 observation.location 한 필드에 `/var/log/auth.log` 고정값만 허용한다. 다른 필드·다른 경로·다른 Agent/subject는 기존 민감 경로 거부를 유지한다. generic text/path 검증이나 원천 승인 정책을 완화하지 않는다.

native metadata와 출처 NOT_VERIFIED·accepted=false·signals=[]·침해 UNRESOLVED를 보존한다. 기존 자산 주소 binding은 후보 연결로만 사용한다. AI 입력에는 실제 분류/주체·계정 가명·부족 근거를 제공하고 경로 대신 고정 AUTH_LOG 라벨을 사용한다. 모델은 기존 명시 CLI/pin/예산을 따르며 저장된 초안·검토·조치 승인을 구분한다.

## 전환·원복

새 원천의 metadata가 직전 실행기의 엄격한 검증에서 허용되지 않을 수 있다. 미리보기는 분리된 private journal 사본을 사용하고, 표준 실행기에 호환 코드를 먼저 반영한 뒤 실제 접수한다. 소스만 예전 버전으로 되돌려 새 원장을 덮어쓰거나 기록을 삭제하지 않는다. 원복이 필요하면 원래 journal 사본을 별도 경로로 명시해 이전 읽기 기능을 제공하고 새 원장/실패 이력은 보존한다. 실제 Manager/Agent/SSH/PAM/방화벽 설정은 변경하지 않는다.
