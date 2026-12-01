# 기존 Agent를 이용한 로그 수집 준비

2026-11-28 후속 실측에서는 기존 Victim journald 수집을 그대로 재사용하고 [웹 decoder](../../wazuh/decoders/soc_python_http.xml)·[정보 규칙100130](../../wazuh/rules/soc_web_access.xml)을 Manager에 배포해 실제 웹 요청 한 경로를 확인했다. [실행 기록](../../docs/04-deployment/WEB_LOG_COLLECTION_EXECUTION_2026-11-28.md)을 따른다. Agent의 localfile/journald 설정·등록키를 변경하거나 새 rsyslog listener를 추가하지 않았다. 아래 localfile 조각은 계속 미적용 후보다.

이 디렉터리는 **미적용 설정 후보와 운영 원칙**만 설명한다. 실행 스크립트·rsyslog collector·설치 파일을 제공하지 않는다. 현재 적용된 설정은 실제 VM/Manager에서 관측해야 하며, 이 README의 존재나 공식 예시가 Wazuh4.14.7의 native 검증 결과를 뜻하지 않는다.

[진행 계획](../../docs/04-deployment/LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md)을 따른다. 승인 VMware 구조·Suricata/Snort/Wazuh와 모델 pin을 유지한다. 기본 경로는 **기존 서비스 로그 → 같은 VM의 기존 Wazuh Agent → 기존1514/TCP → Wazuh**다. 로그를 읽기 위해 monitor NIC에 IP를 주거나 새514/5514/6514 listener·수신 서버·방화벽 예외를 만들지 않는다.

## 경로 선택

1. 현재 Agent가 읽는 파일과 journald filter를 먼저 확인한다. **기존 unfiltered journald와 같은 서비스의 별도 localfile을 중복 추가하지 않는다.** Agent와 rsyslog가 각자 journal/syslog를 읽는 구조도 실제 메시지 단위의 중복 여부를 확인한다.
2. 기존 파일이 목적·권한·회전 조건을 충족하면 그 경로를 선택한다. 원본 시각과 host/service 신원을 유지하고 Agent 수신 시각을 발생 시각으로 덮어쓰지 않는다. 표준 nginx/apache 경로를 현재 Victim 서비스로 가정하지 않는다.
3. journal을 선택하면 실제 서비스 `_SYSTEMD_UNIT`·수집 filter·journal 지속성/권한을 확인한다. 선택적인 journald 설정과 기존 unfiltered 수집의 공존을 검토한 뒤 한 경로를 정한다. 현재 문서는 filter나 전역 journal 설정을 적용하지 않는다.
4. rsyslog가 필요하면 같은 VM 안에서 선택 메시지를 지속 파일에 보관하는 역할부터 검토한다. 설치 여부·모듈·규칙 순서·중복/재전달·큐·파일 권한을 실제 확인한다. 원격 `omfwd`·`imtcp`·`imudp`는 이번 후보가 아니다.

## localfile 조각 — 미적용 후보

아래는 기존 `ossec.conf` 안에서 검토할 형태다. placeholder는 실제 경로가 아니며 복사해 실행하지 않는다. **파일 존재·실제 한 줄 형식·decoder/수집 목적·읽기 권한·rotation과 중복을 확인한 뒤** 검토한 서비스 하나의 정확한 파일로 치환한다. JSON·audit·Apache 등 다른 형식을 이 `syslog` 예시로 일괄 지정하지 않는다.

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>__APPROVED_EXISTING_TEXT_LOG__</location>
  <only-future-events>yes</only-future-events>
</localfile>
```

미래 행만 수집하는 선택은 기존 파일의 역사 이벤트를 자동 재전송하지 않기 위한 후보이며, 전송 완전성이나 중복 방지를 보장하지 않는다. 과거 로그를 재생하려면 원 시각·출처·재생 범위를 따로 표시한다. 답·판정·심각도·ATT&CK·성공 여부를 수집기가 임의로 보충하지 않는다.

## 보존·권한·처리량

소유자/group/mode, Agent 실행 신원과 읽기 가능성, 서비스의 실제 stdout/stderr 목적지, journal/rsyslog/logrotate의 실효 보존 정책을 먼저 기록한다. 광범위 world-readable 권한이나 임의 그룹 변경으로 해결하지 않는다. 설정 원본·권한·복구 사본을 확보하고 해당 제품의 설정 검사를 거친 뒤 필요한 변경만 한다.

logrotate의 크기·개수·기간과 journal/disk queue 예산은 **실제 발생량·보존 목적·여유 저장소를 관측한 뒤 결정**한다. 임의의 전역30일 보존이나 무손실 수집을 약속하지 않는다. rotation 시 rename/create·파일 reopen·Agent 추적, source 시각·수신 시각, 재시작 뒤 중복·누락을 해당 경로에서 확인한다. 기존 Wazuh queue/로그의 큰 용량과 같은 물리 디스크 복구 한계는 [운영 지침](../../docs/04-deployment/WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)을 따른다.

Manager 운영 로그 tail과 Agent 연결 metadata는 수집 진단이다. 이를 승인 경보·실제 공격·AI 판정으로 표시하지 않는다. 비경보 웹 행의 검색이 필요하면 선택 수집·좁은 informational rule의 목적/필드를 먼저 정한다. 전역 archives 활성화와 별도 색인·보존량/권한 확대는 **예상 유입량·실제 증가량·가용 공간·보관 상한을 실측하고** 해당 설계 결정을 먼저 받는다. 현재 `logall` 등의 파일 내용은 Manager가 로드한 실효 설정과 구분한다. 기존 alert와 같은 레코드를 이중 수집해 건수를 늘리지 않는다.

## 참고 문서와 버전 범위

- [Wazuh journald 수집](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html)
- [Wazuh localfile 설정 참조](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [rsyslog omfwd 공식 참조](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html)

위 링크는 **current 공식 문서 참고**이며 이번 문서 작성에서 인터넷 조회·제품 실행 검증을 수행하지 않았다. 정확한 Wazuh4.14.7/설치 rsyslog 버전의 지원 옵션과 동작은 실제 적용 대상에서 확인한다. `omfwd` 문서는 향후 전송안을 비교하기 위한 참고이며 원격 forwarding 설정이나 새 port 승인이 아니다. 새로운 rsyslog 네트워크 수신과 ELK 활성화는 [진행 계획의 변경 경계](../../docs/04-deployment/LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md)를 따른다.
