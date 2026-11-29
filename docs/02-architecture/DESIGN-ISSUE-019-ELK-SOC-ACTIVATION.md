# DESIGN-ISSUE-019 — 실측 ELK 관제의 배포·표시 기준 차이

Date: 2026-11-29 Asia/Seoul. Status: OPEN — 적용 전 결정 필요.

Original Design: 승인 구현계획의 Elasticsearch/Kibana8.19.20·기존 Wazuh4.14.7·VMware4역할/3zone·passive Sensor를 유지한다. [ADR018 후보](ADR-CANDIDATE-018-ELASTICSEARCH-ACTIVATION.md)는 ES 한 개와 명시적인30일 Trial만 제안했으며 미승인이다.

Observed Problem: 실제 Docker 조회에서 ES/Kibana/Logstash8.17.3 컨테이너는 정지 상태다. source에는 TLS off·기본 자격 fallback·넓은 수집 포트와 문서 변경/가상 좌표 생성이 있다. 표준 콘솔은 ELK API를 사용하지 않는다. `docs/elk/README.md`의 전체 완료 문구를 현재 상태로 사용할 수 없다. 실제 Wazuh Manager의 로그 볼륨은 `docker_wazuh-manager-logs`; alerts.json은 uid/gid999:999·mode640, 상위 alerts750이다. 이 기록이 미래 권한 검사를 대체하지 않는다.

Root Cause: 옛 ELK 소스와 새 승인 기준·원문/출처/권한 계약의 이행이 완료되지 않았다. 저장/화면 객체 존재를 실제 수집·수치·관제 완료와 혼동했다.

Proposed Change: [ADR024 후보](ADR-CANDIDATE-024-ELK-SOC-ACTIVATION.md)의 구체적인3서비스 한정 기동·Logstash 버전 정합·유한 Trial 선택을 요청한다. 첫 수집은 기존 Manager 로그의 metadata fragment 한 경로다. 원문·private 데이터·기존 파일의 수정·새 guest 수집 포트 없이 시작한다. 신뢰 구성과 실제 원천/기동/라이선스 인수가 없는 상태에서는 기본 off다.

Requirement Impact: 로그 지속 수집→검색/집계→Kibana 관제→기존 조사/보고서 연결을 구현한다. 이 첫 fragment를 전체 UnifiedSecurityEvent·모든 원천·원문 저장 요구 완료로 바꾸지 않는다.

Security Impact: TLS CA/hostname 검증, 비기본 private secret/keystore, 전용 writer/read roles·FLS, loopback9201/5602, 기존 Wazuh 경계 유지. 원문·자유문·추정 지리정보·IP 기반 악성 판정은 새 집계에서 제외한다. 단순 label을 실측 승인 증거로 사용하지 않는다.

Test Impact: 구현 묶음 후 기본 off/오류 null·범위/출처·중복·객체 무변경의 좁은 회귀와 Compose syntax를 먼저 확인한다. 승인 후에만 native 기동·권한·라이선스·실제 새 경보의 화면 수치/조사 연결을 확인한다. 기존 FAIL과10 PASS/4 BLOCKED 원장은 유지한다.

Migration Impact: 새 별도 volume만 사용한다. 기존8.17.3 container/image/volume과 Wazuh4.14.7·기존8878 조사 상태는 보존한다. 원복은 이번 소유3컨테이너만 정상 정지하고 기존 경로를 유지한다. `down -v`·prune·구 volume migration·VM 재구성은 없다.
