# 현재 로그 수신 확인과 신규 웹·인증 조사 연결

2026-11-30 KST19:06 이후. [표준 실행 경로](STANDARD_EXECUTION_AND_DEPLOYMENT.md)와 기존8878 콘솔·Wazuh 경유 수집을 사용했다. 새 모델·검증 도구·규칙·아키텍처 변경은 없다.

## 현재 관측 상태

- VMware4대 실행, Wazuh Manager/Indexer/Dashboard4.14.7 실행, Sensor001/Victim002 Active를 조회했다. 실행/Active만으로 모든 로그 수신을 PASS 처리하지 않았다.
- ELK8.19.20의 새3종은 정지돼 있고, 기존 ELK review는 UTC07:03:12.265344, indexer reader는 UTC00:00에 만료됐다.8878의 ELK health503/UNAVAILABLE과 collector NOT_CONFIGURED를 확인했다. 재기동·기한 연장·권한 변경은 하지 않았다.
- 처음 Manager 마지막64KiB/최대20행은 과거 Gateway 기록이었다. 이 제한 조회에서 최근 웹·인증 행이 없다는 사실을 전체 로그 부재로 확대하지 않았다.

## 실제 새 수신과 조사

승인 Lab 내부 Attacker10.77.20.20→Victim10.77.30.20:80으로 무해 HEAD1회를 실행해200/body0B를 확인했다. 고유 표식 currentintake-20261130-01이 Manager1796033270.119128 원문에도 있어 이번 요청과 수신을 연결했다. 규칙100130/level3의 정보성 기록으로 유지하고 SQL 실행·공격 성공·침해로 집계하지 않았다.

키 핀을 검증하는 기존 Gateway 경유 관리 접속은 실제 SSH 성공을 반환했고, Victim Agent002/auth.log/sshd의5715/level3 성공 Manager1796033269.115958이 수신됐다. 원 로그상10.77.30.1은 Gateway 경유 관측 주소이며 최종 사용자나 Attacker 주소로 바꾸지 않았다. 실패 시험·브루트포스·공격 트래픽은 실행하지 않았다. 호스트 auth.log 파일 재대조까지 수행한 결과는 아니며 Manager 원문 선택 행과 이번 SSH 연결 성공을 대조한 범위다.

새 웹 업무2ec03aeb-2dfa-448b-9a6d-8d6ee8e726ae와 인증 업무6f139e8d-99fd-4486-887a-edf134651ca0을 snapshot 기한 안에 접수하고 각각 개정2의 별도 분석 의견을 기록했다. [판정 기준](../../playbooks/supplements/06_web_auth_verdict_and_tuning_2026-11-30.md)을 적용해 무해한 승인 점검 활동과 유효한 이벤트 분류·호스트 침해 미확인을 구분했다. 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED는 유지했다.

두 업무는 명시적 접수·로컬 의견 기록이며 운영 룰 적용·AI 채택·사건 종결이 아니다. 기존40행은 보존하고 접수2+의견2로44행이 됐다. 현재 원천 조회 기한과 별개로 저장 조사·보고서는 유지한다.

## 확인 결과와 다음 범위

실제 화면에서 두 새 업무·판정 사유를 확인했고 웹12322B/인증12850B 다운로드는 API 보고서와 일치했다. 명령·Manager 선택 원문 해시·보고서 SHA는 [EV-OPS-INTAKE-001](../../evidence/EV-OPS-INTAKE-001/metadata.md)에 기록했다. raw/private 자료·journal 복구 사본은 커밋하지 않았다. 앱 코드가 바뀌지 않아 새 시험이나 광범위 회귀 실행은 추가하지 않았다.

PASS는 이번 두 수신의 Manager→조사·보고서 경로만이다. ELK 색인·Kibana 연결은 BLOCKED, 현재 자산 신원·PCAP·Indexer 동일 문서·호스트 침해·전체 수집 정상은 미확인이다. 승인 구조·모델·고정 버전·이전 FAIL·공식 게이트는 유지했다.

다음은 기존 ELK 운영 구성의 유한 실행창과 정확한 오늘 조회 범위를 다시 준비해 이 두 Manager ID의 색인·화면 연결을 확인하는 일이다. 기존 볼륨·sincedb/PQ·고정 버전을 보존하고, 과거 경보를 새 원천 발생으로 만들거나 새로 색인됐다는 이유로 실측 승인·침해 판정을 올리지 않는다. 그 작업의 결과를 이번 한정 PASS로 대신하지 않는다.
