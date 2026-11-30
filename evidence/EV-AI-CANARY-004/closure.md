# EV-AI-CANARY-004 최종 종료 보충

최초 summary.json의 PENDING은22:18 KST 당시 체크포인트다. 그 파일과 최초 manifest는 수정하지 않았다.

표준 실행기 프로세스의 실제 종료 exit0과 terminal ENDED를 확인했다. 사유는 DEADLINE_REACHED, 완료 시각은 **2026-11-30 22:36:31.659023 KST**다. Logstash→Kibana→Elasticsearch의3개 정지가 각각 observed_stopped=true·failure_code=null이다. Docker inspect에서도 같은 container ID·Running=false·기존 data volume 이름을 확인했다. ES의143은 이번 Docker 정상 stop 후 관측한 exit code이며 과거 OOM137로 바꾸어 해석하지 않는다.

세 볼륨의 종료 후 파일 사본과 SHA를 보호된 runtime에 보존했다. 이것은 파일·볼륨 보존 근거이며 새로운 cold restart 뒤 문서 재조회까지 증명하는 것은 아니다. Wazuh Manager·Indexer·Dashboard는 그대로 Running=true였다. 이번55개 조사 기록은 콘솔 전환 전 파일 SHA와 같았고 기존 판정·AI 검토·승인·조치 기록을 바꾸지 않았다.

만료 후 실제 events/runtime API는503·UNAVAILABLE·count=null이고 보존 Canary 인텔리전스는200·PARTIAL이다. 브라우저 수집 화면의 현재 수치/접수 여부 미확인·프로세스/누계 UNAVAILABLE도 확인했다. 이전2문서나 오류0을 현재 값으로 표시하지 않는다. ELK·모델 재시작·기한 연장은0이다.

Result: PASS — 이 소유 유한 세션의 종료·보존·만료 표시 범위. 최초2요청 전달/화면 PASS와 별도이며 전체 SOC·상시 운영·냉기동 복구·Release의 인수가 아니다. 승인 버전·구조와 기존 FAIL·공식 registry는 유지한다. 실제 값은 closure.json에 기록했다.
