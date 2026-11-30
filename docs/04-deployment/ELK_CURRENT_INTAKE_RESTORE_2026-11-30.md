# 기존 ELK 복귀와 웹·인증 수신의 실측 대조

2026-11-30 KST. [이전 수신 접수](CURRENT_LOG_INTAKE_EXECUTION_2026-11-30.md)의 후속이다. 승인 VMware·Wazuh4.14.7·ELK8.19.20·모델/버전·ES heap2GiB·기존 데이터 볼륨을 유지했다. [증거](../../evidence/EV-OPS-ELK-001/metadata.md).

## 실행과 보호

정지 상태 ES/Kibana/Logstash data의 복구 tar 약73MB와 설정·업무 사본을 보존했다. 실제 컨테이너 계약과 source/private pin은 이전 준비본과 동일했다. 기존 native Logstash 구성 검사 영수증은 변경 없는 설정의 선행 근거로만 재사용했다. 새 검사 실행으로 표시하지 않았다.

기존 표준 실행기에 절대 private 경로와 SHA를 지정해 세 서비스만 순차 기동했다. 새30분 창의 종료는 UTC12:15:15.242848/한국21:15:15다. ES TLS·인증·Trial·green, Kibana available, 두 Logstash pipeline과 실제 ES heap2147483648B를 확인했다. 자원/저장소/시각 감시는 기존 실행기가 계속 수행한다. 현재는 실행 중이며 자동 정지 결과는 아직 관측하지 않았다.

8878 표준 콘솔은 기존 저장소/저널·모델 off를 유지하고, 같은 reader 권한·정확 backing·CA/credential pin과 이번 유한 기한만 선택한 private 설정으로 재시작했다. 이전 설정과 journal은 보존했다. Wazuh indexer reader의 이전 만료는 임의 해제하지 않았다.

## 기존 두 건: 정상 경보 전달 FAIL·오류 경로 추적 PASS

Manager1796033269.115958/1796033270.119128은 기동 시점에10분보다 오래된 기록이었다. Logstash ONLINE의600초 조건이 적용돼 정상 alert 대신 ingest_error 스트림에 저장됐고, LF 포함 원문 SHA/바이트 수로 정확한 두 오류 문서를 찾았다. 오류 코드는 ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS다.

이전 업무2ec03aeb-2dfa-448b-9a6d-8d6ee8e726ae와6f139e8d-99fd-4486-887a-edf134651ca0의 별도 의견을 개정2→3으로 보충했다. 원 시각·기존 FAIL·원천/침해 판정을 보존했다. 오래된 기록의 시각을 바꾸거나 ONLINE 조건을 완화하거나 replay로 바꿔 통과시키지 않았다. sincedb/PQ·원문은 보존했다.

## 별도 새 두 건: 실제 전달 PASS

실행 중 승인 Attacker→Victim의 무해 HEAD1회와 기존 키 핀을 검증한 Gateway 경유 관리 SSH 연결로 새100130/5715를 받았다. HEAD200은 정보성 서비스 기록,5715는 실제 성공 분류다. auth 출발10.77.30.1은 관측 Gateway 경유 값이며 최종 사용자·공격자 신원으로 승격하지 않는다.

| 경로 | Manager ID | 새 조사 업무 | ES 문서 ID |
|---|---|---|---|
| HEAD200 |1796039384.136576|74bc4818-dd48-486b-b0c7-93591019f660|5cf8d11dfd0397cf1c8a96181b663f9ea8e8f990685632932c4a85a884f642c1|
| SSH SUCCESS |1796039383.133450|8d83eedd-b602-459c-b949-da4f6daf423a|4ece749de699f83570ebafd709dcd92237161b807933d386320afae300706d40|

새 원문 LF 포함 SHA/바이트 수가 ES alert 문서와 일치했다. 실제 Kibana soc-lab-live Discover에서 UTC11:49:30–11:50:00·두 해시 필터의 Documents2와 규칙/Agent002/주소/해시를 확인했다. 이 범위의 필터 없는 표준 reader는15행을 반환했으므로15전체를 두 사례로 표시하지 않는다. Discover의 두 해시 조건2건과 구분한다.

[기존 판정 기준](../../playbooks/supplements/06_web_auth_verdict_and_tuning_2026-11-30.md)을 새 업무의 다음 행동·별도 의견·보고서에 반영했다. 현재 새 업무 개정2이며 실제 화면/보고서12589B·13143B와 API가 일치했다. 기존44행은 보존하고 업무2/의견4로50행이 됐다. 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED와 이전 FAIL은 유지했다. 새 모델·운영 룰 변경·조치 승인은0이다.

## 남은 범위

최소권한 reader는 cluster-health API가403이므로 표준 health 카드는 UNAVAILABLE이다. 데이터 조회 CONNECTED와 collector AVAILABLE, 준비 계정의 green 관측을 따로 기록했으며 권한 확대나 허위 정상 표시는 하지 않았다. 원천 신원·침해·전체 수집/장기 안정성·정식 gate는 이번 한정 PASS가 아니다.

다음은 이번 기한의 종료 상태를 확인하고, 온라인 수신·기동 중 지연·보존 재처리의 운영 정책을 구분하는 작업이다. 과거 기록 재처리가 필요하면 명시적인 OFFLINE_REPLAY 경로에서 역사 시각·별도 provenance/원본을 유지해 설계해야 한다. 이번 정상 새 입력 성공으로 원래 두 건의 실패를 지우지 않는다.
