# Victim 웹 서비스 관측의 조사 접수

2026-11-29 KST. 표준 host 콘솔과 기존 Wazuh 수집 경로를 재사용한다. 승인된 VMware4역할·3zone·무L3 패시브 Sensor, 고정 IDS/SIEM/모델 버전은 변경하지 않는다. 이 문서는 구현 계약이며 runtime PASS는 후행 실행 기록으로만 판단한다.

## 원천과 범위

기존 `FixedDockerWazuhLogReader`의 명시적 수동 읽기에서 Manager `alerts.json`의 마지막 최대64KiB·완성된20행만 선택한다. 기존 운영 로그·Agent·컨테이너 상태는 유지한다. 신규 `service_observations`는 별도 `MANAGER_WEB_ACCESS_METADATA_ONLY` 범위이며 Sensor EVE reader의 DLS·인덱스·필드 권한을 넓히지 않는다.

대상은 Agent002/soc-victim·location journald·decoder soc-lab-python-http·규칙100130의 GET/HEAD 웹 정보 기록이다. Manager 수신 시각이 조회 완료 전15분 안에 있는 행만 접수 후보로 제공한다. 미래·시각 불명·부분 파싱/조회 실패는 현재 접수 근거로 사용하지 않는다. 이 범위는 전체 로그·전체 요청 수나 침해 탐지 건강을 나타내지 않는다.

프로젝션은 Manager 이름/이벤트 ID, Agent 신원 metadata/주소, 규칙, 메서드·응답 코드·요청자 IP·Manager 시각만 보존한다. URL/query·원문·HTTP 본문·DB 내용은 공개하지 않는다. 원천 발생 시각을 별도로 확보하지 않았으므로 timestamp는 null이다. index/document_id도 null이며 Manager 읽기를 Indexer 재조회 증거로 표현하지 않는다. Agent 주소는 agent_ip로 별도 표시하며 패킷 목적지 주소·현재 자산 신원으로 가장하지 않는다.

## 접수와 보존

관측 ID는 Manager 이름/이벤트 ID와 Agent/location의 안정적 원천 identity로 만든 obs-SHA256이다. tail 순번·조회 시각·표시 행 ID는 identity로 사용하지 않는다. context hash는 해당 identity와 안전한 metadata에 결속하며 원문 해시·진실성/사용자 인증을 의미하지 않는다.

수집 GET만 실제 Docker 읽기를 수행하고, source callback은 그 응답의60초 cache만 사용한다. HTTP는 기존 subject_type=observation/opaque subject_id·분석가 메모를 제출하며 경로·명령·원천 사실을 제출하지 못한다. 중복 접수는 같은 업무를 반환한다. 다른 수집 결과·읽기 실패·TTL 만료 후 새 접수는 거부하고, 이미 작성한 업무·원천 스냅샷·이력·보고서는 보존한다. 업무 조회/보고서가 새 수집이나 모델 호출을 시작하지 않는다.

원천 NOT_VERIFIED, origin unverified, accepted=false, signals=[], 침해 UNRESOLVED와 로컬 자기기재 권한을 유지한다. 서비스 관측을 승인 경보·침해 수·현재 Suricata 통계에 합치지 않는다. 정보성200 응답으로 SQL 실행·패치 완료·서비스 안전을 판정하지 않는다.

## 인텔리전스·AI 연결

기존 WorkStore·인텔리전스·브리핑·질문·보고서·미적용 개선 후보 계약을 재사용한다. 명시적 SOC 주소 binding에만 요청자 IP/Agent IP를 후보로 연결하고 서로 다른 취약점/패치 생산자의 자산을 IP만으로 합치지 않는다. 과거 사례·KEV는 각자의 참고 범위를 유지한다.

서비스 브리핑 입력에 source_scope·Manager identity·Agent IP·location/decoder·HTTP method/status를 명시한다. 원문/발생 시각/Indexer 문서·처리 결과의 부재를 미확인 사항으로 전달한다. 기존 Sensor 입력/초안/cache의 projection과 hash는 변경하지 않는다. 실제 신규 모델 실행은 명시 CLI 소유 세션과 기존 승인 pin·요청 예산을 따르며 서비스 접수 구현 자체를 모델 품질 PASS로 보지 않는다.

## 운영 안내와 원복

overview의 reader_operations는 기존 reader cache와 검토 기한을 설명하는 순수 projection이다. UTC 인덱스 날짜와 KST 운영 날짜·실제 조회 범위·선택 자료의 마지막 수신·유효기한을 구분한다. 계정·권한·날짜를 자동 확대하거나 credential/private 경로를 브라우저에 제공하지 않는다. Sensor reader의 검토 만료와 별도 수동 서비스 읽기의60초 TTL도 서로 독립이다.

원복은 표준 실행을 중지하고 확보한 소스 사본/직전 설정으로 재실행한다. WorkStore·AI 검토·후보·실패 증거는 삭제하지 않는다. Manager/Agent 설정·서비스·네트워크 변경이 없어 이 구현 때문에 Wazuh나 VM을 재시작하지 않는다. 기능 확인은 구현 묶음 후 영향 검사와 실제 한 웹 기록의 수집→접수/중복→보고서→TTL 이후 보존→표준 재실행으로 한정한다. 정식 gate와 이전 FAIL은 별도 보존한다.
