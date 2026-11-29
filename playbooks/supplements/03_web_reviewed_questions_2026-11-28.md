# 웹 플레이북 보충: 조사 질문에 대한 실제 근거 대조

검토일: 2026-11-28 KST. [원 플레이북](../03_web_attack_investigation.md)의 보충 절차다. 원 문서·기존 개선 후보·native AI 초안과 검토를 수정하지 않는다. 적용 범위는 보존된 승인 Lab 사례 `web-sql-20261126-01`과 비교대상 `web-sql-20261124`의 두 흐름이다.

## 1. 질문별 검토 답

### HTTP 메서드와 URI는 어떻게 다른가?

두 PCAP의 실제 요청은 모두 `HEAD /index.html?lab=<실행별 표식>&q=union+select HTTP/1.1`이다. 메서드·경로·q 표식 조건은 같고 lab 표식 값·관측 시각이 다르다. 같은 규칙이라는 이유만으로 요청 내용이 다르거나 공격 수준이 높아졌다고 설명하지 않는다.

| 자료 | 11월24일 사례 | 11월26일 선택 사례 |
|---|---|---|
| Sensor 요청 record | 4, 224B frame / 158B payload | 4, 224B frame / 158B payload |
| Sensor 요청 시각 UTC | 2026-11-24T23:20:13.446346Z | 2026-11-26T10:53:43.472603Z |
| Victim 요청 | record3, 같은 요청 payload | record3, 같은 요청 payload |
| Sensor PCAP | 1,203B / 10 records | 1,203B / 10 records |
| EVE 첨부 | Sensor record8 / 66B ACK / payload0B | Sensor record7 / 66B ACK / payload0B |

선택 EVE의 HEAD/URL도 해당 요청과 일치한다. ACK 첨부의 payload0B를 HTTP 요청 부재로 해석하지 않는다. Sensor/Victim capture 시각은 각각 보존하며 서로 다른 호스트의 시각 차이를 탐지 지연 성능으로 쓰지 않는다. 이번 비교는 원 PCAP의 읽기 결과이며 새 트래픽·엔진 replay·튜닝 시험이 아니다.

### 실제 SQL 실행·서비스 침해를 입증했는가?

**미확인이다.** 두 Sensor PCAP의 응답 record6에서 `HTTP/1.0 200 OK`, 응답 헤더185B와 관측 본문0B를 읽었다. `Content-Length: 27`은 헤더 값이며 수집된 응답 본문27B를 의미하지 않는다. 관측 `Server: SimpleHTTP/0.6 Python/3.12.3` 문자열은 서버 헤더의 표시값이며 현재 설치 버전·프로세스 신원·전체 서버 동작의 증명이 아니다.

검토 자료에는 서버 애플리케이션·DB 실행 감사로그, 요청과 연결된 SQL 질의 결과, 호스트 변경·실제 피해 자료가 없다. HTTP200·URI의 UNION SELECT 문자열·탐지 서명만으로 SQL 실행·침해 성공·차단 성공을 판정하지 않는다. 원 BENIGN은 승인된 무해 표식 한 흐름의 판정으로 보존하며 실제 서버 영향 미확인을 대신하지 않는다.

다음 조사에는 해당 역사 요청의 시각·요청 식별자와 연결된 보존 서버/DB 감사자료가 필요하다. 현재 서버 조회가 가능하더라도 과거 실행 로그를 대체하지 않는다. 자료가 없으면 미확인으로 유지한다. 추가 수집·명령·공격·대응을 자동 실행하지 않는다.

## 2. 근거와 검토 주체

[EV-INTEL-014 관측 요약](../../evidence/EV-INTEL-014/packet-observations.json)에 원 PCAP·선택 EVE의 SHA256, frame/payload 해시·record·시각을 연결했다. 전체 URI·헤더를 담은 읽기 출력과 새 사례의 비공개 원 PCAP은 private runtime에 보존하며 다운로드 범위를 넓히지 않는다.

- 기존 Sensor PCAP SHA256: `0b7c285d244bba0a0f47a2174d274f31f9d3ecbfe0a7425d7986c632d3b270b5`
- 선택 Sensor PCAP SHA256: `95bda8fb3b74790e58fb78c3e36f02064e8ad68e286d378c0373c3088e9eb2ad`
- 기존 EVE SHA256: `3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc`
- 선택 EVE SHA256: `89a6a2a66eeecf74aac97d44736d123f7b9b13209be861ec6a0619100f500d76`

검토 주체는 사용자 위임 Codex의 로컬 근거 검토이며 `LOCAL_SELF_REPORTED`다. 기존 AI 초안의 ACCEPT를 새 답의 인증된 사람 승인으로 사용하지 않는다. 별도 검토 manifest는 답·질문·native source/review·업무 개정·이 보충문서 SHA와 연결된다.

## 3. 기존 개선 후보와 연결

후보 `98cc02215eaeaaf774d0ea4bbac52319ffae3057a01250796d0ba96fc74cc8bd`의 PLAYBOOK_UPDATE 제안 중 ‘같은 사건의 PCAP·EVE·Wazuh와 검토한 질문을 연결하고 ACK/요청·BENIGN/미확인 서버 처리를 구분’하는 내용을 이 보충 절차로 구체화했다. 원 후보는 계속 `PROPOSAL_ONLY / applied=false`다. 보충 문서 작성은 규칙 운영 적용·튜닝 성공·원 후보 전체 인수나 조치 승인이 아니다.

원 플레이북 SHA256 `3ac2fadcaefec2a3e61223eaa97eb11bc7d356b0a6ec589749c81acb58d078e1`을 보존한다. 원 문서를 이 보충문서로 교체하거나 `CASE_PLAYBOOKS` 매핑을 바꾸지 않는다. 기존 EV-E2E-005의 UTF8 원문 FAIL과 새 사례 EV-E2E-008의 한정 대조 결과는 서로 다른 범위로 유지한다.

VMware·승인 모델·Suricata8.0.6·Snort3.12.2.0/DAQ3.0.27·Wazuh4.14.7·ATT&CK19.2는 유지한다. 새 모델 호출·규칙 변경·VM 변경·지식 승격·운영 조치0이며 정식 gate는 승격하지 않는다.
