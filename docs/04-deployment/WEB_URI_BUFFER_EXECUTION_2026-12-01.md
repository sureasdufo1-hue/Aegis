# 웹 URI 버퍼 경고 제거와 보존 정상·표식 대조

Status: PASS — 선택 규칙의 native 설정 검사 및 실제 보존 PCAP3개의 전후 오프라인 대조. 운영 규칙 배포·전체 튜닝/E2E는 미인수다.

## 변경

SID9010001r3은 같은 규칙에 http.uri sticky buffer를 두 번 선언해 Suricata8.0.6에서 duplicate instance for http_uri 경고를 남겼다. 두 번째 선언만 제거하고 rev4로 올렸다. URI의 union/select 내용·nocase·distance1·기존 PCRE·주소/포트·서명·분류·metadata는 유지했다. 일반적인 전체 동작 동등성을 주장하지 않고 아래 선택 입력의 결과를 비교했다.

UA9000010/11r3은 EV-CORR-002의 중립 관측 규칙 그대로다. 새 규칙·인프라·모델·도구·검증 프레임워크는 추가하지 않았다. 기존 private offline 실행 방식과 승인 버전8.0.6을 재사용했다.

## 실제 입력

PCAP은 원본을 재작성하지 않았다. 디코딩 후 SHA·전체 EOF·10records·snaplen 내 inc_len==orig_len을 재확인하고 guest에서 같은 SHA를 재확인했다. 원 캡처의 출처는 EV-PCAP-005와 EV-INTEL-044 기록을 따른다. 현재 측정값인 것처럼 새 시각을 붙이지 않는다.

| 입력 | bytes / records | 원 SHA-256 |9010001 rev3→rev4|
|---|---|---|---|
|2026-11-25 정상 HEAD|1188/10|241a7d538b1b27d6f572219adc26be59d358faa97e607c8f26b85c500044059c|0→0|
|2026-11-25 SQL 표식 HEAD|1203/10|39e495cf914d63c463826fa447673469bc56d870daa80075b949315a22c15c10|1→1|
|2026-11-30 SQL+인공 UA 표식 HEAD|1234/10|5a7ff98399e0f62cd481182d5faff7d75611806f5c46b1f3644b771d3385e0d9|1→1|

두 양성은 SQL 실행·침해 성공이 아니라 요청 문자열 탐지다. UA 사례의9000010r3도1→1로 유지했다. 해당 문자열은 실제 Nikto 실행의 증거가 아니다.

## 실제 실행과 결과

세 규칙(UA2개+웹1개)을 선택한 before/after 세트 각각 -T1회와 -r3회, 총8 native 명령을 실행해 모두exit0을 확인했다. rev3의 설정/재생 명령에는 각각 경고1개가 있고, rev4의4명령은 경고0이다. 선택3규칙 결과를 전체 canonical rule set native 검사로 확대하지 않는다.

두 양성의 event timestamp·주소/포트·proto·HTTP·tx_id·SID·서명·severity는 전후 동일했고 웹 rev만3→4로 바뀌었다. flow_id는 별도 native 실행마다 달랐다. 이를 원문 손상이나 다른 PCAP으로 해석하지 않으며 같은 입력의 결속은 원 PCAP SHA와 해당 필드로 확인했다.

소유 임시 단위8개는 cap0/root·NoNewPrivileges·PrivateNetwork·ProtectSystem=strict·작업 디렉터리만 쓰기·CPU45초/Memory1GiB 조건으로 실행했다. 종료 후 모두 LoadState=not-found/MainPID0이다. 운영 Suricata는 전후 MainPID1605/active로 동일하다. 새 웹/공격 요청0, 관리 SSH만 사용했고 종료 오류0이다. 운영 규칙·설정·서비스를 변경하지 않았다.

기존 정적/소비자 영향 시험69 PASS다. 합성 검사이며 native8명령과 분모를 합치지 않는다. 오탐 감소를 위한 튜닝이 아니라 경고 제거와 이 선택 입력의 탐지 유지 확인이다. 정상0→0을 오탐률 감소로 표현하지 않으며 기존 FAIL·r2 문법 오류·r3 경고 이력은 유지한다.

## Phase Result

Phase: 웹 규칙 경고 제거 및 선택 보존 입력 대조
Status: PASS — 위 범위만
Completed:9010001r4·정상0/표식1/1 유지·선택 native 경고0
Runtime Values:Suricata8.0.6·원 PCAP3개·운영PID1605 유지
Tests:69 PASS(로컬) /8 native exit0 /종료단위8개 확인
Evidence:EV-SURI-019
Issues:운영 배포·전체 문자열/프로토콜 coverage·전체 튜닝/E2E 미인수
Changes:repository 규칙1행·이번 실행 문서와 증거
Git:기반8475d6d; 최종 실제 커밋 참조
Gate:전체 승격0·이전 FAIL 보존
Next Phase:복구 사본·실제 운영 구성 검사·정상/표식 대조를 묶어 운영 규칙 반영을 진행한다. 이번 오프라인 결과를 운영 배포로 표시하지 않는다.

후속 기록: [rev4 운영 반영과 신규 실제 경보 연결](WEB_RULE_LIVE_DEPLOYMENT_2026-12-01.md)에서 별도의 배포·PCAP·Manager·ELK·Kibana·업무 보고서 결과를 확인한다. 위 오프라인 기록과 당시 미인수 범위는 그대로 보존한다.
