# 웹 패턴 관측의 활동 의도·영향 분석

## 조사 대상

EV-ELK-029의 UTC2026-11-30 17:54:55 통제된 Lab HEAD 요청1회다. 업무2a7d0075-74f6-4b36-90b0-840f3b1e8993에 Codex·LOCAL_SELF_REPORTED 의견을 개정3으로 기록했다. 이는 인증된 분석가의 승인·원천 재분류·침해 판정이 아니다.

| 판정 대상 | 확인 근거 | 결론 범위 |
|---|---|---|
|활동 의도|허가된 실행 기록, 실제 요청1회, 인공URI/UA 표식|BENIGN — 이 통제 시험 활동만|
|패턴 반응|요청URI의 UNION SELECT 표식, Manager100102/SID9010001의 같은 URI·10.77.20.20:34573→10.77.30.20:80|패턴 존재와 탐지 반응 일치; 합법 시험이라는 이유로 FALSE_POSITIVE로 바꾸지 않음|
|웹 처리|HEAD200/본문0B·접근100130·반대 방향2034636 Python 배너|응답/접근을 확인했으며 SQL 실행의 증거가 아님|
|수집 연결|해당 Manager 원문과 선택 ES 사본의 LF 포함 SHA 일치, Kibana1행, 조사/보고서|이 선택 기록의 연결 확인; 원천 승인·전체 SIEM 건강 아님|
|실행 영향|동일 요청의 SQL/DB 처리·침해를 입증할 근거 미확보|UNRESOLVED 유지|

## 근거의 경계

실제 Nikto 도구를 실행하지 않았다. 같은 URI에 포함된 인공 문자열을 실제 스캐너 실행으로 취급하지 않는다. 이전17:31 요청의 PCAP/Snort 결과는 다른 포트·다른 요청의 보존 근거이며 이 요청의 패킷 비교나 침해 증거로 승계하지 않는다. HTTP200·배너·패턴만으로 SQL 실행·시스템 침해를 확정하지 않는다.

ELK 사본은 원 Manager ID·IDS SID·서명·네트워크 발생시각을 제공하지 않는다. 위 SID/URI/포트는 EV-ELK-029의 별도 Manager/실행 기록 대조에서 확인한 사실이며 ELK 사본 필드를 채운 값이 아니다. 원천 NOT_VERIFIED/침해UNRESOLVED/현재 source UNAVAILABLE는 유지한다.

## 개선 검토

정확한 패턴 탐지는 유지한다. 다음 개선은 허가 시험 맥락·설명·운영 우선순위를 구분하는 표시이며 정상 오탐률 감소·공격 탐지 유지가 입증된 규칙 튜닝 결과가 아니다. 정상 트래픽의 실제 오분류 근거 없이 규칙 비활성화·전역 예외·IP 차단을 적용하지 않았다. 새로운 개선 후보 등록·모델 채택·운영 승인도 만들지 않았다.

[ELK 연결](../04-deployment/FRESH_WEB_ELK_EXECUTION_2026-12-01.md), [조사 안내 구현](../04-deployment/ELK_INVESTIGATION_GUIDANCE_EXECUTION_2026-12-01.md), [결론·교대 연결](../04-deployment/ELK_ANALYST_HANDOVER_EXECUTION_2026-12-01.md)을 함께 읽는다. 전체 ANALYSIS/TUNE/E2E/PORTFOLIO 완료나 프로젝트 릴리스 선언은 아니다.
