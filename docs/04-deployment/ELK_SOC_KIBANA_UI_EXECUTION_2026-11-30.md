# ELK 실제 첫 화면·Discover 대조 — 2026-11-30

**IMPLEMENTATION IN PROGRESS.** 같은 승인 baseline의 세 번째 후속 창에서 Kibana 첫 화면과 Discover의 선택 5문서 표시를 확인했다. 기존 [EV-ELK-004](../../evidence/EV-ELK-004/metadata.md)의 Manager→ES 대조를 다시 수행하거나 변경한 기록이 아니다. 이 문서의 화면 결과는 **root 에이전트가 실제 CUA로 관측해 전달한 내용**이며, 작성 에이전트의 별도 화면 채집 결과로 표시하지 않는다.

## 실행 범위와 근거

승인은 [후속 실행 승인](ELK_SOC_FOLLOWUP_AUTHORIZATION_2026-11-29.md)을 따른다. window03 영수증의 UTC 시작은 **2026-11-29T22:20:30.180819Z**, 종료 예정은 **22:50:30.180819Z**다. KST로는 **11월30일07:20:30~07:50:30**이며 과거 창을 소급 연장하지 않는다. ES·Kibana·Logstash8.19.20, 기존 볼륨·TLS·전용 제한 계정과 VMware/IDS/Wazuh/모델 pin을 유지했다.

직접 읽은 준비 영수증에서 ES는 초기 red 관측 뒤16번째 시도에 HTTP200/green이었다. 이를 처음부터 healthy였다고 표현하지 않는다. 제한 analyst 인증 확인은 **22:21:16.830900Z HTTP200**, 역할은 `soc_elk_dashboard_viewer`였다. root가 Windows UIA로 private 파일의 암호를 입력하고 CUA로 Log in을 제출했다. 암호/API key 변경이나 자격 공개 없이 로그인했으며 본인 클립보드 값을 정리했다고 보고했다. 로그인 방식은 JWT 승인·실제 사람 검토의 인증 근거가 아니다.

## 실제 화면에서 확인한 선택 범위

첫 화면은 `soc-wazuh-overview-not-verified-v1`의 **8패널**이다. 선택 시간은 수신 시각 `event.ingested` 기준 **UTC2026-11-29T15:10:00Z~15:20:00Z**(KST11월30일00:10~00:20), 원천은 `wazuh-manager-alerts`, 출처는 `NOT_VERIFIED`다. 현재 창의07시 수신과 과거00시 자료를 혼합하지 않는다.

| 확인 대상 | root의 실제 CUA 관측 | 해석 범위 |
|---|---|---|
| 선택 기간 문서수 | 5 | 수신문서 수이며 고유 탐지/공격 건수가 아님 |
| 최근 이벤트 | 5행 | 선택 기간·필터의 보존 메타데이터 |
| 마지막 수신 | KST00:12:40.285 표시 | 표시 정밀도이며 원 UTC 나노초를 대체하지 않음 |
| 원 Wazuh level 분포 | Inspect에서 level3=5 | 원 규칙 level이며 침해 심각도 판정이 아님 |
| 원 규칙 분포 | Discover5행에서5501=2,5502=2,5715=1 직접 계수 | overview 막대의 상대 길이도 일치; 규칙별 Inspect 숫자 대조는 미완료 |
| Discover saved search | 같은 시간·원천·NOT_VERIFIED 필터와5행 | docID·source SHA·Agent001·원level3 확인 |

root는 실제 렌더링·level Inspect·Discover를 관측했다. 규칙 그래프는5501/5502 막대가 같은 길이·5715가 절반이었지만 하단 숫자축은 잘려 있었고, 규칙별 Inspect table은 완료하지 않았다. 이를 모든 그래프의 Inspector 숫자 인수로 확대하지 않는다. 기본 최근15분의0건과 위 보존 기간의5건도 구분해 확인했으며, 보존5건 표시를 현재 라이브 수집의 활성 증거로 바꾸지 않는다.

**이 초안 작성 시 screenshot 파일은 아직 보존되지 않았다.** tool 관측과 파일 증거를 구분하며, 존재하지 않는 screenshot 경로·해시·정확한 화면 관측 시각을 만들지 않는다. 행별 원천 SHA/docID와 원 기록 시각은 기존 EV-ELK-004의 선택 자료를 참조한다. source SHA는 완성된 raw-event manifest나 원문 저장 인수를 뜻하지 않는다.

## 판정과 남은 범위

선택5문서의 실제 첫 화면/Discover 표시·수치 대조만 **PASS**다. 원천 검토 **NOT_VERIFIED**, accepted alert 집계false, 침해 **UNRESOLVED**를 유지한다. 수집기 현재 건강·고유 탐지·조사 대기 수, 사건 시점 신원·PCAP·ATT&CK·현재 악성 여부를 이 화면으로 확정하지 않는다.

표준8878에서 같은 시간 구간의 명시 조회 버튼을 눌렀으나 **“ELK 조회를 확인하지 못했습니다”**, 예시·이전값으로 대체하지 않는다는 실제 UI를 root가 확인했다. 기존 프로세스의 reader 검토기한이 만료돼 조회에 실패했고, 접수 POST와 보고서 생성/다운로드는 각각 **0**이다. 조회 실패를0건 성공으로 기록하지 않는다.

window03 설정 사전 조립은 errors없음·모델 비활성이었다. 그러나 기존 PID3724 종료와 새 설정 기동을 함께 요청한 PowerShell 호출은 **자동 승인 검토가 실행 전에 `blocked by policy`로 거부**했다. 상세 거부 이유는 제공되지 않았다. 영수증 시각은 **2026-11-29T22:28:43.104833Z**, shell/Stop/Start 실행은 모두false이며 기존 PID3724는 유지됐다. 이를 재기동 성공이나 reader 갱신 완료로 표시하지 않고 별도 수단으로 우회하지 않았다.

별도로 Logstash의 기존 구성 native `-t`는 exit0/Configuration OK였고 같은 exact ID의 Running이 관측됐다. 이는 pipeline의 실제 계속 수신·중복·무손실 인수가 아니다. 새 수집의 계속 전달/중단·최종 정지/원 설정 복귀도 **NOT VERIFIED**다. 로그인·선택5 UI의 PASS와 **8878 조사 접수/보고서 BLOCKED**를 분리한다. 새 모델·공격·자동 조치·승인 승격은 없다. 이전 import/기동/전달 FAIL과 EV-ELK-001~004, 정식10 PASS/4 BLOCKED를 보존한다.

## Phase Result

Phase: ELK 실제 첫 화면·Discover 선택5문서 표시

Status: **PASS** — 위 기간·출처·5문서의 실제 UI 대조 한정

- Completed: 제한 계정 로그인, overview8패널 렌더링, count/recent5, 원level/규칙 분포, Discover5행의 선택 metadata 확인.
- Runtime Values: ES/Kibana/Logstash8.19.20, window03의 정확한30분, source NOT_VERIFIED, Agent001, 원level3.
- Tests: root 실제 CUA 관측; 작성자는 window/ES readiness/analyst HTTP200 영수증을 읽었다. 새 시험·모델·서비스 호출0.
- Evidence: [EV-ELK-005](../../evidence/EV-ELK-005/metadata.md)의 관측 요약·원 영수증 SHA. Screenshot 파일 미보존을 명시.
- Issues: 만료 reader의 실제 조회 실패·접수/보고서0. 자동 검토가 소유 콘솔 재기동을 실행 전에 거부했으며 상세 이유 미제공. 계속 수집/중단·최종 정지/복귀 미확인.
- Changes: 새 공개 실행/근거 초안만 추가; 기존 원문·EV004·원 판정·자격/권한·고정 버전 변경 없음.
- Git: 이번 초안 미커밋. 전달 commit SHA를 추정하지 않는다.
- Gate: 선택 UI 범위 PASS / 전체 ELK 조사 동선 BLOCKED / 정식10 PASS·4 BLOCKED 유지.
- Next Phase: 자동 검토 거부를 우회하지 않고, 실행 가능한 정상 경로에서 기한이 유효한 reader를 구성·반영한 뒤 명시 조회→접수→보고서를 확인한다. 기한 종료·원 설정 복귀도 별도 확인한다.
