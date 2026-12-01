# 운영 중심 관제 대시보드

## 외부 디자인 검토와 적용

| 공개 프로젝트 | 검토 자료 | 적용 범위 |
|---|---|---|
| Tabler | https://github.com/tabler/tabler / https://preview.tabler.io/ | 실제 브라우저 화면의 상단 지표 카드, 큰 시간 차트와 보조 비교 차트, 표·업무 목록의 정보 위계를 참고. Bootstrap 전체나 데모 데이터는 반입하지 않음 |
| Wazuh Dashboard | https://github.com/wazuh/wazuh-dashboard / https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/index.html | 로그 중심 탐색과 자산/경보 조사 분리 참고. 코드·브랜드·서비스 추가 없음 |
| Grafana | https://github.com/grafana/grafana / https://github.com/grafana/grafana/blob/main/LICENSING.md | 패널 기반 관측 화면 후보로 검토. 소스·라이브러리는 반입하지 않음 |

직접 반입한 것은 MIT **Tabler Icons** SVG5개와 원 LICENSE다. 저장 위치는 `dashboard/static/vendor/tabler-icons/`, upstream commit은 `a4b20d8a8238bf9a8695159eae02e1724e1a1f7a`다. `UPSTREAM.json`에 정확한 원 경로·SHA를 기록한다. UI 배치와 CSS는 기존 Aegis 스택에 맞춰 작성했다. 외부 CDN·폰트·JS 패키지·새 프레임워크·모델·서버를 추가하지 않는다.

## 화면 위계

첫 화면은 현재 운영 로그에 집중한다. 상단5카드(경보 로그·SSH 인증 로그·웹 접근 로그·추가 확인 업무·미착수 업무) 아래에 원천별 읽기 상태, 시간 흐름과 업무 분포, SSH 분류·HTTP 상태, 선택 기록 표와 최근 미종료 업무를 배치한다. Tabler에서 참고한 작은 메타데이터·큰 숫자·명확한 패널 헤더를 사용하며 색은 코발트/청록과 의미별 상태색으로 제한한다.

기존 사례·자산·AI·Canary 요약은 펼치기 영역으로 유지한다. 기존 조사 업무 ID를 사용한 바로가기로 체크리스트·검토·보고서 흐름에 연결한다. 데이터 표시는 textContent/SVG 노드로 구성하며 임의 HTML을 실행하지 않는다. 차트 제목·설명, 키보드 focus, 누른 필터 상태를 제공한다. 화면 폭에 따라 카드5→3→2열, 차트2→1열로 재배치한다. 모바일 기기 실측은 별도다.

## 집계 계약

- 현재 로그는 기존 `/api/console/collection-logs`의 검증된 projection만 읽는다. 2026-12-01 후속 사용자 요청으로 화면 진입 시 자동 조회하고, 대시보드가 보이는 동안 성공한 읽기 이후30초마다 갱신한다. 자동 갱신 끄기·다른 화면 이동·탭 숨김에서 예약을 중지하며 요청을 중첩하지 않는다. 실패 시 자동 갱신을 끄고 수동 재조회를 제공한다. 원천 쓰기는 없다.
- 기존 Manager 마지막64KiB·최대20행, 최근15분 선택 범위와60초 유효시간을 유지한다. 전체 SIEM 수신량·접속 횟수·세션 수·EPS를 계산하지 않는다.
- 시간 차트의 빈 구간0은 **반환 집합 내 0**이다. 전체 로그의 누락 없음이나 정상 판정이 아니다. 만료·오류·미조회는 `—`와 안내문으로 표시한다.
- SSH는 고정 규칙/메시지 분류를 사용한다. 5710은 비존재 사용자, 5712/5720/5763은 반복 상관 분류, 5715는 성공 분류로 구분한다. 로그·상관 경보 수를 실제 인증 요청 수로 바꾸지 않는다. 세션 시작·종료는 미수집으로 명시한다.
- HTTP 상태는 기존 고정 Victim 서비스 접근 projection만 사용한다. 웹 IDS 경보를 HTTP 접근 로그로 합치지 않는다. HTTP200은 실행 성공·침해 증거가 아니다.
- 위 분류에 연결되지 않은 경보는 ‘기타·미분류’다. SSH/Web/기타 필터는 시간 차트와 선택 표에만 적용한다. 업무/기본 지표의 원 집계는 바꾸지 않는다.
- 조사 분포는 등록 업무를 상태별로 세고 합성 origin을 제외한다. 보존·미확인 자료가 포함되므로 현재 공격/침해 수가 아니다. 조회 실패·로딩을0개로 처리하지 않는다.
- 기존 원천 NOT_VERIFIED, 침해 UNRESOLVED, AI 검토·운영 조치 승인 구분은 유지한다. 이번 화면은 판정·조치 자동화를 추가하지 않는다.
- 기존 조사 업무의 보존 인증/웹 관측을 별도 그래프로 표시한다. 고정 Manager 인증/접근 source_scope만 사용하고 같은 source_scope·manager_name·manager_alert_id는 중복 제거한다. 합성 origin과 단순 ELK 규칙 metadata는 이 분류 그래프에서 제외한다. 현재 집계와 별도의 보존 시간 범위를 명시한다.

## 배포 경계

기존 정적 파일 허용 목록에 새 JS/CSS2개와 정확한 아이콘5경로만 추가한다. Windows의 경로 구분자를 비교 전에 정규화한다. vendor 전체 디렉터리·원문·private 자료를 공개하지 않는다. 모델off 표준 콘솔만 graceful stop 후 동일 private config로 재기동한다. ELK·VM·고정 버전·볼륨·권한은 그대로다.
