# ELK 관제 첫 화면·동일 기간 조사 연결

**IMPLEMENTATION IN PROGRESS.** 이번 묶음은 서비스가 정지된 상태의 소스 보완이다. [첫 실측](ELK_SOC_ACTIVATION_EXECUTION_2026-11-29.md)에서 배포한8개 객체·6개 패널과 EV-ELK-001 원본은 보존한다. 후속 native 기동은 아직 [30분 실행 승인](ELK_SOC_NEXT_WINDOW_REVIEW_2026-11-29.md) 대기이며, 화면을 실제 운영/연속 수집 PASS로 표시하지 않는다.

## 보완 목적

기존6개 패널은 추이·분포·규칙·최근 문서를 탐색할 수 있지만, 첫 화면의 우선순위·수신 건수·수집 한계·조사 이동이 약했다. 별도 overview dashboard에 상단 수신 문서 count와 마지막 수신을 두고 추이/분포/최근 문서를 계층화한다. 기존 패널/Data View를 같은 provenance·원천·수신 시각 기준으로 재사용하고 기존 객체를 덮어쓰지 않는다.

이 count는 **선택 기간의 수신 메타데이터 문서 수**다. 고유 탐지·미해결 사건·공격/침해·활성 센서·실제 차단이 아니다. 이들의 근거가 없는 곳은 미확인으로 표시한다. 현재 stream에는 수집기 heartbeat가 없으므로 마지막 문서 시각/무경보를 Logstash 가동·중단 판정으로 바꾸지 않는다.

## 표준 조사 화면 연결

표준8878의 **수집 로그 → ELK 선택 수신 자료**에서 명시 UTC 시작·종료를 함께 입력한다. 둘 다 비우면 기존 최근15분이고, 한 쪽만 입력·비UTC·역전·15분 초과는 요청 전에 거부한다. 서버의 최대900초·exact backing·출처/권한/만료 경계는 유지한다.

기간/출처가 바뀌면 이전 자료의 접수 권한·늦은 응답을 무효화한다. 저장한 업무와 작성 중 입력은 보존하고 원천을 다시 명시 조회/확인해야 접수할 수 있다. 조회 실패/만료는 미확인이며0건·예시·이전 값으로 대체하지 않는다.

유효 조회 결과에는 같은 UTC 기간·선언 출처에 맞는 **기존 Kibana 탐색 대시보드** 이동을 제공한다. 대상은 고정 `https://localhost:5602`, `soc-lab-live` space, provenance별 승인된 객체 ID뿐이다. 임의 endpoint·index·외부 도메인·사용자 URL을 받지 않는다. 이전 자료의 절대 기간을 조회하더라도 원천은 보존 자료이며 현재 활동으로 승격하지 않는다.

이 보조 링크는 고정8.19.20의 `_g` 절대 기간·자동 갱신 pause를 사용한다. [Kibana8.19 navigation](https://www.elastic.co/guide/en/kibana/8.19/kibana-navigation.html)과 [공식 dashboard embedding 예제](https://www.elastic.co/blog/how-to-embed-kibana-dashboards)를 근거로 하며 버전 일반 호환이나 실제 브라우저 기간 적용을 주장하지 않는다.

Kibana 첫 화면의 조사 안내는 기존 표준 수집 화면으로 연결한다. 선택 문서의 ID/hash·기간을 대조하고 사용자가 명시 접수해야 기존 질문·검토·보고서로 이어진다. URL/IP만으로 사건이나 자산 신원을 합치거나 업무를 자동 등록하지 않는다. 실제 왕복과 native 기간 전달은 후속 창에서 확인한다.

안내의 별도 Discover 링크는 명시된 **기본 최근15분**이며 현재 dashboard의 변경된 기간·추가 필터를 자동 전달하지 않는다. 같은 기간의 상세 이동은 native 패널 메뉴/직접 기간 선택을 사용하고 후속 창에서 대조한다. 이 보조 링크를 전체 동적 필터 전달 구현으로 표시하지 않는다.

## 배포와 근거의 분리

새 overview는 별도 artifact/ID의 create-only import다. 기존8개 saved objects에 overwrite/delete하지 않는다. 같은 space에서 재사용 대상7개(Data View+기존6개 패널)의 정체·출처·기간 계약이 맞는지 확인한 뒤 새 객체만 생성해야 한다. TLS CA·제한 API key·명시 artifact SHA·버전8.19.20·성공 ID 대조와 부분 실패 보존은 유지한다.

기존 `provision_kibana_dashboard.py`의6패널 builder/validator/apply 계약은 그대로다. 새 진입점은 `infrastructure/elk/scripts/provision_kibana_overview.py`이며 offline `draft`와 명시 `apply`를 분리한다. 파일이 준비됐다는 사실만으로 서버에 배포됐다고 표시하지 않는다.

새 초안은 `soc-wazuh-overview-not-verified-v1`에 신규3객체(count Lens·안내 Markdown·dashboard)를 만들고 기존7객체를 재사용하는8패널 구성이다. Metric 형태는 [고정8.19.20 공식 타입](https://github.com/elastic/kibana/blob/v8.19.20/x-pack/platform/plugins/shared/lens/public/visualizations/metric/types.ts)과 [상수](https://github.com/elastic/kibana/blob/v8.19.20/x-pack/platform/plugins/shared/lens/public/visualizations/metric/constants.ts)를 따른다. source 선언과 실제 렌더링은 별개다.

CLI의 offline 준비는 `draft --provenance NOT_VERIFIED --space-id soc-lab-live --fields <명시 필드 JSON> --output <새 파일>`이다. 서버 반영은 승인된 창에서만 `apply --draft <선택 파일> --expected-sha256 <원 bytes SHA> --config <검토된 private 구성>`으로 수행한다. 기존 base의 apply 허용 범위는 확대하지 않는다. 준비한 제외 초안의 SHA는 `91c91d339be2339a5d4bb6193517434706c3be3eee037652fbce2affb5adad36`이며 이 생성은 서버 반영이 아니다.

EV-ELK-001 manifest에 기록된 소스44개의 SHA 일치 원 bytes를 Git 제외 `runtime/elk-soc-2026-11-29/source-snapshot-001/`에 보존했다. 후속 변경은 새 근거 묶음에 기록하며 첫 manifest/실측/FAIL을 수정하지 않는다.

## 완료 판단

- 소스 확인은 새 count/레이아웃/기간/만료/고정 이동 경계의 좁은 검사만 수행한다. 합성 응답은 실제 ELK 자료가 아니다.
- 기간 연결은 신규18개+기존 ELK UI15개, 총33개 focused 검사와 JS 구문 검사를 확인했다. 표준 브라우저에서도 UTC 두 입력·한쪽만 입력한 거부·입력 복원을 확인했다. 운영 ELK 조회나 업무 접수는 수행하지 않았다.
- 새 overview 전용26개와 신규 Python2파일 Ruff는 통과했다. 재사용 계약은 보존된 실제 `kibana-import-readback-03`의7개 객체로 별도 오프라인 대조해7/7 일치했다. 커밋 대상 시험은 제외된 private 영수증에 의존하지 않는다. 같은 테스트를 중복 합산하지 않는다.
- 실제 overview import·렌더링·동일 기간 수치·Discover·기존 업무/보고서 접수는 **NOT VERIFIED**다.
- 계속되는 수집·중단/중복·운영 저장 예산은 [운영 전환 문서](ELK_SOC_OPERATING_HANDOFF_2026-11-29.md)를 따른다. 이번 소스 보완으로 승인 시간창·reader 범위를 자동 연장하지 않는다.
- 승인 VMware·IDS/Wazuh/모델·고정 버전·원문·이전 FAIL·정식10 PASS/4 BLOCKED를 유지한다. 새 모델·VM/망 변경·수집 포트·원문 저장 인수는 없다.

## Phase Result

Phase: ELK 첫 화면 및 동일 기간 조사 연결 소스 보완

Status: **BLOCKED** — 실제 관제 인수 기준

- Completed: 별도 overview 초안/CLI, 기존7객체 재사용, UTC 조회·같은 기간/출처 Kibana 이동, 만료/변경 시 접수 무효화.
- Runtime Values: ELK3종은 정지 유지; 표준8878의 기본 off UI·불완전 UTC 거부만 실제 확인. 새 모델/업무 저장0.
- Tests: overview26 PASS, 기간/UI33 PASS, 좁은 lint/JS syntax, 기존 native 영수증의7객체 오프라인 일치.
- Evidence: EV-ELK-002; EV-ELK-001 및 source44개 원 bytes 보존.
- Issues: 후속 기동 승인 대기; 신규 import/렌더링·native 동적 필터·실제 업무/보고서·지속 수집 미완료.
- Changes: 새3객체의 별도 소스와 표준 UI 기간/고정 이동 경계만 보완; 기존 base/객체/정식gate 보존.
- Git: Branch main, 기준 fca86d07ffec3c0abfe70b59e5dcfc98230b541b, 후속 미커밋.
- Gate: 전체 ELK 관제 **BLOCKED**, 구현/합성 검사를 운영 PASS로 승격하지 않음.
- Next Phase: 기존30분 실행 승인 도착 후 준비된 묶음의 실제 수치/Discover/접수·보고서 확인.
