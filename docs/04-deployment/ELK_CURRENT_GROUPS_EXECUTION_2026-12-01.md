# ELK 관측 묶음·기존 상관 엔진 연결 실행 결과

Phase: ELK 탐지 좌표 → 관측 묶음·상관 후보 → 기존 원관측 조사 화면

Status: PASS — 아래 실측 범위. 전체 SOC는 IMPLEMENTATION IN PROGRESS.

## 구현

[설계](../03-design/ELK_CURRENT_OBSERVATION_GROUPS_2026-12-01.md)에 따라 기존 900초 `CorrelationEngine`을 ELK의 완결 관측 receipt와 연결했다. 원천 시각·SID·주소를 사용하고 같은 선언 출처·binding·profile·Agent·Manager·목적지 범위를 분리한다. 화면은 관측 묶음과 규칙 기반 다단계 후보를 구분하고, 구성원의 기존 조사 등록 화면으로 연결한다. 부분 조회·만료·실패는 이전 후보를 남기지 않는다. 원문 저장·재조회 인수나 새 수집 인프라를 추가하지 않았다.

## 실측 결과

- 기존 ELK 8.19.20 exact3 컨테이너·같은 볼륨·ES heap2GiB·localhost TLS·이미지 digest를 유지했다. 표준 `scripts/run_elk_session.py run`의 새 20분 세션을 사용했다. 구성/계정/role/mapping 변경 없음.
- 승인 Lab `10.77.20.20:41747 → 10.77.30.20:80`에 제어된 ffuf UA와 무해 `UNION SELECT` 문자열을 담은 HEAD **1건**을 전송했다. HTTP200·body0B. scanner 실행·SQL 실행 증명·외부 대상 접근 없음.
- Sensor EVE에서 **9000011/rev3**, **9010001/rev4** 두 원관측을 확인했다. 두 Manager LF 레코드 SHA와 ELK 문서의 source-record SHA가 일치했다.
- 두 경보의 원천 시각은 `2026-11-30T21:37:06.743298000Z`이고 포트·tcp·SID/rev를 보존했다. 기존 엔진은 UA를 중립으로 처리하므로 이 두 경보를 다단계 후보로 올리지 않았다.
- 실제 기본 콘솔의 ELK API에서 적격 원관측 **2건 묶음 / 해당 묶음 다단계 후보 0건**을 확인했다. source NOT_VERIFIED, 분석 provenance UNKNOWN, accepted=false, 침해 UNRESOLVED 유지.
- CUA로 실제 `수집 로그` 화면에서 Agent001·수신 기간 `21:36:00Z~21:39:00Z`를 조회했다. **13문서, 관측 묶음2개, 다단계 후보0개, 제외10건**이었다. 요청 방향의 두 경보와 역방향 별도 원관측1건을 다른 묶음으로 표시했다. 이 수치는 해당 조회 범위이며 전체 탐지/사건/침해 집계가 아니다.
- 요청 방향 묶음의 SQL 원관측 버튼을 눌러 기존 조사 등록 화면이 열리는 것을 확인했다. SID9010001/rev4·9자리 원천 시각·포트41747→80·원 레코드 해시가 표시되고 제공된 좌표와 미제공 원문/서명/PCAP를 구분했다. 업무 등록을 제출하지 않았다.

## 실패 보존과 확인 범위

첫 실제 조회에서 기존 엔진 파서가 Logstash의 9자리 시각을 거부해 SOURCE_TIMESTAMP_INVALID로 두 경보를 제외했다. 최초 API 결과를 보존했다. 끝 세 자리 000만 정확히 제거하는 adapter를 추가했고 실제 비영(非零) 나노초는 별도 제외 사유로 남겼다. 같은 HEAD의 보존 Manager/ES 문서를 다시 조회해 확인했으며 추가 트래픽은 생성하지 않았다.

첫 조사 접수 화면 연결은 일반 UI의 6자리 시각 검사에 걸렸다. ELK 문맥에만 기존 ELK 시각 계약을 적용하고, SID/시각을 표시하면서도 미제공이라고 설명하던 기존 안내를 조건부로 바로잡았다. CUA에서 다시 같은 원관측 접수 문맥을 열어 확인했다. 원본 시각·해시·이전 보존 None 문맥을 바꾸지 않았다.

관련 pytest **186 PASS**, 기존 경고1건. 기존 Wazuh 상관·ELK reader·수집 화면·조사 흐름 회귀, 출처 분리·부분/만료·UA+SQL·9자리 정밀도·명시 원관측 접수 DOM 검사를 포함한다. 최초 묶음 검사 182 PASS/1 FAIL은 이전 문구를 기대한 기존 화면 assertion이었으며 변경 전 로그를 보존했다. 그 후 183/185/186 검사 이력도 보존한다. Ruff 및 두 JavaScript 구문 검사 통과. 합성 2단계 양성 검사는 실제 다단계 공격 실측 PASS로 계산하지 않는다.

## 종료·복구와 미완료 범위

표준 stop-file로 같은3 ELK를 정상 종료하고 볼륨·PQ/sincedb를 보존했다. 새 코드의 기본8878 콘솔은 AI·ELK reader off로 복귀했다. 기존77 records 조사 journal SHA `3bad49b4a830fff458de53599df99d423a8665157cd3e9b16bdf6aa7f728aec6` 유지. 모델 호출·업무 쓰기·AI 채택·조치·승인 0건. 기존 source/FAIL/gate 기록은 변경하지 않았다.

새 adapter는 추가 파일이며 기존 연결은 보호된 소스 사본을 기준으로 원복할 수 있다. 저장소/서비스/데이터 마이그레이션은 없다. 새 묶음의 영구 보존·다단계 양성의 실제 실행·묶음을 읽는 AI 생성·업무 저장/보고서·PCAP/Snort/전체 E2E·릴리스 인수는 이번 범위에서 검증하지 않았다.

근거: [EV-INTEL-053](../../evidence/EV-INTEL-053/metadata.md), 비공개 `runtime/elk-correlation-2026-12-01/`. 다음은 묶음에서 선택한 관련 원관측을 기존 조사 타임라인에 명시 보존하고, 보존된 범위를 보고서·AI 조사 입력에 연결하는 구현이다.
