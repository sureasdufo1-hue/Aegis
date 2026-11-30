# 관련 관측 보존·보고서·AI 입력 연결 실행 결과

Phase: ELK 묶음의 원관측 명시 접수 → 기존 조사 타임라인 보존 → 인텔리전스/보고서/AI 입력 준비

Status: PASS — 아래 실제 저장·표시·다운로드·준비 범위. 전체 SOC는 IMPLEMENTATION IN PROGRESS.

## 구현

[설계](../03-design/RETAINED_OBSERVATION_COMPARISON_AI_INPUT_2026-12-01.md)에 따라 별도 저장 경로 없이 기존 journal/선택 개정을 사용했다. 저장된 관련 관측을 T1 근거로 인텔리전스와 AI 준비에 연결하고 보고서에 선택 개정·원천 SHA를 표시한다. 현재 다른 개정으로 교체하지 않고 자유 메모·분석가 사유/결론을 모델에 전달하지 않는다. 같은 사건·인과·현재 신원·침해를 확정하지 않는다. 기존 모델·VMware·고정 버전·이전 FAIL은 유지한다.

## 실제 실행

- 이전 journal 사본 SHA `3bad49b4a830fff458de53599df99d423a8665157cd3e9b16bdf6aa7f728aec6`을 확보했다. 기존77 records의 값·entry SHA를 유지했다.
- 표준 ELK 실행기로 기존8.19.20 3종·이미지 digest·볼륨·TLS/localhost 포트·ES heap2GiB를 유지해 새20분 세션을 기동했다. mapping/role/credential/VM/IDS/model 변경 없음.
- 승인 Lab `10.77.20.20:55531 → 10.77.30.20:80`에 제어된 UA+무해 SQL 문자열 HEAD1건. HTTP200, body0B. 실제 scanner 실행·SQL 실행/침해 증명·외부 대상 접근 없음.
- Sensor EVE의 SID9000011/rev3와9010001/rev4 두 경보를 Manager LF 해시·ELK source-record 해시와 대조했다. 원천 시각 `2026-11-30T22:00:00.848906000Z`. 같은 관측 묶음이며 다단계 후보0 유지.
- 기존 API로 두 원관측을 각각 명시 접수한 뒤, SQL 업무에 UA 업무 개정1을 비교 선택하고 로컬 UNRESOLVED 의견을 저장했다. 새 기록은 등록2+타임라인 개정1로 **3개**, journal 총80 records. 원77 records를 수정하지 않았다.
- 기준 SQL 업무: `1b529c6b-ce85-45b3-b3ab-f4b4c8cf72cb`, 개정2.
- 관련 UA 업무: `369e29e2-6bd1-4ac0-8e15-d1ea79704d54`, 선택 개정1.
- 보존 선택 SHA: `971040d66088863ce99c337c7686cd1a2fb90f71e4a29713ac3977c1de332aae`.
- 실제 API의 인텔리전스·보고서에 T1과 보존 원천 SHA가 포함됐다. 표준 준비 함수의 실제 전송용 JSON에도 O1+T1 evidence question과 별도 관측 역할이 포함됐다. 입력 SHA `daff9c139a90b34969fdf9bc5be02737f44e1ddaee2dcfa62e266f1d594be129`. 이 준비는 `reviewed_knowledge=[]`를 명시한 모델 미호출 준비이며 운영 selector의 모든 지식/모델 결과를 검증한 것이 아니다.
- CUA 실제 조사 화면에서 보존 개정1·T1·9자리 시각·SID/rev·주소/포트 비교·원천 SHA를 확인했다. reader cache 만료 뒤에도 보존 자료로 읽히며 현재 원천 미확인을 표시했다.
- 실제 브라우저 보고서 다운로드 **18,869B**, SHA `facba8bc3170492f542844569d90011492154f5eaa2ab8d530352df26542d9aa`. 같은 시점 API Markdown과 바이트 단위 일치. 최초 fresh 조회의18,838B 보고서는 별도 보존했고, 이후 원천 재확인 상태 차이를 기존 파일의 무결성 실패로 해석하지 않았다.

## 확인·실패 보존

관련 pytest **185 PASS**, 기존 경고1건. 보존 선택 개정 고정, 이후 개정의 비자동 대체, 새 선택의 입력 hash 변경, 메모/분석가 사유 미전달, 변조 거부, 기존 Wazuh/ELK/타임라인/AI 준비 회귀와 실제 형식의9자리 DOM 검사를 포함한다. Ruff·JS 구문 통과.

초기3 FAIL/181 PASS 로그를 보존했다. 두 실패는 새 테스트의 JSON 위치/예외 계층 가정 오류였고, 하나는 ELK9자리 원천 시각을 인텔리전스 UI의 일반6자리 검사로 거부한 결함이었다. ELK 범위에만 시각 계약을 적용했다. 타임라인 화면에도 같은 계약을 적용하고 별도 DOM 회귀를 추가했다. 기존 일반 자료 검사는 완화하지 않았다.

모델 호출·모델 생성 답변·AI 검토 채택·원천 승인·운영 조치0. 실제 모델의 T1 역할 준수/답변 품질은 NOT VERIFIED이며 이번 PASS에 포함하지 않는다. 전체 PCAP/Snort/TUNE/E2E/릴리스 게이트도 갱신하지 않았다.

## 종료·복구 범위

표준 stop-file로 Logstash→Kibana→ES의 같은 컨테이너를 정상 종료하고 볼륨·PQ/sincedb를 보존했다. 기본8878 콘솔은 새 코드·AI off·ELK reader off로 복귀했다. 정상 조사 조회를 확인했다. 실행 소스의 HEAD 사본과 변경 전 journal을 비공개 runtime에 보존했다. 신규3기록을 제거하거나 기존 journal로 자동 되돌리지 않는다. 원복은 소스만 분리해 검토할 수 있고 업무의 보존 이력은 유지한다.

근거: [EV-INTEL-054](../../evidence/EV-INTEL-054/metadata.md), 비공개 `runtime/retained-observation-comparison-2026-12-01/`. 다음 작업은 승인 모델의 실제 O1+T1 답변에서 각 관측의 주체·시각·근거와 같은 사건/침해의 한계를 유지하는지 확인하고 기존 AI 검토·보고서로 연결하는 것이다.
