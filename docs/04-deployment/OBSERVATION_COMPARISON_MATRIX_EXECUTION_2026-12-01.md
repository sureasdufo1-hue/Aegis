# 관측의 보존 필드 비교표 구현

Status: PASS — 기존 보존 업무의 명시 비교·표시·보고서에 한정. 전체 상관/E2E/Release와 AI 질문 품질은 별도다.

## 구현

기존 조사 타임라인에 anchor와 저장된 선택 업무의 주소·포트·프로토콜·원천 발생 시각·Manager 기록 시각을 나란히 비교하는 표를 추가했다. 비교의 원 값은 source projection에서 그대로 읽고, 주소 표기·알려진 프로토콜 라벨·동일 역할의 시각만 정규화해 대조한다. 누락된 양쪽 값을 일치로 세지 않으며 한쪽 누락도 별도로 표시한다. 시각 차이는 선택−기준이고 Manager 시각을 발생 시각에 대입하지 않는다.

저장된 선택의 Work ID/revision·양쪽 source context SHA를 결속하고, 선택 당시 revision과 최신 revision을 구분한다. 같은 값이나 가까운 시각을 같은 흐름·사건·현재 신원·침해로 승격하지 않는다. 기존 분석가 결론·AI 검토·조치 승인은 그대로다. `field_comparisons`는 조회/보고서용 파생값이며 POST로 비교 결과를 주입할 수 없다. 원장 저장 schema는 변경하지 않았다.

최종 영향 검사86 PASS/기존 deprecation1, Ruff·JS 구문 검사 통과다. IPv6 표기 차이·프로토콜 대소문자·포트0·동일 시각의 다른 offset·양쪽/한쪽 누락·Manager와 발생 시각의 분리·선택 개정 보존·조회 무기록·비교 결과 주입 거부를 합성 검사로 확인했다. 합성 검사를 실제 상관 정확도나 새 트래픽 시험으로 세지 않는다.

## 실제 보존 업무 확인

기준 업무 `ff905cba-82d0-484b-8ea5-4ad50f079db3`의 저장된 선택은 `58be8912-7ab2-424d-a59c-386730ecbd5d` revision3이다. 현재 선택 업무 revision5와의 차이는 기존 `REVISION_CHANGED`로 유지한다. 양쪽 보존 source SHA는 각각 `c8f3ac4fac6c89c308756fe1bf7ccc3c4e5b0d8a6c04dda647aa3bb7855a8108` / `16221181d49b1cdad8b896a6f0a23d307c3526278d51957024ac91d4789827df`다.

실제 localhost API와 CUA 화면에서 TCP10.77.20.20:45142→10.77.30.20:80의 같은 역할 값5개가 일치함을 표시했다. 원천 시각은 기준07:34:45.260753Z·선택07:34:45.259165Z로 차이−0.001588초, Manager 기록 시각은 양쪽07:34:46.264Z로 차이0초였다. **2026-11-29의 보존 metadata**를 비교한 것이며 오늘 새 패킷이나 같은 사건을 검증한 것이 아니다. source NOT_VERIFIED와 기존 원 paired 캡처 FAIL·분류 오판 이력은 유지한다.

실제 화면에서 저장 당시 개정·원천 미확인·같은 사건을 확정하지 않는 범위와 위7행을 확인했다. 실제 업무 부록 다운로드16182bytes/SHA256 `01132fc6e8d57d9d6de223ad92785cf12026d1d6eaf74b00b0a2a88f6f9ed749`는 API 보고서 SHA와 일치했다. Markdown은 기존 `_md`의 소수점 escape를 사용한다. 최초 raw decimal 문자열 대조의 미일치 기록은 보존했고, 같은 `_md` 출력과 대조해 값 보존을 확인했다. 보고서를 수정한 것은 아니다.

조회 전후 저장 selected snapshot 전체가 같고, 조사 원장77개는 byte-identical이다. SHA256 `3bad49b4a830fff458de53599df99d423a8665157cd3e9b16bdf6aa7f728aec6`. 새 업무·분석가 의견·AI 요청·트래픽·규칙 적용·원천 승인·자동 조치0이다. 기본8878 콘솔은 모델·ELK reader off 상태로 유지했다. 승인 VMware 구조와 모델/고정 버전은 변경하지 않았다.

## Phase Result

Phase: 기존 관측 조사에 보존 필드 비교표 연결

Status: PASS — 위 명시 보존 값의 API·화면·보고서 비교만

Completed:7항목 비교·미제공 분리·개정/원천 결속·실제 UI/다운로드·원장 보존

Runtime Values: 기존8878, 기준 업무revision3·선택 snapshot revision3/현재5, source NOT_VERIFIED

Tests:86 PASS 합성 영향 검사; Ruff/JS 구문 검사; 실제 API/CUA·다운로드 해시 대조

Evidence: EV-INTEL-051, runtime/observation-comparison-matrix-2026-12-01 (비공개·비추적)

Issues: 실제 사건 관계·현재 신원·수집 건강·전체 상관/E2E는 이 표로 입증하지 않는다. AI 질문의 EV-INTEL-050 FAIL 유지

Git: 기반73bf7d7; 최종 실제 Git 이력 참조

Gate: 기존 전체 gate/FAIL을 승격하지 않음. IMPLEMENTATION IN PROGRESS

Next Phase: 이처럼 확인 가능한 비교 항목과 누락을 조사 흐름에서 활용하고, 실제 관계 판단은 추가 근거와 명시 검토로 연결한다. 모델 문장 품질을 Core의 공통 중단 조건으로 만들지 않는다.
