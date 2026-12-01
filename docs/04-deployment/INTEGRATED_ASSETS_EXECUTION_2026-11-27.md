# 세 프로젝트의 공통 자산·결과 어댑터 구현 기록

Date: 2026-11-27 KST. 사용자 승인1–2단계의 결과 어댑터·통합 자산 카드·AI 브리핑/검토/보고서를 구현한다. [설계 계약](../03-design/INTEGRATED_ASSETS_DESIGN_2026-11-27.md).

## 구현 범위

SOC resolver, 취약점 도구의 지정 SQLite 회차, 패치 도구의 지정 state/OpenVEX를 읽기 전용으로 연결한다. 원천 root·자료 pin·자산/회차·origin을 신뢰된 로컬 등록 파일에서 정하고 HTTP에는 경로/자료 선택 API를 두지 않는다. 생산자 저장소·DB·권한·컨테이너·망은 변경하지 않는다.

세 native 자산은 각각 SOC Victim, DEBIAN-1ec96d5f, demo-web의 보존 대상 엔진으로 등록했다. 같은 자산/사건이라는 근거가 없어 서로 병합하지 않았다. 과거 Docker 실측은 지정 run/engine/manifest/VEX 근거 대조를 사용한다. 선택된 Debian 회차는 문서화된 실측 회차와의 정확한 연결이 없어 NOT_VERIFIED다. 합성/미확인 자료는 실측 필터와 모델 입력에서 제외한다.

통합 카드는 출처·binding·근거, SOC 사건 판정, 취약점 자동/수동 판정, 패치 phase/과거 승인, 이미지별 VEX를 구분한다. 기존 사고 조사 링크를 사용하며 AI 채택/기각·별도 수정 의견을 같은 자산 보고서에 반영한다. AI 검토는 패치 운영자 승인이나 이미지 배포 권한이 아니다.

기존 CaseBriefingService의 protected hook으로 자산 adapter를 연결하고 기존 사건 기본 경로를 유지했다. 전체 source hash에 결속된 제한된 실측 발췌와 실제 참조만 모델에 주고 생산자 판정/승인은 trusted 화면·hash에 보존한다. 생략 수와 원천 순서(우선순위 아님)를 기록한다. 관측 요약·비교/증거 질문의 원 문장은 필드만 대응시키고 수정하지 않는다.

VMware4VM/3zone·모니터 무L3, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2·승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/context8,192를 유지한다. 다른 프로젝트의 qwen3.5:4b는 호출·교체하지 않는다. 기존 source/evidence/FAIL·정식 gate를 소급 변경하지 않는다.

## 구현 묶음 후 확인

구현 묶음을 완성한 뒤 관련14개 시험 파일을 실행했다. 최초254 PASS/19 FAIL/1 SKIP의 출력은 보존했다. Windows fstat/lstat의 ctime 차이를 서로 다른 파일로 오인하던 비교와 origin singleton 필터를 수정했다. 같은 API 내의 파일 식별값 전후 비교, cross-API inode/device/size/mtime/link/birthtime/속성 및 SHA 보호는 유지한다. 나머지 두 실패는 보고서 Markdown escaping과 이미 폐기된 화면 ID를 기대한 검사였다.

실패 범위만 재확인한 source31·briefing/기존 서비스69·화면 구조1개가 통과했다. 검사 ID별 마지막 관측은 **275 PASS/0 FAIL/1 SKIP**이며 한 번의 전체 재실행 수치가 아니다. SKIP은 Windows symlink 권한이 없는 기존 검사로 PASS에 포함하지 않는다. 신규 모듈·시험 Ruff와 JS 구문도 통과했다. fixture 결과는 합성 코드 검사로만 사용한다.

실제 지정 자료는 세 source 모두 AVAILABLE로 읽혔다. SOC4사건, Debian105 inventory/332판정, 대응1사례·이미지별 VEX2항목을 확인했다. 실측 기본 필터는 SOC/대응의 보존 실측만 집계하며 Debian 판정은0개다. Debian 자료는 미확인/전체 범위에서만 노출한다. 원천 세 파일 SHA와 정식 gate·모델 lock·지식 catalog SHA는 변경 전과 같다. 기존 새 웹의 실제 AI v4 초안·검토 이력도 원 input hash 대조 후 별도 사본에서 복원했다.

승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K로 patch-demo-web **1회**를 실행했다. 전체 파일 hash와 전용 loopback 서버 신원을 확인했고 실제 native response의 done=true/stop을 보존했다. HTTP503은 보존된 flags와 코드의 제어 흐름상 첫 post-request 신원 재확인에서 발생한 것으로 추론된다. 세부 exception은 기존 경로에서 보존되지 않아 원인을 확정하지 않는다. 예외 처리의 별도 재확인은 성공했지만 앞선 실패를 소급 취소하지 않았다. 새 요청·자동 재시도·fallback·문장 수정은0회다. 소유 서버만 종료했고 listener가 남지 않았으며 cache를 보존했다.

보존 입력/응답의 **offline 형식 재검사**는 통과하지만 **의미 검토는 FAIL**이다. 모델은 하나의 OpenVEX 문서에 있는 두 제품 항목을 두 문서로 혼동했고, 제공되지 않은 판정 기준을 설명했으며, native state 관측이 있는데도 VEX만 제공됐다고 서술했다. 한국어·실제 A1/A2 참조·다른 자산과의 결합 금지·판정/승인 비생성은 지켰으나 의미 정합성 PASS로 인정하지 않는다. 이 offline 재검사를 실제 모델 재실행이나 신원 확인으로 취급하지 않는다. 새 자산 초안의 실제 채택/기각·보고서 인수는 BLOCKED다. 구현 경로의 fixture 통과와 구분한다.

모델 없이 자료·보고서를 읽는 [8877 미리보기](http://127.0.0.1:8877/#assets)를 별도로 제공한다. 실제 브라우저에서 measured/unverified/synthetic/all의 자산별 수와 출처 표시, 대응 phase/취약점 판정/과거 승인/제품 VEX 분리, 모델 생성·검토 비활성,1280px/390px 화면의 넘침 없음을 확인했다. patch-demo-web 보고서의 화면 문자열·다운로드 bytes·같은 자산 API의 SHA-256은 모두 `62e5a92678afe1e020abe417efc3a6705021dc65870156cb8cb5bc402df1ee58`로 일치했다. 실제 새 자산 AI 초안/검토가 없다는 사실을 보고서도 유지한다. 원문 저장 인수를 이 기능의 선행 작업으로 추가하지 않았다.

soc-victim 카드의 정확한 사건 ID로 기존 조사 화면을 열어 새 웹의 원 BENIGN·native v4 요약·기존 LOCAL_SELF_REPORTED 채택/수정 의견을 확인했다. 원 요약과 보고서의 첫 단순 문자열 비교는 Markdown escaping 때문에 false였고, 원 관측을 보존한 뒤 같은 escaping을 적용한 비교가 일치함을 확인했다. 기존 검토 form은 보이지만 사용하지 않았으며 새 검토 기록은0건이다. 전용 브라우저만 닫고127.0.0.1:8877 미리보기를 유지한다.

## Phase Result

Phase: 세 프로젝트 공통 자산·결과 어댑터·통합 카드·AI 검토/보고서.
Status: FAIL

### Completed

읽기 전용 adapter/registry·통합 자산 카드·AI service/API·분리된 검토 journal·보고서 연결을 구현했다. 실제 보존 세 자료의 projection은 PASS다. 실제 모델1회는 FAIL로 남기고 source-only 미리보기에서 실패가 원 자료를 숨기지 않게 했다.

### Runtime Values

canonical 자산3개, SOC4사건·Debian332판정·대응1사례·제품2개. SOC/patch는 HISTORICAL_MEASURED, Debian은 NOT_VERIFIED다. 현재 배포·실제 침해·동일 서비스의 세 생산자 폐회로를 증명하지 않는다. 모델 호출1·추가 다운로드/원천 쓰기/스캔/패치/조치 승인0. source-only HTTP는127.0.0.1:8877이다.

### Tests

최초254/19/1과 부분 재확인31/69/1의 원 출력을 유지한다. 중복을 제거한 마지막 관측275 PASS/1 SKIP, 새 코드 Ruff·JS 구문 PASS. 실제 자료 projection·자산 화면/원 결과 보고서 PASS, native1회 FAIL, offline 형식만 PASS/의미 FAIL, 실제 자산 AI 검토·보고서 인수 BLOCKED.

### Evidence

[EV-INTEL-003](../../evidence/EV-INTEL-003/metadata.md)에 선택 관측·검사별 결과·실제 모델 실패·의미 검토와 화면 관측을 연결한다. protected `runtime/integrated-assets-2026-11-27/`에는 변경 전 사본·등록 파일·전체 시험 원출력·원 native 입력/응답을 보존한다. 생산자 SQLite/state·자격증명은 공개하지 않는다.

### Issues

선택 Debian 자료는 실측 출처 연결이 미확인이다. Docker 자료는 과거 격리 시험이며 현재 운영·SOC Victim 패치 성공을 증명하지 않는다. 실제 자산 AI 브리핑은 신원 재확인 실패와 독립적인 의미 오류를 해결하기 전까지 미인수다. 동일 서비스의 실제 대응 폐회로는 제안3단계의 별도 범위다.

### Changes

읽기 전용 projection과 기존 앱/AI/review/report의 연결. UnifiedSecurityEvent/8domain·기존 source mappings·저장 writer·승인 권한·실행 엔진은 변경하지 않는다.

### Git

Branch: main. 이번 stage/commit/push 없음. 기존 HEAD와 dirty 작업을 유지한다.

### Gate

구현 자료 projection PASS. 실제 자산 AI 생성 FAIL·검토/보고서 인수 BLOCKED. 기존 정식 gate와 모든 이전 FAIL은 변경하지 않았다. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

### Next Phase

다음 개발에서는 자산 AI의 자료 단위와 비교 근거 표현을 개선하고 신원 재확인 실패의 예외 종류를 내용 노출 없이 구분한다. 재실행을 반복해 성공 사례만 고르지 않는다. 세 생산자가 같은 서비스라는 근거가 확보될 때에만 명시적 binding을 추가한다.
