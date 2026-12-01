# 한국어 AI 초안·분석가 검토 흐름 실행 결과

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**. 한국어·근거 제한·로컬 검토 흐름을 구현하고 보존 실측2사례로 재검증했다. 웹 원 요약은 한정 수용했지만 진단 원 요약의 의미 명료성은 FAIL로 남겼다. 진단 수정 요약은 별도 검토 의견이며 모델 원문을 수리한 성공 결과가 아니다.

## Phase Result

Phase: 웹·진단 한국어 초안 정합화와 분리된 채택·기각·수정 의견 저장.
Status: **BLOCKED**

Scope: 아래 구현·실제 생성·검토 경로의 한정 PASS와 진단 원 요약 FAIL을 분리한다. 전체 모델 품질·AI 기능·Release 인수는 BLOCKED다.

### Completed

- [검토 계약](../ai/CASE_AI_REVIEW_CONTRACT.md)의 `reviewed-ko-v4`를 구현했다. 검토된 source 문장에서 관측 사실1~2·가설0~1·미확인1~2·읽기 전용 다음 조사1개를 선택하고 해당 근거 ID를 모두 연결한다. 모델이 새로 쓰는 요약은 한국어12~240자로 제한하고 별도 의미 검토 대상으로 둔다. 한국어 문자·참조 검사 자체를 진실성 검증으로 주장하지 않는다.
- 두 사례의 native schema와 수신 후 검사에서 `analysis_status=partial`, 위험 판정null, ATT&CK·조치·모델 인용 빈 배열을 강제했다. PCAP 본문 미제공·기존 판정의 주체·정상 트래픽과 분류 오탐·현재 운영/튜닝 미확인을 입력 계약에 명시했다. 사실 SHA로 전체 source에 결속하면서 긴 원문 참조/hash 사실의 반복 생성은 줄였다. 입력 지식 metadata는 모델이 생성한 인용과 구분한다.
- 기존 콘솔에 명시적 생성·저장된 초안 조회·채택/기각·필수 사유·선택 수정 요약을 연결했다. 로컬 journal은 초안 SHA·입력 SHA·모델 proof·revision에 결속하며 원 사건·모델 원문·SOAR 승인 저장소와 분리된다. 기본은 저장 미연결/read-only이고 trusted launcher가 private 경로를 명시해야 한다.
- 생성·검토 POST의 loopback peer/host·정확한 Origin·의도 헤더·JSON 조건, 같은 사례의 중복 생성409, source/provider 변경 시 결과 폐기, stale 검토409와 고정422 오류를 구현했다. 입력 노트를 오류에 재노출하지 않는다. 기존 전역 API 전체의 인증/RBAC 인수를 뜻하지 않는다.

### Runtime Values

[승인 ADR-019](../02-architecture/ADR-019-MODEL-RUNTIME-ACTIVATION.md)의 Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3·context8,192·전체 SHA를 유지했다. 추가 취득/설치·모델 변경·자동 재시도·fallback은0이다. 소유 model server PID19784를 사용한 뒤 종료했다. 실제 원천 자료는 역사 실측이며 새 트래픽/PCAP/현재 Wazuh 조회를 생성하지 않았다.

| 사례 | 실제 출력 | provider 관측 | 원 요약 의미 검토 | 로컬 검토 |
|---|---|---|---|---|
| `web-sql-20261125` | HTTP200, done/stop, 입력2,134·출력433토큰 | 181.521초 | PASS — 승인된 무해 HEAD 표식의 의도한 탐지, ACK와 요청 전체 구분, FP/T1190/침해 성공 단정 없음 | ACCEPT, 사유 저장 |
| `diagnostic-20261124` | HTTP200, done/stop, 입력1,771·출력404토큰 | 176.197초 | FAIL — “정상 진단 EVE 세 건은 … 오류”라는 주어가 유효한 이벤트와 분류 오류를 모호하게 만듦 | REJECT, 사유·수정 요약 별도 저장 |

두 응답 모두 한국어·정확한 source 문장 선택·위험null·ATT&CK/조치 빈 배열을 확인했다. 진단의 이전 T1046/본문 미수신 상태의 “이상 없음”은 이번 출력에 없지만, 그것만으로 원 요약 전체를 PASS로 승격하지 않았다. 한정2건을 전체 모델 정확도·한국어 신뢰성·실시간 성능으로 일반화하지 않는다.

진단의 별도 수정 의견:

> 후속 사례 검토에서 승인된 정상 ICMP 3건에 부여된 Wazuh 정찰 분류를 오탐으로 판단했습니다. 트래픽의 기존 판정은 BENIGN입니다.

이 문장은 원 source·검토 지식을 대조한 Codex 검토 의견이다. 실제 모델이 다시 생성한 응답이나 기존 원 사건 분석가의 문장으로 표시하지 않는다. 원 사건의 미확인 analyst identity도 바꾸지 않았다.

### Tests

- 구현 묶음 완성 후16파일 **310회귀 PASS/1미실행(13.81초)**. Windows 임시 계정의 symlink 생성 권한이 없어1검사를 건너뛰었으며 이 경로의 실측 인수는 BLOCKED다. 이후 import/lint 정리에 영향받은 API15개만 재확인했다(2.88초). 중복 집합이므로325로 합산하지 않는다. 기존 Starlette/httpx 경고1개가 있다.
- 핵심4파일 Ruff와 관련6테스트 Ruff는 PASS. 초기 테스트 lint 실패를 보존하고 import 정리·명시적 `check=False` 후 통과했다. app.py는 기존11개 code/message가 같으며 전체 lint PASS는 아니다.
- 고정 cache의 manifest/config/전체4layer·실행 파일 전체 SHA와 실제0.33.3·tag/digest·소유 PID/cache를 확인한 후 각 사례1회, 최대300초로 호출했다. 두 native 응답/입력·실행 소스를 private 보존했다. `input_sha256`은 canonical provider 인자 JSON이며 final HTTP wire byte SHA가 아니다. 응답 보존물도 decoded JSON 재직렬화로 구분한다.
- 실제 Chrome headless 화면에서 웹 ACCEPT·진단 REJECT/수정 요약을 저장했고 해당 HTTP POST2건200을 확인했다. 브라우저의 모델 생성 POST는0이다. [웹 화면](../../evidence/EV-AI-002/web-review.png)·[진단 화면](../../evidence/EV-AI-002/diagnostic-review.png)·[390px 화면](../../evidence/EV-AI-002/diagnostic-mobile.png)을 보존했다. 관측한1280/390px에서 문서·패널의 가로 overflow는 없었다. 전체 접근성/모든 viewport 인수는 아니다. console 오류1개는 favicon404이며 관제 JS 오류가 아니었다. 초기 geometry CLI 인용 오류도 별도 보존했다.
- 별도 `CaseAIReviewStore` 인스턴스로 실제 journal2건을 다시 읽고 draft/input/proof·해시 연결을 대조했다. 현재 API의 원 모델 분석과 원 case/intelligence/14단계/보고서는 저장 전과 같았다. 검토자 표시는 `Codex 근거 검토(사용자 위임)`·`LOCAL_SELF_REPORTED`다. 인증된 인간 분석가·관리자 서명·다중 사용자 ACL 인수로 표시하지 않는다.

### Evidence

[EV-AI-002](../../evidence/EV-AI-002/metadata.md)의 선택 관측·artifact manifest가 private 원본과 source 시점을 연결한다. `runtime/ai-draft-review-2026-11-26/`의 `native-session-receipt-01.private.json`, native2응답/요청·원 사례·full-pin 결과·JUnit·`native-run01-source/`, 실제 review 재조회와 journal 사본을 사용한다. mutable 운영 journal과 immutable 증거 사본을 구분한다. 이전 [AI001](../../evidence/EV-AI-001/metadata.md)의 timeout/의미 FAIL은 그대로 유지한다.

### Issues

진단 원 요약의 명료성 FAIL은 미해결이다. 잘못된 원문을 기각하고 사람이 수정 의견을 분리해 남기는 경로를 실증했으며, 수정 의견을 모델 품질 PASS로 사용하지 않았다. 인증된 분석가 권한·전체 AI 보안·상시 모델 readiness·장기 운영/성능·상시 UI 배포는 미인수다. journal은 최대128기록/512KiB의 로컬 범위이며 administrator 변조를 막는 서명 시스템이 아니다. process 재시작 시 초안 캐시는 자동 복원하지 않고 실제 journal만 보존한다.

### Changes

변경 전13파일의 private 사본/해시를 확보했다. 기존 native provider/orchestrator·case API·vanilla 콘솔을 보완하고 좁은 출력 계약·검토 journal 모듈을 추가했다. 새 VM·DB·framework·서비스 제어·방화벽·규칙 적용은0이다. 원 PCAP·EVE·실측 지식2문서와 승인 ADR/lock은 수정하지 않았다.

모델 서버 종료 후 OS 조회에서 PID19784와11434 LISTEN0을 확인했다. 기존 모델 cache·설치본은 보존했다. 별도 local preview PID32240은 `127.0.0.1:8870`에서 보존 초안의 검토를 제공한다. 선택된 provider proof는 과거 초안 결속용이며 실행 중인 모델의 readiness가 아니다. [검토 화면](http://127.0.0.1:8870/#investigation)에서 **보존된 실측**을 선택한다. 이 preview를 종료해도 journal은 private 경로에 남지만, 다음 process에 초안을 임의 재승계하지 않는다. 소유 headless 브라우저는 확인 후 닫았다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경을 보존한다. raw model 응답·source 원본·journal·로그·모델 weight는 Git에 추가하지 않았다. 공개 증거는 선택 metadata·해시·검토된 작은 화면 자료다.

### Gate

| 범위 | 판정 |
|---|---|
| 구현·실제2사례 한국어/source 선택/출력 금지 경계 | PASS — 기록된 범위만 |
| 웹 원 요약의 근거 부합 | PASS — 과거 한 사례 |
| 진단 원 요약의 의미 명료성 | FAIL |
| 실제 채택·기각·수정 의견 분리/재조회/원문 보존 | PASS — 로컬 self-reported 검토 범위 |
| symlink 생성이 필요한 미실행 검사·인증된 분석가·상시 AI·전체 Release | BLOCKED |

정식 runtime 원장9개 최소 PASS/5개 BLOCKED·SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`와 VMware·Suricata8.0.6·Snort3.12.2.0·DAQ3.0.27·Wazuh4.14.7·ATT&CK19.2를 유지했다.

### Next Phase

진단 요약의 주체를 후속 사례 검토·유효한 진단 탐지·잘못된 정찰 분류로 더 명확히 좁히는 보완이 남는다. 동시에 검토된 교훈을 플레이북 개선 후보로 연결할 수 있다. 이번 기능을 전체 모델 검증/새 검증 도구 경쟁으로 확대하거나 기존 Core 작업의 공통 차단 사유로 만들지 않는다. 자동 차단·규칙/지식 승격·추가 모델 호출은 수행하지 않았다.
