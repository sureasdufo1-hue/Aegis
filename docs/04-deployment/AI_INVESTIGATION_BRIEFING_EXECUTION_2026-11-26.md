# AI 조사 브리핑 구현 기록

Date: 2026-11-26 KST. 사용자 요청의 선택 사건·관련 사건·검토 지식 → 한국어 요약·다음 조사 질문 → 기존 검토·보고서 연결을 구현했다. [기능 계약](../ai/INVESTIGATION_BRIEFING_CONTRACT_2026-11-26.md).

**최종 결과:** v4의 실제 새 웹1건에서 최소 근거·출처 정합성과 채택/별도 수정 의견/같은 보고서 흐름을 한정 PASS로 확인했다. v1–v3 FAIL과 v2 REJECT는 보존했다. [최종 관측](../../evidence/EV-AI-004/selected-observations-02.json)·[원 초안/별도 검토](../../evidence/EV-AI-004/briefing-v4-and-review.json)·[실제 화면](../../evidence/EV-AI-004/briefing-accepted.png). 모델 전반의 품질·모든 사건·전체 Release의 인수가 아니다. 아래 native 실행 문단은 각 단계의 이력이다.

## 구현한 흐름

공통 인텔리전스 카드에서 선택 사건의 관측·기존 판정과 관련 후보 최대3건, 유효한 검토 지식 최대2건을 준비한다. 모델은 한국어 요약, 근거 별칭, 질문2개와 각 이유, 미확인 사항을 자유 생성한다. 화면은 E1(선택 사건)·R(관련 사건)·K(검토 지식)를 실제 원천 ID와 연결해 보여 준다. 관련 후보나 과거 지식의 사실을 선택 사건의 관측으로 승격하지 않는다.

명시적인 생성 요청만 모델을 호출한다. 기존 채택/기각·사유·별도 수정 요약 흐름과 journal 보호를 재사용하되 브리핑의 등록 사건 범위와 journal은 별도로 둔다. 원 모델 초안과 검토 의견을 분리하고 같은 사건 보고서에 함께 반영한다. 원 사건 판정·규칙·자동 조치·지식 등록을 변경하지 않는다.

VMware4VM/3zone·패시브 센서, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2, 승인 Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3·context8,192를 유지했다. 새 패키지/모델 다운로드·VM/망/서비스 설정 변경은 없다.

## 구현 묶음 후 소프트웨어 확인

- 첫 묶음14파일: 259 passed / 2 failed / 1 skipped. 새 보고서 테스트2건의 기대값이 Markdown 안전 escaping을 반영하지 않아 실패했다. escaping을 유지하고 기대값을 수정했다. 이 최초 실패 결과도 보존한다.
- 보완 영향5파일: 88 passed / 1 skipped. provider context 종료 실패 시 초안 게시 금지와 변경된 입력의 보고서 혼합 금지 회귀도 포함한다. 중복된 실행 수를 합산하지 않는다.
- 첫 native 실패 후 v2의 지식 선택·E1 필수 schema 및 서비스/API3파일: 42 passed. 최종 탐지 필드 해석에 관한 프롬프트 한 줄은 추가 lint/compile 및 후속 실제 생성으로 확인한다.
- v2 의미 FAIL 후 v3의 입력 관련성·질문별 E1 범위3파일: 최초41 passed / 5 failed. 승인 지식의 `SID9010001r3가`에서 Unicode word boundary가 한글 조사를 놓쳐 지식 후보가 비워졌고5개 실패로 이어졌다. ASCII ID 경계로 수정 후 해당 engine1파일24 passed, Ruff 통과. 앞서 통과한 서비스/API는 변경하지 않았다.
- v3 실제 실패 뒤 역할 분리 v4의 engine/service/API3파일: 59 passed, Ruff 통과. 실제 모델은 별도 확인하며 소프트웨어 결과로 의미 품질을 대신하지 않는다.
- skipped는 Windows의 symlink 생성 권한이 없는 기존 review-store 검사다. 성공으로 계산하지 않는다.
- 새 Python8파일 Ruff·JS 구문 검사·private launcher3파일 compile을 통과했다. app.py의 기존 lint11건은 전후 같은 code/message이며 전체 저장소 lint 통과를 주장하지 않는다.

출력 파일은 `runtime/ai-investigation-briefing-2026-11-26/`의 JUnit·텍스트와 source/preimage manifest에 보존한다. 기존 FAIL·지식 publication·모델 lock·정식 gate 기록은 수정하지 않는다.

## 실제 모델·화면 결과

첫 native 실행은 완료된 출력을 거절했다. `web-sql-20261126-01`의 실제 출력은319토큰/done-stop, native241.282초였으며 요약 인용에서 E1을 빠뜨려 HTTP503/`COMPLETED_OUTPUT_REJECTED`/`AI_BRIEFING_SELECTED_CASE_REFERENCE_REQUIRED`로 보존했다. R1/R2/R3를 함께 “비슷한 행동”으로 표현한 모호성과 내용이 없는 K2 header 인용도 의미 검토에서 지적했다. 결과 문장을 사후 수정하거나 cache에 성공 초안으로 게시하지 않았다.

첫 실행의 소유 model PID30680 종료·11434 listener0·cache 보존을 확인했다. runtime lifetime receipt의 PASS는 시작/신원/정리 범위이며, 이 실제 출력 FAIL을 덮지 않는다. 모델·버전 변경 없이 v2의 인용 schema·관계 표현·지식 발췌만 보완해 같은 사건을1회 재확인한다. 최종 실제 결과·의미 검토·검토/보고서 화면 결과는 후속 관측으로 기록한다.

v2는 HTTP200/done-stop·400토큰·native251.611초/provider264.048초로 완성됐다. 실제 고정 model weight/executable/manifest/lock의 full-byte SHA와 소유 runtime 신원을 확인했고 선택 사건1·관련3·검토 지식2를 사용했다. 형식·인용 ID·실제 생성·같은 사건 보고서 연결은 PASS지만 **문장의 근거 적합성은 FAIL**이다. 과거 K2에만 전달된 HEAD를 선택 사건의 직접 관측처럼 쓰고, 기존 BENIGN/사례 검토 주체를 생략했으며, 현재 사건의 미확인에 과거 지식만 인용했다. 관련 후보의 주소/행동 구분도 충분히 명료하지 않았다. 실제 두 native 요청과 각 원 출력·실패는 보존하며 Mock·문장 수리·자동 재시도는0이다.

실제 Chromium의 보존 실측→새 웹 사건에서 원 모델 요약·질문·E/R/K 인용을 표시하고 **REJECT**와 사유·별도 수정 요약/조사 질문을 저장했다. `1336ca6d-ede5-43af-952e-169eec087c26`/2026-11-26 22:47:09 KST의 Codex 위임 로컬 자기표시 검토다. 원 모델 문장·input/draft hash·원 사건/경보/판정 BENIGN을 보존하고 같은 보고서의 기각 표시·원 초안·별도 수정 의견을 확인했다. journal 사본과 실제 GET 결과를 보존했다. 이는 인증된 사람의 승인이나 모델 품질 PASS가 아니다. 조치·규칙 배포·지식 승격0이다.

1280/390px에서 문서 폭은 각각1280/390px였다. 관측 console 오류는 favicon.ico404 한 건이며 기능 오류는 관측하지 않았다. 최초 수집 receipt의 두 보고서 literal 비교는 기존 Markdown escaping을 반영하지 못해 실패했고 원 receipt를 남긴 뒤 escaping을 반영해 같은 보존 응답으로 정정했다. 제품 결과나 모델 문장을 수정하지 않았다.

[8876 미리보기](http://127.0.0.1:8876/#investigation)는 보존 실측 자료와 이번 기각 초안을 제공한다. publication 시 preview PID34768·소유 모델 server PID4052의 신뢰된 CLI 수명이 유지 중이다. HTTP는 서버를 시작하지 않으며 생성 버튼만 요청한다. 두 번째 세션의 종료/정리 PASS를 주장하지 않는다. 시작 시 full-pin 사본과 request/decoded-response001은 불변 사본으로 연결하고 변경 가능한 live 로그·journal은 manifest에서 제외했다. journal은 검토 후 별도 사본을 사용했다.

위 v2 publication은 13:52:51 UTC에 CLI를 종료하고 소유 PID4052 종료·listener0·cache 보존을 확인했다. v1/v2의 두 원 출력·REJECT·journal 사본은 유지했다. 이후 v3에서 같은 행동의 관계·지식 선택, 현재 검토 사유/ACK 구분의 E1 보강, 요청 method/URI 미제공 표시, E1 전용 요약과 질문별 E1 필수를 구현했다. 이 문단 작성 시 v3의 같은 사건1회 native 확인이 진행 중이며 아직 의미 PASS가 아니다.

v3는 실제286토큰/done-stop/native135.832초로 완성됐지만 R 비교 근거 누락으로 HTTP503/`AI_BRIEFING_CONTEXT_REFERENCE_REQUIRED`를 반환했다. 의미 검토에서는 Suricata가 benign으로 판정했다는 잘못된 주체 귀속도 FAIL로 확인했다. HEAD 전이는 제거됐지만 그 제한된 개선을 전체 성공으로 사용하지 않는다. 초안은 게시하지 않았으며 소유 모델 서버는 정리됐다. [첫3회 원 출력](../../evidence/EV-AI-004/failed-runs.json)은 사후 수정 없이 보존했다.

v4는 기존 판정·주체·사유를 모델 입력에서 분리하고 trusted UI/보고서 기준으로 남겼다. 모델에는 관측·실제 탐지 라벨·미확인 사항·관련 관측과 검토 지식의 한계 절만 전달한다. native 관측 요약/비교 질문/증거 질문의 역할과 실제 근거 조합을 schema로 나누고 기존 DTO에는 필드만 대응시킨다. 이 문단 작성 시 v4 실제 확인이 진행 중이며 아직 의미 PASS가 아니다.

최종 v4는 HTTP200/done-stop·303토큰/native105.185초/provider118.244초로 완성됐다. 선택 E1·같은 SID의 R1·웹 문서 한계 K1을 사용했고 원 역할별 문장과 DTO 텍스트가 동일했다. 관측 경보 라벨의 요약, 실제 비교 질문·미확인 증거 질문, 제공하지 않은 HTTP 메서드/URI 단정 없음, 기존 판정 주체의 코드 보존을 이 한 사례 범위에서 PASS로 확인했다. 질문의 일반적인 reason과 무시간대 표시는 보완 사항이다. 요약의 “시도 탐지”는 관측한 경보 서명을 뜻하며 실제 공격·SQL 실행의 확인으로 인수하지 않는다.

실제 Chromium에서 생성 호출0·검토 POST1/HTTP200으로 ACCEPT와 별도 수정 의견을 저장했다. 검토 ID `99574e6a-38f8-4aed-ab97-08bd803db883`, 2026-11-26 23:23:32 KST의 Codex 위임 `LOCAL_SELF_REPORTED` 기록이다. 수정 의견은 라벨 의미·UTC/KST 시각·원 PCAP 요청/ACK 비교·서버 처리 로그 확인을 명확히 한다. 원 모델 문장·input/draft hash·원 사건/경보/판정 BENIGN·같은 보고서 보존 검사를 모두 통과했다. 모델이 문장을 재작성하거나 인증된 사람이 승인한 것으로 표시하지 않는다.

publication 시 최종 preview `127.0.0.1:8876`/PID35500와 소유 model PID500의 신뢰된 CLI 수명이 유지 중이다. 첫3개 소유 서버의 종료·listener0·cache 보존은 각 receipt로 확인했고, 최종 실행은 종료 PASS로 표시하지 않는다. `keep_alive=0`을 요청했으며 실제 모델 수동 요청4회·추가 다운로드0·자동 retry0이다. 최종 Chromium의 관측 오류는 favicon.ico404 한 건, 스크린샷의 맨 오른쪽 badge 일부가 요소 경계에서 잘리는 표시 한계가 있다. 원 텍스트와 보고서는 보존됐다.

## Phase Result

Phase: 근거를 인용하는 한국어 AI 조사 브리핑.
Status: PASS

Scope: v4 새 웹1건의 최소 근거·출처 정합성과 생성·검토/보고서 연결만 PASS. 앞선 FAIL·전체 AI/Release 미인수는 유지. IMPLEMENTATION IN PROGRESS.

### Completed

입력 준비·고정 provider 생성·역할별 관측 요약/조사 질문·근거 표시·검토/보고서·화면을 구현했다. 실제 v2 기각과 v4 채택/별도 수정 의견 흐름을 확인했고 앞선3회 실패를 보존했다.

### Runtime Values

승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192·loopback CLI 실행. 실제 수동 요청4/추가 다운로드0/자동 retry0. 첫3개 소유 서버 종료·최종 소유 서버500/preview35500은 위 publication 시점 실행 중이다.

### Tests

최종 영향3파일59PASS, 위 이전 묶음/보완 이력과 native4요청·실제 Chromium 기각/채택/같은 보고서 흐름. 형식 검사와 의미 검토 결과를 분리한다. 기존 SKIP·최초 FAIL을 성공으로 계산하지 않는다.

### Evidence

[EV-AI-004](../../evidence/EV-AI-004/metadata.md), [최종 선택 관측](../../evidence/EV-AI-004/selected-observations-02.json), [최종 원 초안·별도 검토](../../evidence/EV-AI-004/briefing-v4-and-review.json), [최종 화면](../../evidence/EV-AI-004/briefing-accepted.png), [이전 실패](../../evidence/EV-AI-004/failed-runs.json), [artifact manifest](../../evidence/EV-AI-004/artifact-manifest.json). 기존 selected-observations.json·briefing-and-review.json·rejected.png는 v2 이력이다.

### Issues

v1–v3 FAIL과 v2 REJECT는 그대로다. 최종 한 사례에서 앞선 주체/출처 혼동은 확인되지 않았으나 질문 사유의 구체성·시간대 표현·다른 사건의 품질은 미인수다. 전체 AI 품질·상시 모델 운영·전체 Release를 이 기능으로 인수하지 않는다.

### Changes

`analyzer/ai/investigation_briefing.py`, `dashboard/case_briefing.py`, 기존 app/review-store/vanilla UI와 해당 영향 검사를 연결했다. 원문 저장 인수를 기능의 선행 작업으로 추가하지 않았다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경을 보존한다.

### Gate

소프트웨어·v4 실제 한 사건의 최소 근거 정합성·생성/검토/보고서 PASS. 모델 전반 품질/전체 Release BLOCKED. 기존 정식 gate와 이전 FAIL은 그대로다.

### Next Phase

검토된 질문을 조사 체크리스트와 기존 개선 후보에 연결한다. 판정은 코드/검토 기록에 유지하고 질문 사유의 구체성·시각 표시를 제품 관점에서 보완한다. 신규 검증 도구나 원문 저장 인수를 선행 작업으로 추가하지 않는다.
