# 인증 V2의 실제 생성·로컬 검토·질문·보고서

2026-11-29 KST. [V2 계약](../03-design/AUTH_BRIEFING_GROUNDING_2026-11-29.md)을 승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/8192로1회 실행했다. [EV-INTEL-026](../../evidence/EV-INTEL-026/metadata.md)은 이 단일 출력의 의미와 실제 사용 흐름만 인수한다. [이전3회 FAIL](AUTH_H1_BRIEFING_EXECUTION_2026-11-29.md)·두 기각·저장 전 차단은 그대로다.

## 실제 출력과 검토

별도8879 CLI에 기존 journal 사본과 보호된 AI cache를 연결하고 native 예산1로 시작했다. 기본8878은 모델 비활성을 유지했다. 현재 입력 SHA는 `50ce2619dd5e7285072ad72dacd005229ac0339720887bcb35715c20dd61a370`이며 원천 O1/A1·과거 R1–R3·수집시점 H1을 구분한다. 다운로드·자동 재시도·추가 모델 요청은0이다.

실제 응답은 prompt3655/output364토큰, native240.5620041초/provider241081.659ms였다. done_reason=stop이다. 이 지연은 빠른 실시간 triage 성능의 인수가 아니다.

- 요약은 Wazuh5760/5의 실패 **분류 주체**·Manager `2026-11-28T16:03:54.684000Z` 정밀도·src10.77.20.20·발생 시각/목적 IP/탐지 서명 미제공을 유지했다.
- 첫 질문은 A1과 O1의 **Agent 등록 주소10.77.30.20 후보 연결**만 묻는다. 요청자 src와 같은 자산이라고 전이하지 않았다.
- 추가 질문은 O1/H1의 수집 시점/사건 시점 자료를 읽기 기록으로 구분하도록 묻고, H1을 현재/사건 시점 신원 증명으로 사용하지 않았다.
- 요약과 첫 질문은 서버가 만든 선택지에서 모델이 고른 결과다. 화면/보고서에 SOURCE_DERIVED_SELECTION/SOURCE_ROLE_SELECTION을 표시한다. 추가 질문만 모델이 작성했다. 이를 모델의 자율 사실판단 능력으로 확대하지 않는다.

원 native와 저장 초안 `5b382fd6a2421c744751d53501adf425841f79fd5b3ffe80af219971bcefd7a1`을 직접 대조하고 독립 읽기 검토에서도 이 단일 출력은 채택 가능하다는 한정 결론을 받았다. 추가 질문이 일반적이어서 구체적 조사 자료 선정 능력까지 입증하지는 않았다. 이 한계를 별도 수정 의견에 남기고 실제 UI에서 **Codex 로컬 검토 · 자체 기재**로 ACCEPT를 저장했다. review ID는 `b3e7d2e5-a964-443f-b6f7-d4c5127f5272`다. 인증된 사람/원천/운영 승인이 아니다.

## 모델 종료 뒤 실제 사용

preview에서17864B/SHA `d459410237adc18f25097298e5d11baac1c4a4ddcfc314c9866cee3a1728dbef` 보고서를 실제 내려받아 API bytes와 대조했다. 이후 소유 CLI를 종료했고 runtime receipt는 native1회·cache 보존·listener_after=[]를 확인했다. CLI와 소유 서버 cleanup exit1을 관측했으므로 exit0의 범용 정상 종료를 주장하지 않는다. 실제8879/11434 listener와 Ollama process는 없어졌으며8878만 남았다. lifetime PASS와 출력 의미 PASS는 별개다.

기본8878에서 모델 없이 같은 ACCEPT/초안을 읽고 질문2개를 열었다. 원천·자산 신원과 사건/수집 시점의 연속 근거가 부족해 각각 UNKNOWN/답변 인용[]로 기록했다. 이는 새 실측 증거를 만든 것이 아니다. auth 업무는 WAITING 개정2→3, 실제 journal은16→17records이며 원16개가 정확한 prefix다. 원천 context·수동 next_action·NOT_VERIFIED·UNRESOLVED·조치/승인0은 같다.

모델 없는 최종19590B/SHA `d4a46d57d23b2abba0de725705acda109bc8cea0610f425894d93696cb98fadb` 보고서도 실제 다운로드/API가 같다. 원11290B·preview 보고서와 이전 실패 사본은 private에 보존했다. 개정 이력/AI 부록이 달라져 과거 전체 보고서 prefix를 주장하지 않는다. 기존 B/C17504B·웹8105B는 그대로다.

원 두 기각 draft는 같은 bytes이고 review 기록의 이전2개가 정확한 prefix로 보존돼3개가 됐다. 이전 FAILED/sequence3 head의 사본을 보존한 뒤 새 sequence4 draft를 저장했다. 전체 모델 정확도·새 인증/PCAP/Indexer 전송·현재 자산 영향·침해·성능 SLA·Release는 인수하지 않았다. approved pins·기존 FAIL·정식10 PASS/4 BLOCKED는 같다.

사본·원 native/요청·입력·cache/검토·보고서·cleanup은 접근 제한된 `runtime/auth-v2-native-2026-11-29/`에 있다. 원복은 모델 옵션/선택 연결을 해제하고 새 기록·기존 FAIL을 보존한다. 원문을 고쳐 성공으로 만들거나 head를 과거 FAILED로 덮어쓰지 않는다.

## Phase Result

Phase: auth V2 단일 실제 출력→로컬 검토→모델 없는 질문/보고서  
Status: PASS — 이 단일 의미·UI/저장/다운로드 범위만.

Completed: native1회·의미 대조·로컬 ACCEPT/별도 의견·모델 종료·UNKNOWN2 저장·동일 보고서.  
Runtime Values: 승인7B Q4_K_M/0.33.3/8192 유지, prompt3655/output364/native240.562초, 모델 요청1/추가 다운로드·재시도0.  
Tests: 실제 native/UI/API/cache/journal/report 대조. V2의 기존188개 회귀를 이번 새 검사 수로 합산하지 않는다.  
Evidence: EV-INTEL-026, 원 EV-INTEL-023, 위 private 사본/영수증.  
Issues: 추가 질문 구체성·실시간 지연·범용 모델 품질·원천/침해/Release 미인수.  
Changes: 새 생성/로컬 검토/질문 기록만; AI 코드·모델·VMware/고정 버전 변경0.  
Git: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.  
Gate: 정식10 PASS/4 BLOCKED 유지. IMPLEMENTATION IN PROGRESS.  
Next Phase: 미확인 자산 영향의 기존 조사 연결과 재현 가능한 목적별 소스 전달을 마감한다.
