# EV-INTEL-003 — 세 프로젝트 자산·결과 연결

Evidence ID: EV-INTEL-003.
Requirement: 사용자 승인1–2단계, 공통 자산 연결·결과 어댑터·통합 자산 카드와 기존 AI 브리핑/검토/보고서 연결.
Design: [읽기 전용 projection 계약](../../docs/03-design/INTEGRATED_ASSETS_DESIGN_2026-11-27.md), VMware·고정 IDS/SIEM/모델 유지, 이벤트 저장 schema와 조치 권한 변경 없음.
Implementation Phase: 공통 자산/결과 adapter·카드·기존 조사 흐름 연결.
Test: 구현 묶음 후 영향14개 파일과 실패 범위 재확인, 실제 보존 source3개, 고정 모델1회, 실제 브라우저 화면/출처/보고서 확인.
Scenario: soc-victim, assessment-debian-1ec96d5f, patch-demo-web을 별도 canonical 자산으로 등록. 같은 서비스라고 추정하지 않음.
Timestamp: 실제 source 조회2026-11-26T23:05:10Z–23:05:13Z(2026-11-27 08:05 KST), native 요청23:07:46Z/종료23:10:18Z. 원천 자료의 시각은 각 보존 기록을 유지.
Component: dashboard.integrated_assets/asset_briefing, analyzer.ai.asset_briefing, 기존 FastAPI/vanilla console/CaseBriefingService/CaseAIReviewStore.
Expected: 원천 결과·실측/합성/미확인·생산자 판정·AI 검토·조치 승인 분리, 근거와 같은 자산 보고서 연결, 실제 모델 결과의 근거 정합성.
Actual: 세 source AVAILABLE, SOC4사건·Debian332판정/105관찰·대응1사례/제품 VEX2개. Debian은 NOT_VERIFIED로 기본 실측/모델에서 제외. 새 자산 native1회 HTTP503, 독립 의미 검토 FAIL, 새 자산 초안/검토 기록 없음. 상세 화면/보고서는 모델 없이 유지.
Result: **FAIL — 새 자산 AI의 실제 인수 미충족.** 읽기 전용 source projection·화면/보고서의 확인된 범위는 별도 기록한다. 전체 Release PASS로 확대하지 않음.
PCAP: 기존 SOC 조사 참조만 유지, 새 캡처/트래픽/IDS 실행 없음.
Rule: 새 탐지 규칙·배포·튜닝 없음.
Incident: 보존 사건/취약점/VEX의 원 판정 유지. resolved phase·unaffected verdict·소비된 과거 승인·제품별 fixed/affected는 독립 필드다. 현재 배포·운영 승인·사건 종결로 승격하지 않음.
ATT&CK: 새 매핑 없음.
Git Commit: main / 3db8b8af434e824f664f72f4a31957a8afa9f00d, 이번 stage/commit/push 없음.

[선택 source 관측](selected-source-observations.json), [시험 관측](test-observations.json), [기준선 유지](preserved-baseline.json), [실제 모델 입력](native-input.json), [native 실패](native-attempt.json), [파일 pin](model-file-pins.json), [소유 runtime 종료](native-lifecycle.json), [독립 의미 검토](semantic-review.json), [실행 기록](../../docs/04-deployment/INTEGRATED_ASSETS_EXECUTION_2026-11-27.md)을 연결한다.

[명시적 자산 연결](registered-bindings.json)·[최종 기준선 대조](final-baseline-check.json)·[구현 파일 pin](implementation-file-pins.json)·[브라우저 감사](browser-audit.json)·[상세 관측](browser-audit-detail.json)·[artifact manifest](artifact-manifest.json)을 함께 보존한다.

최초254 PASS/19 FAIL/1 SKIP, source 재확인22/7, 수정 후source31·briefing/기존 경로69·기존 화면 구조1개 PASS를 보존했다. ID별 마지막 관측은275 PASS/1 SKIP이며 한 번의 전체 실행 결과가 아니다. Windows symlink 권한에 따른 SKIP은 PASS가 아니다. 합성 fixture 검사를 실측 source나 모델 인수로 사용하지 않는다.

native HTTP503의 원 기계적 실패와 독립적인 문장 오류를 구분한다. 제어 흐름상 첫 post-request 신원 재확인에서 중단됐지만 정확한 exception/원인은 NOT_VERIFIED다. 별도 offline 재생은 응답의 형식과 실제 참조를 받아들이며, 문장 수리·재추론·신원 확인이 아니다. 의미 검토는 한 VEX 문서의 두 제품을 두 문서로 혼동한 점, 제공되지 않은 비교 기준, native state 관측을 누락한 설명 때문에 FAIL이다. 예외 처리 중 후속 재확인 성공으로 최초 실패를 소급 취소하지 않았다. 모델 요청1회·재시도/다운로드/producer 쓰기/스캔/패치/조치 승인0이며 소유 model 서버 종료·listener 없음·cache 보존을 확인했다.

현재 미리보기는127.0.0.1:8877 source-only 세션이다. 새 자산 AI의 실제 채택/기각·보고서 인수는 BLOCKED이며 합성 fixture의 동작 확인과 구분한다. 기존 사건의 보존 AI v4/검토 이력은 별도 사본에서 복원하고 원 journal/이전 FAIL/정식 gate를 변경하지 않았다.

## 화면·보고서의 확인 범위

[자산 목록](assets-desktop.png)·[패치 카드](patch-card.png)·[미확인 자료 모바일](unverified-mobile.png)·[승인 구분 모바일](approval-separation-mobile.png)·[기존 사건 AI 이력](preserved-case-history.png)을 실제 전용 브라우저에서 캡처했다. measured는 SOC4/대응1·VEX2와 미확인332판정의 제외를 표시한다. unverified/all에서332판정을 구분하고 synthetic에서는 실측 결과를 섞지 않는다.1280px/390px의 해당 화면은 가로 넘침·badge 넘침이 없었다.

[보고서 비교](browser-report-comparison.json)에서 [실제 다운로드](patch-source-report.md)·UI 문자열·같은 자산 API의 SHA는 `62e5a92678afe1e020abe417efc3a6705021dc65870156cb8cb5bc402df1ee58`로 일치한다. 새 자산 초안/검토·조치·승인 요청은 없다. 기존 SOC 사건 링크로 조사 화면을 열어 원 BENIGN/native v4·기존 채택/수정 의견을 읽었다. [첫 단순 비교](browser-preserved-case-first.json)의 false는 보존하고 [Markdown escaping 후 일치](browser-preserved-case-followup.json)를 별도로 기록했다. 기존 검토 form은 사용하지 않았다.

이 **자료 화면·원 결과 보고서·기존 사건 이동 범위만 PASS**다. 새 자산 모델/검토 인수 FAIL/BLOCKED와 전체 gate는 유지한다. 브라우저 관측은 행동 기록과 제한된 page-context network 기록이며 전체 서버의 전역 요청 감사를 대신하지 않는다.
