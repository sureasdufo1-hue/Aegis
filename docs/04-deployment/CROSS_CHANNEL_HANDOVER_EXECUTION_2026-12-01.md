# 교대 요약의 관측 채널과 타임라인 연결

Status: **PASS — 아래 저장 업무 조회·채널/합성 필터·명시 보존 비교·실제 보고서·영향 검사 범위**. 현재 원천 수집·자동 상관·침해·전체 Core/E2E·릴리스는 미인수다.

## 구현

기존 교대 요약은 context.source_origin=NOT_VERIFIED인 합성 Canary 입력을 기본 목록에 포함했다. 보존 observation.synthetic_marker_present=true를 함께 확인하도록 수정했다. 합성 선언 업무는 기본 제외하고 명시 포함 때만 원천 NOT_VERIFIED와 별도 ‘합성 입력 선언’을 표시한다. model_executed=false나 unknown 표식만으로 합성/실측을 추정하지 않는다.

기존 handover에 채널별 미종결 건수와 반환 목록의 로컬 필터를 추가했다. SSH 인증·웹 서비스·AI Canary/Gateway·ELK 수신 사본·보존 사건·자산 조사·기타 관측이다. 명시 scope·Canary 고정 분류/해시로만 구분하며 제목이나 IP로 추정하지 않는다. 전체 채널 수와 최대50개 반환 범위의 표시 수를 구분한다. 보고서는 받은 스냅샷 전체이며 UI 필터로 몰래 축소하지 않는다. [표시 계약](../03-design/CROSS_CHANNEL_HANDOVER_2026-12-01.md).

기존 timeline/저장 schema·AI 모델/입력·VMware·고정 버전·망·서비스·규칙을 바꾸지 않았다. 새 검증 도구·인프라·모델 호출을 추가하지 않았다. 소유 model-off/ELK-off 콘솔만 stop-file로 정상 종료 후 표준 실행기로 같은 journal을 열었다.

## 실제 확인

구현 묶음 후 합성 영향 시험 **70 PASS / 0 FAIL / 0 SKIP / 1 deprecation warning**, Ruff·Node 구문 통과. strict 합성 표식 제외·미확인 유지·명시 scope·가짜 제목/잘못된 metadata의 OTHER 처리·상관 revision/권한/보고서 계약 등을 확인했다. 첫70개 결과와 최종70개를 합산하지 않는다.

실제 API/화면 기본 조회는 저장 업무22·미종결19·종결3·합성 제외1이었다. 미종결 채널은 인증6·웹3·Canary2·ELK3·보존 사건0·자산1·기타4다. 이는 보존 조사 업무 수이며 현재 경보 수가 아니다. 실제 버튼으로 인증6/웹3/Canary2의 표시를 확인했다. 합성 포함 시 총23·미종결20·Canary3이 됐고 추가된1건은 ‘합성 입력 선언’이었다. 체크 해제 후 명시 재조회해 기본 제외로 복귀했다. 범위 변경 때 기존 스냅샷/다운로드가 무효화되는 것도 확인했다.

실제 교대 Markdown 내려받기의 SHA는 화면의 `f6213bf0c6863ee50a50faea28bf53fc75ee684e331cacffbe6e56110bab5ad6`과 일치했다. 조회 시각을 포함하므로 다른 API 조회의 report hash와 동일하다고 주장하지 않는다. snapshot hash와 report hash도 별도다.

기존 인증 업무 `0f4a0574-d2e1-4e45-aefd-a2b9cdf0e93b` 개정2를 기준으로 웹 업무74bc4818…/개정2, Canary4530f2e9…/개정2, ELK75fce098…/개정2를 기존 timeline endpoint로 명시 선택했다. 판정 대상은 관측 간 관계이며 결론 UNRESOLVED·LOCAL_SELF_REPORTED다. 서로 다른 시각과 출처이므로 같은 공격·실제 비밀 유출·서비스 침해·이번 ELK 전달로 추정하지 않는 메모를 각각 보존했다.

저장은 HTTP200으로 개정3을 만들었다. 호출 후 진단 출력이 timeline 응답 구조를 기대해 KeyError가 났지만 POST를 재시도하지 않았다. 실제 응답은 work/history envelope였으며 보존 응답·후속 GET에서 개정3/선택3/UNRESOLVED를 확인했다. 현재 원천 재확인은 불가해 RETAINED_WITH_CHANGES로 표시됐다. 이는 저장 실패나 현재 원천 PASS가 아니다.

실제 교대 카드→같은 업무 개정3→타임라인에서 웹·Canary·ELK·인증의 Manager 기록 시각/미확인·원 판정·별도 분석가 결론을 확인했다. 실제 내려받은 업무 보고서는 **16825 bytes**, SHA `3bdd4204cbc821e8dcfe6497d2b663d8ed84465a90e1bdb12b674a30aa767cc2`다. 이전 개정2 보고서는 별도 사본으로 유지했다. 기존65 journal records가 그대로이고 이번 timeline 개정1개만 추가돼66이다. 모델 생성·운영 조치·승인0.

## 남은 범위

이번에 새 트래픽·SSH·ELK 기동·원천 수집·모델 생성을 실행하지 않았다. 저장 당시 실제 관측 근거가 있다는 사실과 현재 reader/원천 연결·같은 사건 귀속·침해는 별개다. 교대 요약은 명시 조회 스냅샷이며 실시간 자동 관제 전체를 대체하지 않는다. 기존 FAIL·gate SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`, 제한 PASS10/BLOCKED4를 유지한다.

후속은 실측 사례의 분석·분류와 미완료 탐지 개선 항목을 정리해 기존 ANALYSIS/TUNE/E2E의 명시 수용 조건을 닫는 작업이다. 새 대시보드·검증 도구 수를 늘리는 것으로 완료를 대체하지 않는다. Track A 허니팟/Gingerbread는 기존 v3.0 계획을 유지한다.

Evidence: [EV-INTEL-039](../../evidence/EV-INTEL-039/metadata.md). Git: main / 기반d4868d0 / 추가 커밋 이력 참조. IMPLEMENTATION IN PROGRESS.
