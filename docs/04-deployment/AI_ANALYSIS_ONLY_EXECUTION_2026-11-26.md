# 기존 AI 분석 경로의 기본값·자동 조치 연결 제거

Date: 2026-11-26 KST. 사용자 요청에 따른 [전달 계획](SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26.md) 묶음B의 코드 경계 구현 결과다. **IMPLEMENTATION IN PROGRESS**.

## Phase Result

Phase: 기존 AI 분석·provider·evidence·RAG·API의 분석 전용 경계.
Status: PASS

인수 범위는 로컬 소프트웨어와 Compose 소스 구성 검사다. 실제 모델·운영 지식 등록·native 탐지/SIEM·전체 E2E 인수가 아니다.

### Completed

- 기본 provider를 미설정으로 바꿨다. `.env.example`·기존 Compose 기본값도 `disabled`다. 명시적 Mock은 합성 fixture에만 허용하며 실제/출처 미확인 사건에는 거부한다. 모델 미설정·선택 오류·호출 실패 시 Mock으로 대체하지 않는다.
- AI 응답의 기본 COMPLETED/HIGH·단일 피해 호스트·유출 위험 없음·인용 신뢰도1을 제거했다. 응답은 기본 PENDING, 누락된 요약/위험·영향·기법·confidence 등은 null이다. 생성 시각은 응답 객체 생성 시각이며 원천 발생 시각으로 사용하지 않는다.
- 임시 `EV-INC-*`·가짜 flow ID·추정 포트/셸 성공·기법/인용 문자열의 보정을 제거했다. 직접 제공된 경보 ID 또는 실제 reader 원문 SHA 참조를 사용하고, 원천에 없는 EVE protocol/category/severity/signature와 Snort의 메시지 기반 추정 심각도는 AI 관측으로 전달하지 않는다. 원문이 있으면 bytes/record 결속을 검사한다.
- orchestrator는 조사 도구·Threat Intel·approval repository·방화벽 preview·executor를 자동 호출하지 않는다. 분석 권고문을 BLOCK_IP/ISOLATE/TUNE 승인 요청으로 변환하던 루프를 제거했다. 호환 반환은 `(analysis, [])`, 응답의 recommended_actions도 빈 배열이다. 별도의 기존 수동 승인 기능은 유지하며 승인 직후 실행의 기본값은 false로 바꿨다.
- 입력은 허용 필드와 비신뢰 JSON 자료로 한정했다. 원문 payload·URI·private 경로·임의 raw_data를 자동 전달하지 않으며, 알려진 secret/자격증명/절대 경로 패턴은 고정 문구로 감춘다. 출력도 같은 경계를 적용한다. 이 작은 패턴 처리는 완전한 DLP나 prompt injection 방어 보장이 아니다.
- 기존 카드의 facts·근거 ID·미확인·기존 검토 판정을 내부 분석 호출에 연결할 수 있게 했다. 기존 resolver에서 재검증한 카드를 받는 호출자 계약이며 공개 admission API는 추가하지 않았다. 사건 ID·근거·기법 근거·지식의 ID/hash/version/path가 다르면 초안을 거부한다. 참조의 존재 검사는 문장의 의미적 사실성을 증명하지 않으며 모든 결과는 NOT_REVIEWED 초안이다.
- Ollama는 명시적 모델, 기존 loopback endpoint, 제한된 응답·엄격 JSON을 요구한다. redirect/proxy·잘못된 사건 ID 덮어쓰기·문자열 기법의 Initial Access/HIGH 보정·가짜 지식 인용을 제거했다. HTTP 성공은 실제 weight/runtime 신원 검증과 구분한다.
- RAG는 폴더의 모든 Markdown 자동 로딩을 중단했다. 기존 keyword 검색을 유지하면서 명시된 검토/hash/version/time/access 조건과 매 조회 원문 bytes를 확인한다. 기본 승인 문서는0개다. 검색 점수는 confidence가 아니다. 검토 metadata는 검토자를 인증하는 기능이 아니며 trusted caller의 별도 검토 결정을 전제로 한다.
- API 사건 선택을 정확한 incident ID로 제한했다. provider/원천 변경 시 옛 분석 캐시를 폐기하고, 호출 도중 변경돼도 이전 결과를 새 입력에 결속하지 않는다. health의 설정 상태와 실제 준비/추론 상태를 나누며 현재 런타임은 NOT VERIFIED다. 기존 real-LLM 검증 스크립트의 자동 승인 기대·E2E 완료 선언도 bounded BLOCKED/exit2로 바꿨다.

### Runtime Values

실제 실행은 Windows 호스트 Python의 소프트웨어 검사·임시 fixture 파일·가짜 모델 HTTP·기존 Compose config뿐이다. 실제 VM·IDS·Wazuh·모델 요청과 운영 승인 저장소 변경은0이다. 수동 승인 회귀는 별도 임시 저장소와 DRY_RUN에 격리했다.

첫 묶음의 정상 지식 거부 원인은 Windows의 named-stat와 FD-stat 간 ctime 차이였다. 동일47B fixture에서 named ctime `1795660397557260200`, FD ctime `1795660397558274900`을 관측했다. 각 API 전후 전체 필드는 같았고 공통5필드/전체 SHA도 같았다. Windows 교차 ctime 비교만 제외하고 각 API 전후 ctime·공통 identity·원문 길이와 SHA 검사는 유지했다. POSIX 교차 비교는 유지한다.

### Tests

구현을 묶은 뒤 관련19파일/384개 회귀를 실행했다. 첫 결과는376 PASS/8 FAIL(12.39초)이며 실패는 RAG의 정상 문서 거부 경로였다. 수정 뒤 영향받은7파일/146개가 모두 PASS(3.97초)였다. 두 실행의 중복을 합산하지 않으며 첫 실패 원문을 보존한다. 마지막 import 수정은 공백 정렬뿐이다. 두 실행에 기존 Starlette/httpx deprecation 경고1개가 있었고 패키지를 바꾸지 않았다.

새 관련 소스·시험·legacy script의 Ruff 진단을 해소했다. app.py 기존11개는 preimage와 동일하고, static profile 시험의 기존2개 진단은 전체 lint 성공으로 바꾸지 않는다. `docker compose -f docker-compose.yml config --quiet` exit0. legacy script 직접 호출은 예상 BLOCKED/exit2, 모델/네트워크/승인/조치 없음이다.

### Evidence

[EV-REPO-029](../../evidence/EV-REPO-029/metadata.md), [선택 결과](../../evidence/EV-REPO-029/selected-observations.json), [manifest](../../evidence/EV-REPO-029/artifact-manifest.json). private 원문·수정 전 소스·JUnit·stat 관측·최종 source snapshot은 `runtime/ai-analysis-boundary-2026-11-26/`에 보존한다. 소프트웨어 fixture를 native 실측 AI·탐지 증거로 승격하지 않는다.

### Issues

실제 승인 지식2문서의 검토·등록, 모델/runtime 권위와 실제 추론, 분석가의 의미적 지지·채택/기각 검토는 NOT VERIFIED다. VERSION-DRIFT-005의 모델 충돌, native Wazuh GUI·원문 저장/ADR018, 서비스 전환과 전체 SIEM/TUNE/E2E/Release BLOCKED를 유지한다. 실제 모델 응답이 JSON/ref 검사를 통과해도 침해·공식 ATT&CK·안전성이 증명되는 것은 아니다.

### Changes

기존 AI/앱·Compose의 provider 기본값과 관련 시험·문서를 수정했다. 새 검증 runner·VM·DB·vector store·모델 설치/pull·자동 차단은 추가하지 않았다. VMware 4VM/3zone·패시브 Sensor·고정 IDS/SIEM/ATT&CK 버전과 기존 runtime gate 원장은 유지한다.

### Git

Branch: main. 이번 stage/commit/push 없음. 기존 SHA `3db8b8af434e824f664f72f4a31957a8afa9f00d`와 기존 dirty 변경·과거 증거를 보존한다.

### Gate

Gate: 위 분석 전용 코드 경계·로컬 소프트웨어/구성.
Result: PASS

정식 원장9개 최소 PASS/5개 BLOCKED 및 전체 Release BLOCKED는 변경하지 않는다.

### Next Phase

구현한 경로에 넣을 지식2문서의 실제 검토·고정 SHA/version/access/유효기간을 정리한다. 모델 선택 권위가 정리된 뒤 승인된 단일 모델로 두 보존 사건의 초안을 생성·대조한다. 이번 코드 검사만으로 실제 모델이나 운영 지식의 승인·준비 완료를 선언하지 않는다.
