# CVE-2014-0160 원천 대조와 영향 검토

사용자의 다음 단계 지시에 따라 기존 KEV 연결에 보충 원천 대조를 추가한다. 승인된 VMware·모델/버전·기존 자산 식별/출처·판정/검토/조치 승인·이벤트 계약은 유지한다. 새로운 스캔·취약점 재현·패치·모델 실행은 수행하지 않는다.

## 원천 읽기

신뢰된 기존 등록의 assessment source pin을 다시 확인하고 메모리 SQLite에서 읽기 전용으로 대조한다. 동일 자산·회차·finding의 최신 원 판정, JSON 위치의 정확한 바이너리 이름/아키텍처와 일치하는 관측, 결속된 배포판/source package/CVE의 advisory entry를 사용한다. 원 DB·생산자 코드·WAL·원천 경로를 HTTP 입력으로 받지 않으며 원 생산자의 코드를 import하거나 저장소를 쓰지 않는다.

보충 extractor와 `registry.impact_evidence()`는 기존 `read/detail/overview`의 결과나 원 `context_sha256`에 필드를 추가하지 않는다. 상세에 선택된 finding·origin·source asset·원천 SHA와 다시 대조하고, 읽기 실패·불완전한 결속을 부분 성공으로 보정하지 않는다. 많은 관측/행·메모리/SQL 작업은 기존 원천 한도와 좁은 상한을 적용한다.

| 원천 값 | 표시 의미 |
|---|---|
| binary/source package와 전체 버전·배포판·아키텍처 | 보존 inventory에 기록된 패키지 식별. 현재 로드된 라이브러리의 증거는 아님 |
| observed_at_raw / observed_at_utc | 원천 DB가 제공한 관측 시각의 원문/UTC. 자체 실측 시각 인증은 아님 |
| import/run/producer decided/advisory as-of | 별도 반입·회차·판정·권고 기준 시각. 관측 시각을 대신하지 않음 |
| producer decision/reason/rule/comparator | 원 생산자가 남긴 판정. 새 승인이나 이 프로젝트의 현재 영향 판정으로 확대하지 않음 |

누락된 패키지/버전/관측은 null로 남긴다. 관측이 없으면 import/run 시각을 채워 넣지 않는다. 배포판 vendor 문자열 Debian을 자료의 실측 provenance로 해석하지 않는다. 미확인·합성 source를 실측으로 승격하지 않는다.

## 공개 기준과 영향의 경계

[공식 참고 메타데이터](../../data/intelligence/heartbleed-reference/source-manifest.json)는 OpenSSL 권고와 Debian tracker의 URL·취득 시각·원문 SHA·버전 토큰을 기록한다. 원문2개는 private runtime에 보존한다. 확인되지 않은 라이선스·tracker 발행 시각은 각각 NOT_DETERMINED/null이다.

OpenSSL 권고의 1.0.1 계열/1.0.2-beta 범위와 보존된 OpenSSL3 계열의 차이는 기록 버전에 관한 공개 범위 대조로만 표시한다. Debian full revision을 임의 upstream 비교기로 재판정하지 않고, 기존 source package·배포판·고정 advisory와 생산자 비교 결과를 그대로 보존한다. 임의 패치 완료·악용/침해·네트워크 노출을 생성하지 않는다.

이번 입력에는 현재 실행 중인 제품/라이브러리와 원 관측의 연결 근거가 없다. 따라서 현재 자산 영향은 NOT_VERIFIED, 침해 판정은 NOT_EVALUATED다. 원 자료가 package_patch_confirmed여도 보존된 수정 기준 충족 기록으로만 표시한다. 원 판정이 없거나 핵심 관측이 누락되면 확인된 원천 필드와 부족한 근거를 나열한다.

## 카드·AI·보고서

`external_intelligence.impact_review`는 자산 ID·원 context SHA·KEV reference SHA·보충 원천·공식 기준을 별도 `impact_sha256`에 결속한다. 해당 CVE의 선택 assessment finding이 없는 자산/실측 필터에는 이 검토를 붙이지 않는다. 조회 실패는 UNAVAILABLE이며 자산 영향은 계속 NOT_VERIFIED다. 원 자료·KEV·기존 AI 초안은 독립적으로 읽을 수 있다.

통합 카드의 KEV 목록 앞에 package/version/time·원 생산자 판정·현재 영향 미확인·부족한 근거를 표시한다. AI 브리핑에는 `impact_annotation`을 별도로 덧붙이며 애플리케이션 작성/모델 입력·출력 밖/기존 AI 검토 범위 밖임을 명시한다. 미확인 출처에서도 읽기 전용 주석은 제공하되 기존 모델 생성·검토 저장 제한은 유지한다.

보고서는 이전 KEV 포함 보고서를 정확한 prefix로 보존하고 원천 대조 부록을 추가한다. 카드·브리핑·보고서의 동일 impact SHA를 확인하며 원 native v9 입력·초안/검토 해시는 유지한다. HTML은 기존 안전한 DOM을 사용하고 잘못된 보충 검토만 비활성화한다.

## 복구와 확인

private `runtime/heartbleed-impact-2026-11-27/`에 변경 전 코드/문서8개 사본·기준14개 pin·상태4개 사본을 보존한다. 원복은 이번 보충 코드/호출만 되돌리고 같은 원천 등록·업무/후보 저장소를 사용한다. 기존 dirty tree·이전 FAIL·봉인 증거를 덮어쓰지 않는다.

구현 묶음 뒤 좁은 영향 시험, 실제 등록 source 대조, 카드/브리핑과 보고서의 원 기록 보존을 확인한다. 해당 읽기/표시의 성공과 자산 영향의 미확인을 구분한다. [실행 기록](../04-deployment/HEARTBLEED_SOURCE_IMPACT_EXECUTION_2026-11-27.md).
