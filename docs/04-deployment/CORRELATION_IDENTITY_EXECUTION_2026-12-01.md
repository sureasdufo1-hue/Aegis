# 상관 계산과 정확한 사건 선택 수정

Status: **PASS — 합성 계산/HTTP 경계·기존 보존 자료의 실제 loopback 조회·표준 콘솔 반영 범위**. 실제 새 공격·탐지 튜닝·모델 생성·전체 Core/E2E·릴리스는 미인수다.

## 원인과 구현

전체 분석·튜닝·E2E 조건을 현재 소스와 대조하던 중 다음 오류를 확인했다.

- 직접 engine/batch 호출은 같은 IP의 서로 다른 선언 출처를 단계 후보로 합칠 수 있었다. 기존 caller의 분리에 더해 엔진 자체에서도 출처·입력 표현형별 창을 분리하고 배치도 provenance별로 묶었다. 다중 대상 후보·15분/24시간 정책은 유지했다.
- INFO/LOW actionable 두 단계의 최고 심각도를 core가 MEDIUM으로, all-INFO batch를 LOW로 만들었다. 제공된 값의 순위를 그대로 사용하며 metadata의 미제공은 null로 유지했다.
- 배치는 하한만 확인해 명시 reference_time 이후 이벤트가 후보에 들어갔다. 상한을 포함해 미래를 제외했다.
- 사건 상세·legacy 한국어 해석이 IP 접두어로 다른 사건을 선택했다. 정확하고 유일한 ID만 선택하고 모호한 ID409를 처리한다. legacy AI도 생성 전/후·캐시 조회에 유일성을 확인한다. HTTP 쓰기 경계는 유지했다.

같은 IP·시각의 출처별 ID 충돌을 막기 위해 새로 계산하는 INC/CMP ID에 provenance를 넣었다. 과거 저장 ID/보고서/journal은 다시 쓰거나 접두어 alias로 연결하지 않는다. 이번 ID는 legacy 계산 결과 식별자이며 승인 UUID trace ID를 바꾼 것이 아니다. [상세 계약](../03-design/CORRELATION_IDENTITY_AND_PROVENANCE_2026-12-01.md).

작업 트리에 있던 batch의 중립 volume 제외·actionable 기준 dwell/우선순위/기법/플레이북·UNRESOLVED 문구 보완도 현재 소스와 시험을 읽고 관련 변경으로 함께 전달했다. 무관한 app.py 변경과 기존 test_dashboard_ai_api.py 수정은 stage하지 않았다. app의 소유5개 함수 AST가 시험한 작업 트리와 정확히 같음을 확인했다.

## 구현 묶음 후 확인

기반 `a323402`의 원 engine/batch 소스와 같은 합성 입력을 메모리에서 대조했다. 이는 native 로그·실제 공격 입력이 아니다.

| 항목 | 수정 전 합성 결과 | 수정 후 같은 입력 |
|---|---|---|
| all-INFO 두 단계의 core 심각도 | MEDIUM | INFO |
| all-INFO batch 심각도 | LOW | INFO |
| 합성 scan + UNKNOWN web의 직접 core 후보 | 발생 | 없음 |
| 위 혼합 출처 batch | 1개 | 0개 |
| reference_time 이후 web로 만든 batch | 1개 | 0개 |

같은 선언 출처의 유효 양성·서로 다른 출처의 독립 양성·출처별 다른 ID·900/901초·역순 도착·중립 volume·원 사건/AI 경계와 보고서 회귀를 확인했다. 첫234개 묶음의 timestamp-only ID suffix를 기대한1개 실패 XML은 보존했다. 새 ID는 provenance를 timestamp 앞에 두어 epoch 끝점 의미를 유지했고 consumer의 전체 ID 기대를 명시했다. 영향 묶음 최종 **236 PASS / 0 FAIL / 0 SKIP / 1 deprecation warning**이다. 중간234개와 합산하지 않는다.

변경 batch/시험 lint는 통과했다. app9개·core1개 기존 lint 진단은 stage 전후 code/message multiset이 같고 신규0이다. lint 전체0개로 보고하지 않는다. 다른 app/test 파일의 기존 변경을 이번 작업으로 고쳐졌다고 주장하지 않는다.

## 표준 반영과 실제 읽기

소유 콘솔의 live handle을 확인한 뒤 해당 stop-file로 정상 종료하고, 같은 private 설정/journal·8878 loopback·model-off/ELK-off로 표준 실행했다. 새 VM/트래픽·SSH·ELK·모델·규칙·방화벽 변경은0이다.

실제 bootstrap200·ELK/model 비활성, legacy 사건 목록200/86개를 읽었다. 이86개는 **UNKNOWN 선언의2026-09-30~10-05 보존 자료**이며 현재 공격86건이나 실측 승인86건이 아니다. 첫 보존 ID `INC-10.77.20.50-unknown-1790738766`의 정확 조회200·같은 ID에 `-UNREGISTERED`를 붙인 조회404/INCIDENT_NOT_FOUND를 확인했다. 생성 실패/모호한 ID·해석·AI 캐시의 양성/음성 경계는 별도 합성 ASGI/직접 handler 시험이며 실제 모델 호출은0이다.

교대 요약200·미종결19·합성 제외1을 유지했고 기존66개 journal 전체 bytes/SHA `d1bb65ec45a068d30fd640abd1d6f3b7f97e7a6dd934f64dcd883600e8944916`가 동일했다. source hash·보존 응답·시험/XML은 EV-CORR-001에 연결했다. 원문·업무·자격 정보는 Git에 넣지 않는다.

## 남은 수용 조건

기존 실제 auth/웹/Canary/ELK 성공은 각 범위로 유지한다. 이번 계산·조회 수정은 같은-run 트래픽→EVE/색인→인시던트→실제 AI/UI·15초/P95·무손실·서명된 운영 조치/TTL/원복을 대신하지 않는다. 기존 정식 게이트10 PASS/4 BLOCKED·이전 FAIL·모델/VMware/고정 버전을 유지한다. 다음 구현/실행은 이미 남은 전체 시나리오의 실제 연결을 대상으로 하며 새 검증 프레임워크나 대표 사례로 분모를 축소하지 않는다.

Evidence: [EV-CORR-001](../../evidence/EV-CORR-001/metadata.md). Git: main / 기반a323402 / 추가 커밋 이력 참조. IMPLEMENTATION IN PROGRESS.
