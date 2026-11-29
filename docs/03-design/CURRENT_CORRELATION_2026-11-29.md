# 현재 reader 관측의 900초 상관 후보

2026-11-29. [현재 관측 접수 계약](CURRENT_OBSERVATION_INTAKE_2026-11-28.md)과 기존 CorrelationEngine을 연결한다. VMware·패시브 Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·모델/버전 기준은 유지한다. 신규 수집기·저장소·자동 조치·이벤트 스키마 변경은 없다.

## 입력과 생명주기

기존 LiveConsoleAdapter의 완결된 제한 reader 응답만 사용한다. `dashboard/current_correlation.py`는 기존 public `received.rows`와 동일한 validated metadata를 대조하는 순수 projection이며 자체 네트워크·파일·모델 호출을 하지 않는다. HTTP에서 원천 사실·경로·규칙·명령·reader scope를 입력받지 않는다.

reader는 이번 응답의 내부 metadata를 최대100건으로 제한해 보관한다. 수신 ID와 source context SHA는 기존 계약 그대로다. 조회마다 후보를 새로 계산하며 과거 성공 후보를 다음 조회에 누적하지 않는다. reader 변경·실패·검토기한 만료·freshness 경과 시 현재 후보를 비운다. 조회 중 기한을 넘긴 경우도 같은 API 응답부터 기존 rows와 후보를 함께 제거한다. 기존 보존 사례·등록 업무·검토·보고서는 유지한다.

## 창·출처·기여 관측

원천 `data.timestamp`만 상관 시각으로 사용하고 Manager 시각·수신 시각으로 보충하지 않는다. 시각 누락/형식 오류/미래 시각, 주소·SID 미제공, 유효하지 않은 입력은 고정 코드로 제외한다. signature·protocol·rev·severity가 없다는 이유만으로 관측을 버리거나 값을 발명하지 않는다.

서버가 고정한 reader scope 안에서 합성 표식이 있으면 `SYNTHETIC`, 그 밖은 `UNKNOWN`으로 분리한다. 표식 미관찰을 실측 증명으로 바꾸지 않는다. 같은 소스와 목적 주소에 대해 기존15분(900초) 창·단계 조건을 사용하며 출처나 목적 주소를 섞지 않는다. 이후 관측으로 오래된 단계가 창 밖으로 나가면 이전 후보를 되살리지 않는다.

후보 구성원에는 실제 단계에 기여한 관측만 포함한다. 진단과 인증 결과를 입증하지 않는 SYN/HTTP 요청 빈도는 기존 수신 목록에 남지만 공격 단계로 편입하지 않는다. 제공된 심각도는 기존 정책으로 파생·순위 비교하고 모두 미제공이면 null이다. LOW/INFO를 임의 MEDIUM으로 올리지 않는다. 파생 값은 원천 숫자 심각도·침해 위험 확정이 아니다.

## API projection

기존 `/api/console/overview`의 optional `current_correlation`이며 별도 조회 endpoint·scheduler가 없다.

| 필드 | 계약 |
|---|---|
| `schema_version` / `scope` | 1 / `CURRENT_READER_CORRELATION_CANDIDATES_ONLY` |
| `status` | CONNECTED / UNAVAILABLE / STALE / NOT_VERIFIED |
| `observed_at` / `expires_at` | CONNECTED일 때 같은 received 응답과 일치; 기존 최대60초 freshness 공유 |
| `reader_scope_sha256` | 서버 구성 scope의 결속값; 원천 인증·현재 신원 증명이 아님 |
| `window_seconds` / `source_time_basis` | 900 / `SOURCE_EVENT_TIMESTAMP_ONLY` |
| `candidates` | 최대100개, `corr-` SHA ID·UNKNOWN/SYNTHETIC·주소 쌍·원천 시각 범위·단계·파생 심각도·구성원 obs ID |
| `excluded` | 최대100개, 원 obs ID와 고정 제외 사유만 |
| 권한 | model_calls=0, actions_created=0, approval_requests=[], runtime_verified=false |

각 후보는 source_review=NOT_VERIFIED, counts_as_accepted_alert=false, incident_verdict=UNRESOLVED, activity_status=SUSPICIOUS_ATTEMPT를 고정한다. ID는 reader scope·구성원 metadata·후보 내용에 결속한 로컬 비교 키이며 PCAP·원문 인증이나 공식 사건 ID가 아니다. non-CONNECTED는 후보/제외 목록이 비어 있고 expires_at=null이다.

## 화면과 명시 조사 접수

기존 대시보드의 현재 수신 기록 아래에 “함께 살펴볼 관측”을 표시한다. 후보 선택 → 원천 시각순 구성원 → 선택 관측의 metadata → 기존 미확인 조사 접수 순서다. 선택만으로 업무를 만들지 않으며 기존 context GET·분석가 입력·명시 저장 절차를 재사용한다. 원천 승인·로컬 분석가 판정·AI 검토·조치 승인을 대신하지 않는다.

UI는 같은 received ID·주소 쌍·출처 표식·원천 시각 min/max·900초와 TTL을 대조한다. optional projection이 잘못돼도 기존 수신 목록을 유지한다. 만료/오류/새 조회에는 후보·선택·접수 버튼을 비우고, 빈 후보는 안전·공격 부재·센서 건강을 뜻하지 않는다고 표시한다. 보존 실측 화면·기존 승인 경보 집계·업무 context와 AI 입력은 변경하지 않는다.

실행 범위와 한계는 [실행 기록](../04-deployment/CURRENT_CORRELATION_EXECUTION_2026-11-29.md)·[EV-INTEL-035](../../evidence/EV-INTEL-035/metadata.md)를 따른다. 실제 양성 상관·새 조사 접수·전체 ANALYSIS/TUNE/E2E 완료는 이 설계로 주장하지 않는다.
