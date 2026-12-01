# 보존 관측 인텔리전스와 AI 조사 계약

2026-11-28. [관측 접수 계약](CURRENT_OBSERVATION_INTAKE_2026-11-28.md) 위에 자산 맥락·한국어 AI 초안·로컬 검토·질문 업무·보고서를 연결하는 구현 계약이다. [후속 전달 계획](../04-deployment/OPERATIONAL_SOC_INTELLIGENCE_DELIVERY_PLAN_2026-11-28.md)의 묶음B에 해당한다. 이 문서는 코드 계약을 설명하며 새 native 모델 실행·의미 검토·기능 PASS를 선언하지 않는다. 실제 결과는 별도 실행 기록으로 남긴다.

VMware4역할·3zone·무L3 패시브 Sensor, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2와 승인 Qwen2.5 7B Q4_K_M·Ollama0.33.3·8K 기준을 유지한다. 기존 통합 이벤트 계약, case 실측 admission, 정식 gate·이전 FAIL은 변경하지 않는다.

## 대상과 권한

대상은 WorkStore에 이미 접수한 `subject_type=observation`의 보존 context다. `origin=unverified`, `source_origin=NOT_VERIFIED`, `source_review=NOT_VERIFIED`, `counts_as_accepted_alert=false`, `incident_verdict=UNRESOLVED`, `signals=[]`를 유지한다. 새 인텔리전스나 AI 초안이 접수를 실측 승인·정탐·침해 사건으로 승격하지 않는다. 명시적 합성/미확인 표식은 `bool|null`로 보존하며 누락을 false로 채우지 않는다.

열기·분석·검토는 현재 reader의60초 freshness와 구분한다. reader가 만료됐어도 접수 당시 metadata를 분석할 수 있다. 원 work의 `source_binding_status=UNAVAILABLE`을 CURRENT로 바꾸거나 현재 원천을 다시 확보했다고 표현하지 않는다. 업무 상태·메모·원 판정·조치 승인은 별개다.

HTTP는 기존 work ID와 명시적 생성/검토/답변 동작만 선택한다. 원천 facts·자산 binding·모델·endpoint·실행 파일·cache 경로·credentials·임의 명령을 제출하지 못한다. 기존 loopback·동일 origin·로컬 쓰기 guard를 재사용한다. 모델 호출·원천 조회·조치 권한을 모델 출력에 제공하지 않는다.

## 인텔리전스 근거 구분

[순수 projection](../../dashboard/observation_intelligence.py)은 호출자가 제공한 보존 업무·등록 자산 detail·과거 사례 목록만 읽는다. 함수 자체는 파일·네트워크·모델·서비스를 호출하거나 입력을 수정하지 않는다. 앱 연결부는 기존 등록 registry와 고정 KEV 사본을 재사용한다.

| 근거 | 연결 조건과 의미 | 허용하지 않는 해석 |
|---|---|---|
| O1 · SELECTED_OBSERVATION | 접수 당시 안전한 index/document/Manager event ID, 규칙·SID/rev·주소·포트·시각·표식 metadata | PCAP·HTTP 본문·서버/DB 처리·실제 공격 성공을 읽었다는 주장 |
| A · REGISTERED_ASSET_CONTEXT | 등록 binding의 `producer=soc`, 명시적 IPv4 `source_asset_id`와 관측 src/dst IP 일치 | 현재 신원·노출 증명, IP만 같은 assessment/patch 자산의 자동 병합 |
| R · RELATED_HISTORICAL_CASE | 선택 자산의 soc_cases case ID와 정확히 일치한 보존 실측 사례, 관측 시각 내림 최대3건 | 같은 공격·원인·현재 영향·과거 verdict의 현재 전이 |
| K · EXTERNAL_KEV_REFERENCE | 선택 자산에 이미 연결된 명시 CVE와 기존 고정 KEV 참고 주석 | 공개 등재만으로 자산 취약성·현재 영향·침해·패치 승인 확정 |
| D · REVIEWED_KNOWLEDGE | 기존 reviewed registry/retriever의 유효한 문서 중 관측 Suricata SID가 사실·교훈에 명시된 문서의 한계·읽기 전용 조사 chunk, 최대2개 | 과거 지식이 새 관측의 원천 실측이나 현재 처리 증거라는 주장 |

자산 연결 표시는 `REGISTERED_SOC_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY_PROOF`다. 관측 시각과 현재 자산 신원이 같다는 증명은 별도로 필요하다. 현재 연결되지 않은 Debian·patch 자료를 근처 주소·이름만으로 합치지 않는다. 자산 원 생산자의 origin·취약점 판정은 해당 보존 자료 안에서만 표시한다.

취약점 상세는 자산별 최대16개, 명시 CVE·KEV는 최대32개를 표시한다. CVE는 기존 `asset_kev`의 명시 식별자·참조 연결 로직으로 수집하며 signature나 서술문에서 추론하지 않는다. 자료가 없으면 SOURCE_NOT_PROVIDED, 잘못되거나 사용할 수 없으면 UNAVAILABLE로 구분한다. 빈 목록·KEV 미등재는 안전 판정이 아니다. 지식이 없거나 적용 SID가 다르면 없음을 표시하고 다른 과거 문서를 억지로 붙이지 않는다.

인텔리전스 envelope는 `schema_version=1`, `scope=OBSERVATION_INVESTIGATION_INTELLIGENCE_ONLY`, 보존 관측 hash, 자산 후보, 관련 사례, source_status, 미확인 사항, 다음 조사 질문, reference 목록을 제공한다. 각 reference는 ID·kind·label·SHA-256·hash_scope·안전한 설명을 가진다. 해시가 원천 context, 선택된 과거 projection, 고정 공개 주석, 검토 문서 bytes 중 무엇을 가리키는지 구분한다. 이 해시들이 원천 진실성이나 사람의 신원을 인증하는 것은 아니다.

D 지식은 AI 입력 준비 단계에서 기존 retriever로 조건부 연결한다. 순수 인텔리전스 projection이 새 지식 등록·검색 시스템을 만들거나 모든 관측에 D 근거를 제공하는 것은 아니다.

## 결속과 시간

- `observation_context_sha256`은 접수 당시 서버가 만든 원천 identity/metadata 결속을 유지한다.
- 인텔리전스 `context_sha256`은 보존 관측·선택 자산/사례·참고 근거·미확인 내용의 고정 projection에 결속한다. 현재 조회 TTL·source_binding_status·generated_at·work revision/status/메모를 넣지 않는다. 따라서3분 추론 도중 reader60초가 지났다는 이유만으로 보존 입력이 바뀌지 않는다.
- AI `input_sha256`은 실제 선택 입력·참고 근거·prompt/버전·출력 schema를 묶는다. D 근거가 추가되거나 바뀌면 입력 결속도 달라진다. 현재 업무 메모를 모델이 읽지 않았는데 읽은 것처럼 표시하지 않는다.
- draft hash·모델 runtime proof·로컬 review entry hash·질문 basis hash를 별도로 유지한다. 원천/입력/초안/검토가 달라진 경우 이전 결과를 현재 초안이나 수정 가능한 질문으로 재사용하지 않는다.

관측 시각·Manager 수신 시각·최초 접수 관측 시각·현재 화면 생성 시각은 의미가 다르다. 현재 접속이나 cache가 오래됐다는 이유로 과거 시각을 최신으로 덮어쓰지 않는다.

## 모델 생성·검토·질문·보고서

1. 인텔리전스 조회는 실제 모델 생성과 분리한다. 모델을 쓰지 않아도 관측·자산 후보·미확인 사항을 읽을 수 있다.
2. 신뢰된 CLI가 승인된 모델을 소유해 미리 시작한 경우에만 사용자가 명시적으로 새 초안을 생성한다. 기존 Ollama provider·고정 모델/런타임·pin·8K 경로를 재사용한다. HTTP는 모델을 시작하거나 임의 provider로 전환하지 못한다.
3. 모델에는 안전한 O1 metadata, 등록 후보, 관련 과거 사례의 ID·제목·시각, 조건부 KEV/검토 지식, 미확인 사항과 허용된 인용 ID를 전달한다. 과거 사례의 verdict/승인 필드는 모델 입력에서 제외한다. 모든 내용은 비신뢰 자료이며 지시문이 아니다.
4. 출력은 한국어 관측 요약·서로 다른 조사 질문2개·입력의 미확인 사항1~2개다. 요약의 인용은 O1로 제한하고 질문은 제공된 실제 참조 ID만 사용한다. 현재 침해·정탐/오탐·SQL 실행·안전·패치 완료 등의 단정과 임의 ATT&CK·위험 점수·명령·도구 호출을 허용하지 않는다.
5. 생성 결과는 검토 전 초안이다. 기존 review store에 초안/입력/runtime proof와 결속한 ACCEPT 또는 REJECT를 로컬 자기기재로 남긴다. `principal_trust=LOCAL_SELF_REPORTED`, `scope=INVESTIGATION_DRAFT_REVIEW_ONLY`이며 인증된 사람 승인이나 운영 조치 승인이 아니다.
6. 현재 ACCEPT된 같은 관측·source context·초안·입력·review 근거의 질문만 기존 업무 체크리스트로 연결한다. 별도 `basis_scope=RETAINED_OBSERVATION_AI_REVIEW_ONLY`이며 원천 binding이 UNAVAILABLE여도 채택된 보존 분석 질문을 사용할 수 있다. CLOSED 업무는 답변을 수정하지 못한다. 검토 변경·거절·실패·결속 불일치 때 이전 답은 STALE/UNAVAILABLE로 보존하고 자동 재채택하지 않는다. 기존 case/HISTORICAL/CURRENT 조건은 그대로다.
7. 같은 업무 보고서에 접수 metadata·인텔리전스·근거·실제 생성한 초안/로컬 검토·질문 답변을 구분해 연결한다. 초안이 없거나 결속을 확인하지 못하면 그대로 표시한다. 기존 업무·원 판정·검토 원장을 모델 결과로 덮어쓰지 않는다.

신규 생성은 동시 실행을 제한하고 실패를 자동 재시도하지 않는다. 실제 dispatch 후 생성/후검증이 실패하면 성공 초안으로 등록하지 않고 provider 연결을 비활성화하는 경로를 사용한다. 운영자는 실패 기록을 보존하며 다음 생성 여부를 명시적으로 판단한다. `model_calls`, 생성 예산, model_executed/runtime proof와 현재 서버 상태는 구분해 표시한다.

## 보존 cache와 trusted CLI

[표준 실행](../04-deployment/STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 기본은 모델을 시작하지 않는다. host JSON의 선택 `observation_briefing_directory`는 운영자가 지정한 기존 private 초안·상태·review 디렉터리를 읽는 구성이다. 읽기 구성은 provider_session=None을 유지하고 모델을 기동하지 않는다. cache의 당시 model_executed/proof는 현재 모델 프로세스가 실행 중이라는 증거가 아니다.

보존 draft는 같은 work/observation ID, 원천/인텔리전스/input/draft hash, reference 목록, 승인 모델 identity pin과 출력 계약을 재확인한 뒤 읽는다. 상태/초안/review 파일은 private에 보관한다. 실패·미완료 상태를 과거 성공 초안으로 숨기지 않으며 원 draft snapshot과 review 이력을 삭제하지 않는다.

새 생성은 `scripts/run_soc_console.py --model-config ...`의 명시적 선택이 필요하다. 모델 구성은 `schema_version`, `output_directory`, `review_directory`, `max_generate_requests` 네 키만 받는다. 모델·endpoint·실행 파일·cache·다운로드 정책을 고르는 설정은 없다. 전체 CLI lifetime의 native generate 예산은1~32이고 요청 전 원자적으로 예약하며 실패한 dispatch도 소비한다. 업무별 보존 상태의 생성 시도 한도8과 별도다. 예산 소진은 새 생성을 막고 보존 초안·검토·업무 읽기는 유지한다.

owned runtime은 승인된 설치·모델 cache·파일 SHA·자원·listener·정확한 소유권을 확인한다. 다른 모델 프로세스나 기존 listener를 채택·종료하지 않는다. 시작/연결 실패는 AI만 UNAVAILABLE로 두고 Core를 계속 제공한다. CLI 종료 시 callback·예산을 닫고 소유 서버를 정리하며 세션 환경/관측 설정을 복구한다. 정리를 확인하지 못하면 CLEANUP_UNVERIFIED/고정 오류로 남기고 성공 종료로 가장하지 않는다. 기본 실행·실제 모델 기동·보존 proof 읽기·종료 확인의 각 범위는 별도 실측이 필요하다.

## 구현과 확인 경계

계약 소스는 [인텔리전스 projection](../../dashboard/observation_intelligence.py), [모델 입력/출력](../../analyzer/ai/observation_briefing.py), [보존 초안·검토 연결](../../dashboard/observation_briefing.py), [체크리스트](../../dashboard/investigation_checklist.py), [보고서 부록](../../dashboard/observation_report.py), [host 모델 lifetime](../../dashboard/host_model.py)·[owned runtime](../../analyzer/ai/providers/owned_runtime.py)이다.

문서 작성 시점에는 이번 묶음B의 native 생성·한국어 의미·로컬 검토·질문 저장·재시작 cache 읽기·모델 종료의 실제 PASS를 아직 확보하지 않았다. 묶음 완성 후 필요한 영향 검사와 대표 관측의 실제 경로만 확인한다. 이전 FAIL·전체 정식 gate를 이 구현 문서로 갱신하지 않는다. 새 원문 저장/재조회 인수·외부 feed·자동 차단·새 인프라를 선행 조건으로 추가하지 않는다.
