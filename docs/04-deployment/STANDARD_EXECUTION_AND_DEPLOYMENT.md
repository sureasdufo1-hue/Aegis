# 표준 관제 콘솔 실행과 Wazuh 배포

승인된 Windows host 콘솔과 Docker single-node Wazuh4.14.7을 사용한다. VMware·세 zone·무L3 센서·IDS/모델 버전은 변경하지 않는다. 이 문서는 구성·운영 진입점이며 자체로 runtime PASS가 아니다.

[ELK 첫 실측 실행](ELK_SOC_ACTIVATION_EXECUTION_2026-11-29.md)은 별도 [approved profile](../../infrastructure/elk/approved-profile/README.md)과 ADR024/025를 따른다. ES/Kibana/Logstash8.19.20·localhost HTTPS9201/5602·Wazuh 경보 메타데이터 한 경로이며, 표준8878은 선택 `elk_reader: {path,sha256}`로만 연결한다. 생략/null은 기본 off이고 계정/CA/정확 backing·기간/만료를 private 입력으로 지정한다. 초기 창 종료 후 새3종은 정지·볼륨 보존 상태다. 현재 코드는 원 구성 그대로8878에 재실행했고 실제 ELK 기본 off/503·total=null을 확인했다. 준비된 별도 ELK private 구성으로 활성 전환은 실행하지 않았다. 옛 `infrastructure/elk/scripts/start_elk.ps1` 및8.17.3 Compose는 현재 실행 경로가 아니다. 조회 실패를0건으로 처리하거나 새 창 승인 없이 재기동하지 않는다.

[HEAD 소스 전달](HEAD_SOURCE_DELIVERY_EXECUTION_2026-11-29.md)은 기존 자산 대조 시험의 미등록 의존3개를 복구하고 별도 사본의100회귀·기본 CLI 읽기만 확인했다. [승인 계약·최소 gate 근거 전달](APPROVED_CONTRACT_EVIDENCE_DELIVERY_2026-11-29.md)은 기존 ADR014~017과 현재 원장·선택 공개 근거를 원 bytes로 전달한다. 현재10 PASS/4 BLOCKED와 과거 사본·이전 FAIL은 유지하며 전체 재현성·E2E·Release 완료로 확대하지 않는다.

[인증된 AI Gateway 실행](AUTHENTICATED_GATEWAY_EXECUTION_2026-11-29.md)은 별도 `scripts/run_ai_gateway.py --config C:\OPERATOR_PRIVATE\ai-gateway.private.json`을 제공한다. 명시한 JWT 신뢰/문서 ACL·private 감사·TLS 구성으로만 동작하며 기본 모델 off다. 기존8878 콘솔의 로컬 검토·provider 연결을 자동으로 Gateway 인증·운영 승인으로 바꾸지 않는다. 승인8080의 현재 bind 거부는 [DESIGN-ISSUE-018](../02-architecture/DESIGN-ISSUE-018-AI-GATEWAY-PORT-ADMISSION.md)을 따른다. 임시 TLS 합성 시험은 운영8080·실제 모델·전면 우회 차단·SIEM/WORM 인수가 아니다.

[PII 일회 복원](PII_RESTORATION_EXECUTION_2026-11-29.md)은 기본 비활성이다. 활성화에는 신뢰 구성의 `restoration`에 `ttl_seconds`(1~900), `max_sessions`(1~64), `allowed_roles`를 모두 지정해야 하며 허용 역할은 JWT 신뢰 역할의 부분집합이어야 한다. `null` 또는 생략은 기존 마스킹 전용 동작이다. `/review`는 같은 HTTPS origin의 검토 화면으로, 사용자가 JWT를 명시적으로 연결하고 원문 복원 버튼을 눌렀을 때만 일회 복원을 요청한다. JWT·원문을 영속 저장하거나 AI 검토·운영 조치를 승인하지 않는다. 실제 브라우저 양성 흐름과 모델 왕복은 미검증이며, [포트 ADR 후보023](../02-architecture/ADR-CANDIDATE-023-AI-GATEWAY-LOOPBACK-PORT.md)은 미승인이라8080을 유지한다. RESTORE schema2 감사가 추가된 로그는 구 parser로 직접 원복하지 말고 보존하며, Gateway를 끄거나 검토된 별도 감사 경로를 선택한다.

[SYN 수량 분류 수정](SYN_VOLUME_CLASSIFICATION_EXECUTION_2026-11-29.md)은 `9000005`를 포트 스캔과 구분한다. 현재 source는 Suricata rev2·Wazuh100122이며, 옛 rev1과100101 원문은 역사 자료로 보존한다. 같은 포트의 SYN 수량만으로 정찰 단계나 T1046을 추가하지 않고 수신 관측은 그대로 표시한다. 같은 설정의 host 콘솔을 재실행해 소비 코드를 갱신하며 새 모델·reader 권한·기간 변경은 필요하지 않다. 실제 확인 범위와 남은 전체 gate는 연결된 실행 기록을 따른다.

후행 [C2 방향 교정](C2_DIRECTION_EXECUTION_2026-11-29.md)은 같은4개 합성 PCAP로9030010/9100030 r3 방향을 대조하고 Snort 기본 rules3837B/SHA1002abc…를 반영했다. 이어 [Suricata 운영 배포](C2_LIVE_DEPLOYMENT_EXECUTION_2026-11-29.md)에서 C2 파일2649B/SHA360865…·YAML 한 항목을 게시하고 전체 `-T`·동일 PID1605 단회 SIGUSR2·52609/failed0/skipped0·guard6조건을 확인했다. 이는 배포 한정 PASS이며 실제 대상 SID 양성·C2 EVE→Wazuh는 NOT VERIFIED다. apply02의 변경 전 BLOCKED와 native 경고를 보존하고 합성 입력을 실제 관제 집계로 올리지 않는다. VMware·고정 버전·원 FAIL·정식10 PASS/4 BLOCKED는 유지한다.

후행 [웹 사건 범위 종결](../07-investigation/WEB_CASE_BOUNDED_CLOSURE_2026-11-29.md)은 같은 표준 화면에서 기존 웹 업무의 별도 SQL/침해 UNRESOLVED 의견과 CLOSED/revision10을 기록했다. 원 활동 BENIGN·기존 UNKNOWN 답·미적용 후보·원 보고서는 보존했다. 사건 질문의 정확한 서버 범위 표식을 UI가 거절하던 오류도 수정해 종료 후 답을 읽기 전용으로 열 수 있다. 이는 해당 조사 업무의 종료이며 현재 안전·전체 gate 완료가 아니다. 새 모델·트래픽·VM/서비스 재시작은 없다.

2026-11-29 후행 [관측 V2·조회 이력 전달](OBSERVATION_V2_READER_HISTORY_EXECUTION_2026-11-29.md)은 새 비인증 AI 요청의 근거별 질문 계약과 실제 전송 참조 범위, process 메모리의 마지막 조회 시도·성공·실패를 연결한다. 실패·만료 시 현재 자료는 비우고 과거 성공을 현재 연결로 승격하지 않는다. 같은 표준 설정의 실제 조회·화면 표시와 기존 채택·보고서 보존을 확인했다. 변경별 실제 CPU 요청 A~G7건은 모두 실패로 보존했으며 새 초안·채택은 없다. 마지막 native 처리90.36초로15초 목표도 FAIL이다. 추가 CPU 반복은 중단하고 [가속 비교 후보](../02-architecture/ADR-CANDIDATE-021-BOUNDED-VULKAN-TRIAL.md)는 미승인으로 유지한다. 기본 모델 off·정식10 PASS/4 BLOCKED·원천/AI/운영 승인 분리는 그대로다.

2026-11-29 후행 [관측 요약·처리 시간 전달](OBSERVATION_GROUNDING_PERFORMANCE_EXECUTION_2026-11-29.md)은 새 비인증 관측의 원천 문장 선택·모델 작성 질문을 구분하고, 향후 생성의 단계별 수치만 보존한다. 실제 새 생성1회는 질문 검증으로 거부됐으며 새 초안·채택은 없다. 모델 처리120.65초·15초 목표 FAIL과 기존 기록을 유지한다. [Snort 대응 규칙 실행](AUTH_SNORT_COUNTERPART_EXECUTION_2026-11-29.md)의 네 보존 PCAP 경계 결과는 두 조사 카드·보고서에 별도 참고로 연결했다. 같은 규칙 개정의 offline 참고이며 같은 패킷/사건 연결·기존 AI 분석에 포함된 자료로 주장하지 않는다. 표준8878은 모델 없는 동일 설정으로 재기동했고 정식10 PASS/4 BLOCKED는 그대로다.

현재 [PII 마스킹 준비·교훈 선택](AI_MASKED_PREPARATION_EXECUTION_2026-11-29.md)은 세 AI 브리핑의 허용 문장 마스킹과 새 입력 지문·발급 토큰 검증, 인증 업무의 검토 교훈 선택/해제·기간·보고서·재시작 보존을 제공한다. 실제 합성 이메일의 고정 모델1회에서 마스킹 왕복을 확인했으나 요약의 근거 없는 HTTP 요청 단정은 FAIL로 남기고 저장 전 거부를 추가했다. 자동 원문 복원·범용 의미 정확도·95초 지연의15초 SLA·새 D1 운영 AI 출력은 미인수다. 모델 없는 기본 실행·기존 조사/검토·정식10/4는 유지한다.

이전 [AI 호출 보호·명시 교훈 전달](AI_DISPATCH_SECURITY_EXECUTION_2026-11-29.md) 단계는 승인 ADR-020의 검사 구성요소·최종 payload preflight·typed403/기존 검토 보존과 미래 schema2 digest-only 영수증을 연결했다. 실제 별도 입력1회(약238초)·기존8업무/보호11파일·자산 보고서 보존을 확인했다. 당시 새 auth 교훈은30일의 독립 publication으로 등록했으며 기본 controller 선택·기존 입력/검토를 유지했다. 그 시점의 실제 MASK prepared/전송·전체 gateway/NER/영속 감사·E2E는 미인수였고 정식10/4와 이전 FAIL을 유지했다.

후행 [승인15분 상관창·CLI 출처 분리](CORRELATION_WINDOW_EXECUTION_2026-11-29.md)는 기존 엔진/CLI/API/telemetry의30·60분 차이를900초로 정합화했다. 최종138개 합성 영향 검사와 표준 재기동 후 기존22개 journal·자산 보고서 보존을 확인했으며 실제 현재 자동 상관·AI/전체 E2E 인수는 별도다. [Core 인수 대응](../05-testing/CORE_ACCEPTANCE_RECONCILIATION_2026-11-29.md)은 이미 전달된 튜닝 commit·auth r3와 아직 남은 전체 조건을 구분한다. 정식10/4와 이전 FAIL은 유지한다.

후행 [다중 CVE 근거 대조 전달](ASSET_EVIDENCE_COMPARISON_EXECUTION_2026-11-29.md)은 같은 표준 실행의 통합 자산 카드·별도 AI 주석·보고서에서 원천/생산자 판정·KEV·수집 시점 정보를 구분한다. 실제332개 중16개 원천 결속과 생략316·82539B 동일 다운로드를 확인했다. Debian 현재 신원/실행 정보/영향은 미확인이며 기존 모델 입력/검토·원 context·다른 자산 보고서·22개 journal 기록과 정식10/4는 유지한다.

후행 [조사 타임라인 전달](INVESTIGATION_TIMELINE_EXECUTION_2026-11-29.md)은 같은 표준 실행에서 등록 업무 최대8개 비교·별도 로컬 분석가 결론을 제공한다. 실제 두 빈도 관측의 화면 저장·재열기·12407B 동일 보고서를 확인했으며 source/원판정·AI/조치 승인과 정식10/4는 유지한다. 이미 timeline을 쓴 journal은 구 parser로 직접 원복하지 않고 compatible reader 또는 보존 사본의 별도 경로를 사용한다.

2026-11-29 후행 [auth r3 운영 반영](AUTH_RULE_LIVE_RELOAD_EXECUTION_2026-11-29.md)에서는 기존 Sensor의 한 파일을 같은 PID에서 단회 재로드하고 실제 SYN4/5·POST9/10의 대상0/1과 Wazuh100103/8 두 metadata를 표준 콘솔·조사 업무로 연결했다. 원 적용 영수증의 로그 수집 BLOCKED와 전체 auth 상관·튜닝/E2E/Release 미인수는 보존하며 정식10/4를 유지한다.

2026-11-29의 [운영일 전환·절차 게시·소스 전달](STANDARD_OPERATIONS_DELIVERY_EXECUTION_2026-11-29.md)에서는 정확한 `.28/.29` reader를 다음2026-11-30T00:00Z까지 수동 검토하고 새 정상 HEAD 관측1건을 업무·보고서로 연결했다. 기존 후보의 별도 수동 보충문서와 표준 소스 commit0d0449f를 전달했다. 원천/침해·규칙 적용·전체 Release 인수는 별도이며 이전 FAIL·정식10/4를 유지한다.

2026-11-29의 [인증 빈도 분류 소스·배포](WAZUH_AUTH_SOURCE_DEPLOYMENT_2026-11-29.md)에서는 기존 Manager에 중립100103과 비활성100110/100111을 반영했다. 소스·보존·고정 native 합성7입력의 범위이며 새 실제 인증/Indexer 경로 인수는 아니다. 이 auth 묶음 당시100104 미수정 사항은 아래 후행 C2 기록에서 해결한 범위와 구분하며, 전체 인증 상관 인수는 남아 있다.

2026-11-28의 실제 기존 volume 배포와8878 전환 결과는 [실행 기록](JSON_DECODER_AND_STANDARD_EXECUTION_2026-11-28.md)·[EV-WAZUH-011](../../evidence/EV-WAZUH-011/metadata.md)을 따른다. 빈 volume 초기 배포·전체 release와 구분한다.

후행 [현재 관제·관측 접수 실행](OPERATIONAL_CONSOLE_INTAKE_EXECUTION_2026-11-28.md)·[EV-INTEL-017](../../evidence/EV-INTEL-017/metadata.md)에서는 같은 표준 실행기에 선택 reader와 미검토 업무 접수를 연결했다. 해당 날짜 범위의 실제 한 건을 확인했으며 모델 생성·원천 실측 승인·전체 운영 인수는 별도다.

## Host 콘솔

[인증 V2 실제 실행](AUTH_V2_NATIVE_EXECUTION_2026-11-29.md)은 기존3 FAIL을 보존한 새 단일 출력의 한정 의미·로컬 ACCEPT·모델 없는 UNKNOWN2/보고서 흐름을 확인했다. 요약/첫 질문의 서버 선택과 추가 질문의 모델 작성을 구분하며240초 지연·범용 정확도/원천/침해는 별도다. [자산 영향 조사 안내](ASSET_IMPACT_WORK_GUIDE_EXECUTION_2026-11-29.md)는 기존 unverified 자산의 선택 gap을 같은 자산 업무 입력에 명시적으로 추가한다. 자동 저장·새 증거·영향 판정·조치 승인은 없고 기존 SOURCE_REVIEW를 유지한다.

2026-11-29 후행 [C2 설명 수정](C2_INDICATOR_CLASSIFICATION_EXECUTION_2026-11-29.md)은100104의 조건/level13을 유지하고 실행·침해 단정 및 한국어 wrapper 오해석을 바로잡았다. 앞선 auth 묶음의100104 미수정 문구는 당시 이력이다. [후보 검토 대조](CANDIDATE_REVIEW_SNAPSHOT_EXECUTION_2026-11-29.md)는 같은 표준 실행에서 후보 당시 질문/답·문단 미지정/앱 제안·같은 핀 다운로드를 읽기 전용으로 제공한다. 원 후보·업무·AI/권한을 바꾸지 않으며 적용/효과 인수와 구분한다.

현재 수집 로그 기능의 표준 진입점은 저장소의 `scripts/run_soc_console.py`다. localhost `127.0.0.1`에만 바인딩한다. Docker socket을 앱 컨테이너에 마운트하지 않는다. 루트 Docker 앱 profile의8501 uvicorn 실행과 이8878 host 실행은 서로 다른 경로이며, Docker 앱을 이 host 수집 기능의 검증된 배포로 간주하지 않는다.

1. [구성 예시](../../config/soc-console.example.json)를 운영자가 관리하는 private 파일에 복사한다. `docker_executable`은 기존 Docker CLI의 절대 경로다. 포트는 기본 예시8878이며 기존 리스너와 충돌하지 않게 확인한다. 이 파일에 암호·토큰을 넣지 않는다.
2. 선택 사례/자산/과거 AI 자료가 없으면 `source_adapter`, `private_data_directory`, `work_journal`, `feedback_candidates_directory`, `observation_briefing_directory`, `observation_feedback_directory`를 모두 null로 유지한다. 과거 AI 초안·특정 질문 수·ACCEPT·후보 상태를 기동 조건으로 요구하지 않는다.
3. 기존 자료를 재사용하려면 검토된 로컬 Python adapter의 절대 경로와 SHA를 명시한다. `configure(provider_session=None)` 계약을 사용한다. 이는 운영자가 신뢰한 로컬 코드를 실행하는 기능이며 샌드박스·원격 코드 등록 API가 아니다. 원자료/검토 이력은 기존 private 저장소에 유지한다. work/candidate 경로는 명시한 private 데이터 디렉터리 아래에 두며 기존 ACL을 보존한다.
4. 저장소 루트에서 다음 형식으로 실행한다.

   ```powershell
   python scripts/run_soc_console.py --config C:\OPERATOR_PRIVATE\soc-console.private.json
   ```

5. `http://127.0.0.1:8878/#collection`에서 수집 로그 조회를 명시적으로 실행한다. `/api/console/bootstrap`의 CONFIGURED는 구성 성공이며 수집·서비스 건강·PASS가 아니다. `runtime_verified=false`를 유지한다. 실제 조회 오류/만료와 선택 자료의 UNAVAILABLE을 따로 확인한다.

필수 JSON 형식·경로가 잘못되면 고정 오류로 종료한다. 선택 adapter의 import/구성 실패는 부분적으로 연결된 선택 기능을 해제하고 수집 로그 기능의 기동을 계속한다. 선택 work/candidate 파일의 오류도 해당 기능만 UNAVAILABLE로 처리한다. `--config`만 사용하는 기본 실행과 bootstrap은 모델을 시작하거나 provider를 활성화하지 않는다. 새 모델 기동은 아래 `--model-config` 명시 옵션으로만 선택하며 기존 native AI 초안의 읽기/검토와 구분한다. 소스 불일치·권한/출처 조건을 우회하지 않는다.

### 선택적인 현재 Indexer 조회

기존 v1 설정은 그대로 동작한다. 현재 조회를 구성하려면 [reader 예시](../../config/soc-reader.example.json)를 private 경로로 복사해 실제 검토한 reader identity·정확한 인덱스·CA/leaf SHA·UTC 검토 종료와 credential 파일 SHA를 채운다. 예시의0 해시는 placeholder이고 그대로 실행할 설정이 아니다. credential JSON은 기존 읽기 전용 계정의 `username`/`password` 두 키만 가지며 private ACL 아래 보존한다. 암호를 host 설정·브라우저·Git에 복사하지 않는다.

host 설정의 선택 `indexer_reader`는 `{ "path": "C:/OPERATOR_PRIVATE/reader.private.json", "sha256": "검토한 파일의 SHA256" }` 형식이다. 경로와 해시는 신뢰된 로컬 운영자만 선택한다. 앱은 새 계정/권한/날짜 범위를 만들지 않고 기존 VerifiedWazuhReader와 LiveConsoleAdapter만 구성한다. 구성 성공도 `runtime_verified=false`이며 실제 backend/TLS/조회 결과와 구분한다. 잘못되거나 만료된 reader는 해당 기능만 UNAVAILABLE이고 기존 수집 로그·보존 사건·검토·업무는 유지한다.

첫 화면은 현재 관제를 기본으로 한다. 현재 수신 metadata의 미검토 목록·그래프와 독립 인수된 실측 경보를 구분하고, 보존 사건은 범위 전환으로 연다. 동일 조회의 index/document/Manager event ID에 결속한 미확인 관측을 로컬 조사로 접수할 수 있다. 접수는 원천 승인·침해 판정·AI/조치 승인이 아니다. 조회60초 또는 reader 검토 종료 후 목록/신규 접수를 비우며 이미 접수한 업무·이력·보고서는 보존한다. [접수 계약](../03-design/CURRENT_OBSERVATION_INTAKE_2026-11-28.md)과 [최신 날짜 범위 검토](OPERATIONAL_READER_SCOPE_REVIEW_2026-11-29.md)를 따른다.

기존 실행기에서 이행할 때 먼저 별도 loopback 포트로 표준 실행의 사례·자산·기존 AI/검토/업무 보존을 확인한다. 이후 기존8878의 정확한 소유 PID·명령·listener를 대조해 종료하고 같은 private 자료로 표준 실행을 시작한다. 실패하면 직전 실행기로 복귀하며 자료·journal·실패 영수증을 삭제하지 않는다.

새 원천이 journal의 허용 metadata를 추가할 때 미리보기는 원본 journal과 분리된 private 사본을 사용한다. 표준 실행기에 새 기록을 읽을 수 있는 코드를 먼저 반영한 뒤 실제 원장에 접수한다. [인증 원천 전환](AUTHENTICATION_OBSERVATION_EXECUTION_2026-11-29.md)에서는 새 auth.log 고정 경로를 모르는 직전 프로세스의 업무 조회503을 관측했고 코드 반영 후 복구했다. 소스만 예전 버전으로 원복하면 새 원장을 읽지 못할 수 있으므로, 필요하면 보존한 이전 원장 사본을 별도 경로로 명시한다. 새 원장·업무·실패 이력을 덮어쓰거나 삭제하지 않는다.

### 일일 조회 범위·검토 만료 운영

운영일을 바꿀 때 한국 달력 날짜와 UTC index 날짜를 구분한다. 이 프로파일의 정확한 index 이름은 `wazuh-alerts-4.x-YYYY.MM.DD`이며 검토 기준 날짜는 UTC다. 예를 들어 한국11월29일00:10은 UTC11월28일15:10이다. 한국 자정만 지났다는 이유로 `.29` index를 추가하지 않는다. UTC 자정은 한국09:00이며, 조회창이 UTC 날짜 경계를 걸치면 양쪽 날짜가 검토된 범위에 있는지 확인해야 한다.

읽기 전용 [운영 projection](../../dashboard/reader_operations.py)은 이미 확보한 live snapshot·명시적인 현재 시각·검토 종료 시각·정확한 검토 index 목록만 받는다. 파일·자격증명·실시간 시계를 읽거나 reader를 refresh하지 않으며 계정·날짜·권한·검토 종료를 변경하지 않는다. 공개 범위는 UTC/KST 날짜, 실제 마지막 성공 조회·선택 수신 시각, 마지막 정확한 조회 index/시간창/한도/유효기간, 검토 만료와 고정 운영 안내다. 구성 경로·사용자·암호·원문·payload는 반환하지 않는다.

`CONNECTED`는 검토가 유효하고 해당 snapshot의 시간·TTL이 유효한 읽기 연결만 뜻한다. `NOT_VERIFIED`는 미연결 또는 아직 조회하지 않은 상태이며, `STALE`은 조회 또는 검토 만료, `UNAVAILABLE`은 실패하거나 필요한 구성·시각을 확인할 수 없는 상태다. 검토 종료가 불명확하면 `CONNECTED`로 표시하지 않는다. 마지막 선택 수신은 유효한 반환 metadata 중 최신 Manager 시각이며 전체 SIEM의 마지막 수신이 아니다. 빈 조회·실패·만료에서는 알 수 없는 시각과 TTL을 null로 표시하고 이전 메모리 자료를 현재 수신으로 재사용하지 않는다.

표시 TTL은 snapshot의 실제 `expires_at`과 해당 조회의 end/관측 시각에서 파생한 기간이다. 이미 검토 기한으로 제한된 snapshot이면 짧아진 기간을 보여준다. 별도의 검토 종료가 더 이르면 그 시각을 유효 만료로 사용한다. 이는 새로 검증한 서비스 정상 상태나 설정상의 무기한 TTL이 아니다. 조회의 complete는 정확한 검토 index·조건 안의 결과에 한정하며 모든 원천·모든 날짜를 수집했다는 뜻이 아니다.

운영 안내의 `next_steps`는 다음 고정 코드만 사용한다. 코드 표시가 작업 실행·승인·권한 부여를 뜻하지 않는다.

| 코드 | 운영자의 다음 확인 |
|---|---|
| `REVIEW_TRUSTED_CONFIGURATION` | 명시적으로 선택한 신뢰 구성의 검토 범위와 유한 종료 시각을 확인한다. 앱이 기한을 연장하지 않는다. |
| `REVIEW_EXACT_INDEX_SCOPE` | UTC 오늘 또는 조회창에 필요한 정확한 날짜가 검토 구성에 있는지 확인한다. wildcard·다음 날짜 자동 등록·권한 확대는 하지 않는다. |
| `REFRESH_BOUNDED_QUERY` | 검토가 유효한 기존 한도에서 사용자가 현재 조회를 명시적으로 새로고침한다. |
| `CHECK_READER_CONNECTION` | 기존 고정 TLS·읽기 권한·연결 실패를 확인한다. raw 응답이나 private 오류를 화면에 복사하지 않는다. |
| `OPEN_RETAINED_WORK` | 현재 수집과 구분하여 이미 접수한 업무·보존 초안·검토·보고서를 확인한다. |

검토 만료는 접수 업무나 기존 이력을 삭제하는 조건이 아니다. 현재 목록과 새 접수는 만료 경계를 지키고, 보존된 업무는 기존 읽기 경로에서 이어간다. 새 날짜나 추가 원천이 필요하면 정확한 범위·최소권한·유한 기한을 명시적으로 검토한 신뢰 구성으로 전환하며, 이 운영 안내를 권한 변경 승인이나 runtime PASS로 사용하지 않는다.

### 선택적인 보존 관측 인텔리전스·AI 초안 읽기

이미 접수한 observation 업무에서는 기존 등록 SOC 주소 binding과 보존 사건·고정 KEV·검토 지식을 구분해 조사 맥락으로 연결한다. 주소 일치는 현재 자산 신원 증명이 아니며 과거 사건/공개 목록을 현재 침해에 전이하지 않는다. 원천은 NOT_VERIFIED·승인 경보 집계 false·침해 UNRESOLVED를 유지한다. 상세 계약은 [보존 관측 인텔리전스](../03-design/RETAINED_OBSERVATION_INTELLIGENCE_2026-11-28.md)를 따른다.

[host 구성 예시](../../config/soc-console.example.json)의 선택 `observation_briefing_directory`에 운영자가 관리하는 기존 private 디렉터리의 절대 경로를 지정하면 같은 업무의 보존 draft/state/review를 읽도록 구성한다. null이면 해당 cache 연결을 하지 않는다. 앱이 이 설정으로 디렉터리나 모델을 만들지 않으며 provider_session=None을 유지한다. 파일의 입력·원천·초안·reference·모델 identity pin 결속이 맞아야 읽고, 불일치/불가용은 해당 AI 기능에 표시한다. 과거 model_executed/proof는 현재 모델 기동 증거가 아니다. 이 선택 기능이나 과거 ACCEPT를 Core 기동 조건으로 요구하지 않는다.

reader TTL이 지나면 새 접수와 현재 목록은 기존 경계를 따르지만 접수 당시 업무·인텔리전스·보존 AI 초안·검토·보고서는 계속 읽을 수 있다. 현재 ACCEPT된 보존 관측 AI 질문의 체크리스트는 RETAINED_OBSERVATION_AI_REVIEW_ONLY이며 work의 source binding을 CURRENT로 바꾸지 않는다. 원천 승인·AI 검토·조치 승인을 분리한다.

선택 `observation_feedback_directory`는 운영자가 준비한 기존 private 관측 개선 후보 디렉터리다. 기본 null이며 기존 case 후보 저장소와 구분한다. trusted bootstrap만 등록된 WorkStore observation ID 범위(최대128개)와 전용 create-only store를 연결한다. 시작 시 모델·원천 수집·후보를 생성하지 않고 오류는 해당 기능만 UNAVAILABLE로 표시한다. 같은 현재 ACCEPT와 저장된 질문2개가 결속됐을 때 사용자가 명시적으로 PLAYBOOK_UPDATE를 생성하며 후보는 PROPOSAL_ONLY·applied=false·조치0을 유지한다. 업무 목록의 후속 요약은 저장된 열린 업무의 질문 상태와 미적용 관측 후보만 보여주며 현재 AI 검토·원천/침해·적용 효과를 재확인한 집계가 아니다. [관측 개선 계약](../03-design/OBSERVATION_REVIEWED_FEEDBACK_2026-11-28.md)을 따른다. 원복은 이 선택 연결을 해제하고 기존 후보·업무·초안·검토를 보존한다.

### 선택적인 자산 수집 시점 실행 정보

`asset_runtime_observations`는 기본 null이다. 신뢰된 로컬 운영자가 `{ "path": "C:/OPERATOR_PRIVATE/host-runtime-manifest.private.json", "sha256": "검토한 파일 SHA256" }`를 선택하면 이미 확보한 수집 영수증만 읽는다. 이 설정은 SSH 수집·명령·설치·모델·계정/권한·reader 기간 연장을 실행하지 않는다. manifest는 `schema_version=1`, `entries` 목록이며 각 entry는 `root`, 상대 경로/길이/SHA의 `receipt`, 명시적6필드 `expected_subject`, 선택적인 대상 업무 목록 `observation_work_ids`를 가진다. 경로는 HTTP에서 등록하지 못한다. 정확한 계약은 [수집 시점 실행 정보](../03-design/ASSET_RUNTIME_OBSERVATION_2026-11-29.md)를 따른다.

주석은 원 자산 context·보존 AI와 별개다. 모든 출처(all)의 등록 context SHA에 결속하고 measured/all 화면에서만 표시한다. 다른 출처 필터의 SHA를 임의 변환하지 않으며, 서버가 별도로 반환한 `asset_runtime_registry_context_sha256`과 대조한다. 선택 관측 업무에는 명시한 ID만 연결하고 기존 업무의 AI 입력을 자동 변경하지 않는다. 새 입력의 H1은 수집 당시 VM/SSH/boot/서비스·패키지·매핑된 파일 근거이며 사건 시점/현재 신원·CVE 영향·패치·침해 증명이 아니다. 기존 초안이 새 주석을 읽었다고 표시하지 않는다.

원천 pin·신원·등록 context가 다르면 이 주석만 UNAVAILABLE로 두고 다른 관제·업무·원 보고서는 유지한다. 기본 실행은 여전히 모델을 시작하지 않는다. 원복은 이 선택 설정을 null로 두고 표준 실행기를 재실행하며 영수증·업무·초안·FAIL을 보존한다. [실행 기록](ASSET_RUNTIME_OBSERVATION_EXECUTION_2026-11-29.md)은 실제 확인 범위와 미확인 사항을 구분한다.

과거 사건을 읽는 `console_data.py`는 정식 원장 갱신과 독립적인 [과거 원장 사본](../../evidence/EV-REPO-031/runtime-gates-before.json)의 기존 SHA를 유지한다. 현재 정식 gate는 [최신 원장](../../evidence/runtime-gates.json)에서 확인한다. 과거 사본의9/5를 최신 결과로 표시하거나 최신10/4를 과거 사건/AI 입력에 소급하지 않는다.

### 선택적인 로컬 AI 차단 이력

`inspection_audit_log`는 기본 null이다. 필요한 운영자는 기존 `private_data_directory` 안의 private 부모 디렉터리와 ACL을 확인하고 절대 파일 경로를 선택한다. 최초 읽기는 파일을 만들지 않는다. 사건·자산·관측의 입력/출력 차단에서 원문 없는 제한된 주석을 기록하고, 재시작 후 해당 대상의 최근10건만 기존 AI 화면·보고서로 읽는다. 과거 요청 이력과 현재 초안 검사·AI 검토·운영 승인은 별도다. 빈 이력은 안전 판정이 아니다.

명시한 이력이 손상되거나 보존되지 않으면 새 AI 생성을 막고 기존 관제·업무·보고서는 제공한다. 원문·토큰 복원 맵·민감 예외를 이관하거나 자동 재시도/순환 삭제하지 않는다. 로컬 hash 연결·파일 fsync는 WORM/SIEM 감사나 전원 장애 내구성 인수가 아니다. 원복은 AI 생성을 비활성화하고 이력·기존 초안·실패를 보존하는 방식이다. [설계](../03-design/AI_INSPECTION_HISTORY_2026-11-29.md)와 [실행 범위](AI_INSPECTION_HISTORY_EXECUTION_2026-11-29.md)를 따른다.

### 명시적인 CLI 소유 모델 옵션

새 관측 AI 초안 생성이 필요한 운영자는 기본 host 설정과 별도로 private 모델 JSON을 선택한다. [loader](../../dashboard/host_model.py)가 받는 실제 키는 아래 네 개뿐이다. 아래 경로는 placeholder이며 운영자가 준비한 기존 private 디렉터리로 바꿔야 한다. endpoint·모델·실행 파일·cache·credentials를 이 JSON에 추가하지 않는다.

```json
{
  "schema_version": 1,
  "output_directory": "C:/OPERATOR_PRIVATE/model-receipts",
  "review_directory": "C:/OPERATOR_PRIVATE/observation-briefings",
  "max_generate_requests": 1
}
```

`output_directory`는 소유 runtime 세션의 private 영수증 보존 위치이고 `review_directory`는 관측 업무별 초안·상태·로컬 review 저장 위치다. 같은 cache를 재사용하려면 host의 `observation_briefing_directory`와 같은 review 디렉터리를 선택한다. 재시작 후 모델 없이 읽으려면 host 설정에 그 디렉터리를 유지하고 `--model-config`는 생략한다. 디렉터리의 기존 ACL과 자료를 보존하며 경로를 HTTP에 노출하지 않는다.

```powershell
python scripts/run_soc_console.py --config C:\OPERATOR_PRIVATE\soc-console.private.json --model-config C:\OPERATOR_PRIVATE\model.private.json
```

이 명시 옵션은 HTTP serving 전에 기존 [owned runtime](../../analyzer/ai/providers/owned_runtime.py)으로 승인 Qwen2.5 7B Q4_K_M·Ollama0.33.3·8K를 시작한다. 모델/실행 파일/cache pin·자원·loopback listener·정확한 프로세스 소유권 검사를 재사용하고 새 다운로드·다른 서버 채택·요청 시 모델 기동·자동 재시도를 추가하지 않는다. 모델 옵션을 주지 않으면 이 기동 경로를 실행하지 않는다. 시작/연결 실패는 AI만 UNAVAILABLE로 두고 기존 Core 관제·보존 업무를 계속 제공한다.

`max_generate_requests`는 이 CLI lifetime 전체에서1~32의 유한한 native generate 예산이다. 예시1은 요청1회이며 사용자 클릭마다 새로운 모델 세션을 여는 설정이 아니다. 요청 전 원자적으로 예약하며 실패한 dispatch도 소비한다. 업무별 cache 시도 한도8은 별도다. 잔여 예산0·provider 비활성·cache 불가용이면 새 생성은 불가하지만 보존 초안·검토·업무 읽기는 유지한다. ACTIVE 서버 상태, 실제 generation_available, 예산과 당시 model_executed를 같은 값으로 해석하지 않는다.

사용자는 관측 업무에서 명시적으로 생성하고 한국어 관측 요약·근거·미확인 사항·조사 질문을 읽은 뒤 ACCEPT/REJECT를 로컬 자기기재로 남긴다. ACCEPT는 AI 초안 검토이며 원천 실측 승인·침해 판정·운영 조치 승인이 아니다. 같은 원천/입력/초안/검토에 결속된 질문만 기존 업무·보고서로 연결한다. 실패한 초안을 성공 표시하거나 자동 재생성하지 않는다.

auth의 [V2 근거 역할 계약](../03-design/AUTH_BRIEFING_GROUNDING_2026-11-29.md)은 요약/연결 확인 질문을 원천 역할 선택으로 제한하고 추가 조사 질문만 모델이 작성한다. 작성 방식을 화면과 보고서에 표시한다. INPUT_CHANGED는 이전 입력의 온전한 초안/검토 보존, PREVIOUS_GENERATION_FAILED는 실패 head와 현재 성공 초안 없음을 뜻한다. 둘 다 원천 장애·안전 판정과 별개이며 명시적 새 생성과 기존 유한 예산을 요구한다. [실행 기록](AUTH_H1_BRIEFING_EXECUTION_2026-11-29.md)의 native3건은 FAIL이며 최신 V2의 native 품질은 미인수다.

모델 비활성/실패 중에도 auth의 기존 `next_questions`를 **고정 조사 안내 · 모델 사용 안 함**으로 읽고 다음 조사 입력에 담을 수 있다. 자동 저장·AI 채택·증거 등록은 없으며 분석가가 기존 기록 사유와 업무 저장을 사용한다. [실제 개정/다운로드](MANUAL_OBSERVATION_GUIDE_EXECUTION_2026-11-29.md)는 원천/AI/판정을 유지한 수동 조사 흐름이고, AI ACCEPT가 필요한 질문·후보 조건을 대신하지 않는다.

CLI 종료 시 provider callback과 예산을 닫고 해당 CLI가 소유한 서버만 정리하며 세션 환경/관측 설정을 복구한다. 다른 모델 프로세스를 종료하지 않는다. 정리가 불확실하면 CLEANUP_UNVERIFIED와 고정 오류/실패 종료를 남긴다. cache·review·원천·실패 영수증은 삭제하지 않는다. 이 옵션과 보존 읽기/검토/보고서 연결의 native 실행 PASS는 별도 후행 기록을 확인해야 하며 이 운영 지침 자체가 PASS 증거는 아니다.

## Wazuh

표준 배포 소스는 [wazuh/docker/docker-compose.yml](../../wazuh/docker/docker-compose.yml), 호환 진입점은 같은 소스를 include하는 `infrastructure/docker/docker-compose.wazuh.yml`이다. [배포 지침](../../wazuh/docker/README.md)을 따른다.

Manager의 새 웹 decoder/rule과 `wazuh/config/local_internal_options.conf`를 개별 read-only bind로 선언한다. 후자는 vendor 설정을 유지하고 `analysisd.decoder_order_size=512`만 override한다. 실제 Suricata stats 표본504필드를 수용하기 위한 한정 변경이며 모든 미래 JSON을 보장하지 않는다. Agent 수집 범위를 줄이거나 stats 원문·과거 오류를 삭제하지 않는다.

기존 스택은 실제 Compose project·원래 private env/override·volume·mount·이미지/포트/네트워크를 읽고 같은 값임을 확인한 뒤 변경한다. private 값을 치환한 전체 Compose 출력을 공개하지 않는다. 새 Manager bind3개 외에 예상 밖 차이가 있으면 적용하지 않는다. 현재 구성 사본과 native 검사 후 Manager만 `--no-deps --no-build --pull never`로 적용하며 Indexer/Dashboard를 재생성하지 않는다. 새 빈 volume의 초기 구축과 기존 volume을 유지한 재생성의 확인 범위를 구분한다.

원복 시 직전 Compose source와 원래 local options bytes/권한·원래 mount를 사용한다. 새 bind를 빼면 기존 volume 파일이 다시 드러나므로 파일 내용과 키를 실제 대조한다. `down -v`, prune, VM/volume 삭제나 vendor 파일 교체를 원복 수단으로 쓰지 않는다.
