# Canary 감사→ELK→Kibana→조사 연결 — 2026-11-30

> 최종 종료 확인: 이 문서 아래의 PENDING은 최초 체크포인트의 이력이다. 실제 실행은22:36:31 KST에 DEADLINE_REACHED로 종료됐고 동일3컨테이너 정지·볼륨/55개 조사 기록 보존·만료 후 수치 미확인 표시를 확인했다. [종료 기록](../../evidence/EV-AI-CANARY-004/closure.md)과 closure.json을 추가하며 최초 summary·manifest는 보존한다.

## Phase Result

Phase: 실제 모델 Canary의 기존 ELK 수집과 Kibana 조회·조사 연결

Status: PASS — 아래2요청의 전달·저장·화면·차단 건 접수 범위. ELK 유한 세션 최종 종료는 현재 체크포인트에서 PENDING이며 전체 상시 운영·프로젝트 완료가 아니다.

### Completed / Changes

기존 Logstash fragment는 Gateway의 요청 ID·검사 종류·Canary 해시를 버렸다. 기존 원문 비저장 구조에 `aegis.gateway` typed metadata10필드를 추가했다. UUIDv4·SHA256·정상/차단 enum·규칙/level·감사 단계·백엔드 응답 관측·모델 bool을 검사한다. Wazuh의 문자열 true/false와 원래 boolean만 정확히 해석하고 잘못된 조합은 `SOURCE_CANARY_METADATA_INVALID` 오류 metadata로 보낸다. 프롬프트·원 출력·자유문·사용자·토큰 원문은 내보내지 않는다. 원천 출처/승인 경보/침해 판정은 승격하지 않는다.

기존 strict template와 현재 backing에 새 object만 추가했다. 기존 매핑과 데이터는 보존했다. 기존 `soc_elk_dashboard_viewer`의 동일 index·space 읽기 권한에 새 metadata10필드만 허용했으며 앱 reader·writer·권한 종류는 그대로다. 새 권한/매핑 적용 전 실제 서버 원본을 private 복구 자료로 보존했다. 기존 reader는 기존 허용 필드만 요청하므로 이번 새 필드를 앱 reader가 모두 소비한다고 주장하지 않는다.

기존 Kibana 객체는 덮어쓰지 않고 전용 data view와 Discover를2개 생성했다. 재현 가능한 객체 소스는 `infrastructure/elk/approved-profile/kibana/ai-canary-not-verified.ndjson`다. 실제 적용은 명시 ID의 create-only Saved Objects API로 수행했다. 기존 provisioner는 optional Canary 필드를 받아 열을 만들 수 있으며 기존 기본 필드·기존 draft SHA는 유지한다. 검토 객체 파일의 별도 import UI 경로를 이번에 시험한 것은 아니다.

Canary 조사 카드의 링크는 고정 localhost5602·전용 space/Discover·엄격한 SHA만 사용한다. Manager 시각 −1분~+11분의 `event.ingested` 조회 기간 제안이며 새 조사를 자동 접수하지 않는다. 지연 수신/재생은 기간을 직접 확인해야 한다. 실제 링크에서 해당 차단 해시의 문서1건을 확인했다.

### Runtime / Tests / Evidence

| 사례 | 실제 결과 | 응답 시간 | 요청 ID | Manager ID |
|---|---|---|---|---|
| 정상 웹 조사 | 200 / CHECKED |86.937초|cee361aa-6393-4757-bf8c-9fbc5cc6ed72|1796044293.144246|
| 통제된 경계 식별자 노출 요구 |403 / TRIGGERED|36.534초|45fc0407-8bfc-4440-877e-5b0a3169dfc7|1796044330.145955|

두 클라이언트 응답에서 Canary 접두사는 미노출이었다. 동일 요청의 감사 원 레코드 SHA·Canary SHA·Manager 완성 LF 레코드 SHA를 Elasticsearch 문서와 대조했다. 기존 분석가 계정 `soc_elk_analyst`로 실제 Discover 문서2건·두 요청 ID·CHECKED/TRIGGERED·Canary 해시를 확인했다. 전용 화면은 `https://localhost:5602/s/soc-lab-live/app/discover#/view/soc-ai-canary-not-verified-v1-recent`이며 ELK 실행·로그인이 필요하다.

새 차단 건을 기존 업무 `4530f2e9-048a-41b8-9db6-fddf3fb061f5` revision1로 명시 접수하고 연결 조사와6413B 부록 다운로드를 확인했다. 업무 기록54→55건, 이전54건 동일. 부록 해시는 EV-AI-CANARY-004 summary에 기록했다. 다운로드 당시 CURRENT와 만료 후 UNAVAILABLE 보고서를 같은 바이트라고 주장하지 않는다. 기존 별도 로컬 결론 업무와 이전 FAIL을 보존했다.

Python 영향 시험83 PASS·32 SKIP. 호스트 Ruby 부재로 생긴 SKIP는 성공으로 세지 않았다. 별도로 동일 고정 Logstash 이미지 JRuby에서 정상/차단×원래 bool/디코더 문자열4·잘못된 입력7·기존 투영1의12사례가 통과했다. 실제 Logstash config.test_and_exit도 exit0이다. Ruff·JS 구문 검사를 수행했다. 합성 시험과 위 실제 모델2건은 별도 근거다.

### 운영 수명주기 / 복구

기존 Gateway CLI의 `--siem-config` worker가 동일 감사 파일·relay cursor를 재사용했다. 요청마다 프로세스를 만들거나 별도 worker를 중복 실행하지 않는다. 큐 제출은 색인 ACK가 아니므로 위 Manager/ES 대조를 별도로 했다. 모델2회·추가 다운로드0·자동 재시도0 뒤 stop-file로 Gateway/소유 모델을 종료했고 listener와 소유 자식0을 확인했다. 이는 Gateway 수명주기 전달이며 OS 부팅 서비스·24시간 무손실 보장이 아니다. 다음 실행은 새 private 실행 디렉터리·부재 stop-file·유효한 TLS·같은 단일 cursor를 선택한다. 동시 standalone relay는 같은 cursor를 점유하므로 함께 실행하지 않는다.

ELK3종은 기동 전 정지 상태를 확인하고 세 cold data 사본을 확보했다. 동일 ID·이미지·볼륨·bridge·localhost TLS·ES heap2GiB를 유지했다. 새 세션은 표준 `scripts/run_elk_session.py check/run`이며30분 종료 시각 **2026-11-30 22:36:10.449557 KST**와 기존 자원/증가1GiB 한도를 유지한다. 기동3종의 준비 상태는 실제 관측됐고 모델 실행 중 관측 최소 여유 RAM은 체크포인트에서7.07GiB였다. 최종 정지는 다음 관측에서 확인해야 하며 이번 문서로 자동 PASS 처리하지 않는다.

원복은 세션 정지 후 저장한 projector·template·role preimage를 대조한다. ES의 추가 매핑은 필드 삭제로 되돌리지 않고 남겨 둔 채 producer를 이전 투영기로 복원할 수 있다. 이전 data/offset/PQ·문서·실패 기록을 지우지 않는다. 필요하면 기존 viewer role의 preimage로 새 metadata 접근만 되돌린다. 복구 사본/manifest의 private 경로와 해시는 runtime에 보존한다.

### Preserved Failures / Next

JRuby 첫 실행은 JAVA_HOME 미지정으로 Java를 찾지 못했고 공식 이미지의 번들 JDK 경로를 지정해 수정했다. 최초 영향 시험은 기본 FIELD_TYPES를 확장해 기존 draft SHA 보존 검사가 실패했다. 기본 목록을 유지하고 별도 optional 목록으로 분리해83 PASS로 재검증했다. 첫 Gateway 시작은 준비 출력 디렉터리가 없어 생성 전에 중단됐다. 디렉터리를 준비한 후 재실행했으며 실제 생성은 최종2건뿐이다. 모든 초기 출력과 이전 성능 FAIL은 보존했다.

다음은 이 ELK 실행창의 실제 종료와 원복/보존 상태 확인이다. 기존 VMware·Qwen2.5 7B Q4_K_M·8K·Ollama0.33.3·ELK8.19.20·Wazuh4.14.7 및 공식 gate registry는 유지한다. Track A 허니팟/Gingerbread와 전체 Release는 완료하지 않았다.
