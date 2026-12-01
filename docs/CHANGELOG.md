# Execution & Verification Changelog (Archived from README.md)

# 🛡️ Aegis SOC Detection & Monitoring Lab
### Dual-IDS (Suricata 8 & Snort 3), Wazuh SIEM, VMware Workstation 3-Zone Lab & AI-Assisted Investigation

> **ELK 표준 실행·웹 조사 연결 (2026-11-30):** [표준 실행기](docs/04-deployment/STANDARD_ELK_SESSION.md)의 실제 기동·기한 종료와 [최신 웹 경보의 조사·보고서 연결](docs/04-deployment/ELK_WEB_INVESTIGATION_EXECUTION_2026-11-30.md)을 확인했습니다. 원복 실패를 복구 성공으로 덮은 판정은 [BLOCKED로 정정](docs/04-deployment/ELK_RESTORE_AND_RESULT_CORRECTION_2026-11-30.md)했고 이전 FAIL을 보존했습니다. 후행 운영 기한은 당일16:03 KST로 유지하며, 원천 NOT_VERIFIED·침해 UNRESOLVED·정식10 PASS/4 BLOCKED는 그대로입니다. 아래 항목은 이전 시점의 기록입니다.

> **ELK 실시간 화면·조사 연결 (2026-11-30):** 새 정상 인증5문서가 Kibana의60초 자동 갱신에 반영되고, 수집기 누계·기존 조사·보고서로 이어지는 것을 확인했습니다([운영 기록](docs/04-deployment/ELK_SOC_BOUNDED_OPERATION_2026-11-30.md)·[조사 근거](evidence/EV-ELK-006/metadata.md)). 당일 운영 세션 기한은16:03:12 KST이며 자원 중단 한도를 적용합니다. 원천 NOT_VERIFIED·침해 UNRESOLVED·정식10/4를 유지하고, 무해 IDS 사례·선택 재시작 보존 범위는 후속 확인 중입니다. 아래11월29일 항목은 당시 실행 이력입니다.

> **ELK 첫 실측 연결 (2026-11-29):** 승인8.19.20 3종과 전용 bridge를 적용해 Manager 경보5개→Logstash→ES의 SHA·ID·시각·원 규칙 일치, 제한 reader/FLS, Kibana8객체를 확인했습니다([실행](docs/04-deployment/ELK_SOC_ACTIVATION_EXECUTION_2026-11-29.md)·[ELK001](evidence/EV-ELK-001/metadata.md)). 초기 관측 종료로 새3서비스는 정지했고 볼륨은 보존했습니다. source NOT_VERIFIED·침해 UNRESOLVED·이전 FAIL·정식10/4를 유지하며 실제 화면·업무 접수·지속 운영은 미인수입니다.

> **C2 운영 규칙 반영 (2026-11-29):** 검토된2649B C2 파일과 YAML 경로 한 항목을 기존 Sensor에 반영했습니다. 전체 구성 검사·동일 PID1605의 단회 SIGUSR2·52609/failed0/skipped0·원래 guard6조건·SSH 종료를 확인했습니다([실행](docs/04-deployment/C2_LIVE_DEPLOYMENT_EXECUTION_2026-11-29.md)·[SURI018](evidence/EV-SURI-018/metadata.md)). 이는 배포 한정 PASS이며 실제 대상 SID 양성·C2 EVE→Wazuh·침해/E2E는 미확인입니다. 첫 apply02의 변경 전 BLOCKED와 경고·이전 FAIL·정식10/4는 보존합니다.

> **인증 V2 실모델·자산 영향 조사 연결 (2026-11-29):** 이전3 FAIL을 보존하고 새 인증 V2 단일 출력을 실제 생성·로컬 채택한 뒤 모델 없이 UNKNOWN2·개정3·19590B 동일 보고서를 확인했습니다([실행](docs/04-deployment/AUTH_V2_NATIVE_EXECUTION_2026-11-29.md)·[INTEL026](evidence/EV-INTEL-026/metadata.md)). 별도 미확인 Debian의 현재 실행 버전 근거 부족은 기존 업무 개정4·77981B 보고서로 연결했습니다([실행](docs/04-deployment/ASSET_IMPACT_WORK_GUIDE_EXECUTION_2026-11-29.md)·[INTEL027](evidence/EV-INTEL-027/metadata.md)). source/영향/침해·조치 승인·범용 모델 품질/Release는 별도이며 승인 구조·버전·원 FAIL·정식10/4는 유지합니다.

> **C2 단정 수정·후보 검토 대조 (2026-11-29):**100104의 같은 조건/level13을 유지하고 실행·침해 확정과 포괄 MITRE를 제거했으며 한국어 오해석도 수정했습니다([실행](docs/04-deployment/C2_INDICATOR_CLASSIFICATION_EXECUTION_2026-11-29.md)·[WAZUH013](evidence/EV-WAZUH-013/metadata.md)). 기존 후보1건은 작성 당시 UNKNOWN 답2개·문단 미지정/앱 제안·같은 핀 다운로드를 연결하고 원14933B를 보존한17504B 보고서를 실제 확인했습니다([실행](docs/04-deployment/CANDIDATE_REVIEW_SNAPSHOT_EXECUTION_2026-11-29.md)·[INTEL025](evidence/EV-INTEL-025/metadata.md)). 실제 C2/침해·후보 적용·모델 품질/Release는 별도이며 원 후보/업무/AI·이전 FAIL·정식10/4를 유지합니다.

> **AI 실패 중에도 이어가는 수동 조사 (2026-11-29):** auth의 고정 조사 안내를 기존 다음 조사 입력·명시 업무 저장·보고서에 연결했습니다. 실제 업무 개정2/WAITING·11290B 동일 다운로드·원15records/기존 AI와 다른 보고서 보존 및104개 영향 검사를 확인했습니다([실행 기록](docs/04-deployment/MANUAL_OBSERVATION_GUIDE_EXECUTION_2026-11-29.md)·[INTEL024](evidence/EV-INTEL-024/metadata.md)). 이는 원천 승인·AI 채택·사건 판정·조치 승인이 아니며 기존 인증 AI FAIL을 유지합니다.

> **인증 빈도 오분류의 실제 운영 수정 (2026-11-29):** 검토된 중립100103과 비활성100110/100111을 정식 소스와 기존 Manager에 반영했습니다. native 구성 검사·필수 daemon10개/Agent001·002·key/설정 보존, 영향80개와 합성 분류7입력을 확인했습니다([실행 기록](docs/04-deployment/WAZUH_AUTH_SOURCE_DEPLOYMENT_2026-11-29.md)·[WAZUH012](evidence/EV-WAZUH-012/metadata.md)). 새 실제 인증/EVE→Indexer 경로·전체 상관·100104·AI 품질은 이 결과와 별개이며 이전 FAIL·승인 버전·정식10/4를 유지합니다.

> **인증 AI 의미 실패·저장 차단 (2026-11-29):** 승인 모델의 실제3회 출력은 인증 필드/주소 역할 오류로 모두 FAIL입니다. 첫2건은 UI 기각·동일 보고서로 보존했고3번째는 후검증이 저장 전에 차단했습니다. 최신 V2는 요약·연결 질문의 원천 역할 선택과 모델 작성 추가 질문을 구분하며188개 영향 검사를 통과했으나 native 품질은 미검증입니다([실행 기록](docs/04-deployment/AUTH_H1_BRIEFING_EXECUTION_2026-11-29.md)·[INTEL023](evidence/EV-INTEL-023/metadata.md)). 표준 관제는 모델 없이 실패 상태와 기존 업무를 제공하며 원 판정·이전 FAIL·승인 버전·정식10/4는 유지합니다.

> **수집 시점 자산 실행 정보 (2026-11-29):** [표준 관제](http://127.0.0.1:8878/#work)에 Victim의 VM/SSH/boot/SSHD·설치 패키지·매핑 파일 근거를 연결했습니다. 기존 보고서/AI/15업무records를 유지하고 과거 원장 pin으로 인한 조회503을 복원했습니다([실행 기록](docs/04-deployment/ASSET_RUNTIME_OBSERVATION_EXECUTION_2026-11-29.md)·[INTEL022](evidence/EV-INTEL-022/metadata.md)). 수집 시점 카드·보고서와204개 영향 검사 범위이며 현재/사건 시점 신원·CVE/패치/침해·새 모델 품질은 미확인입니다. 모델/운영 조치0, 승인 구조·버전·이전 FAIL·정식10/4 유지.

> **현재 정식 최소조건 (2026-11-29): 10 PASS / 4 BLOCKED.** 기존 SYN1/진단3의 동일 Wazuh 화면 대조가 이미 확보돼 있어 오래된 로그인 대기 사유를 닫았습니다. 기존9개 entry와 관측 시각·FAIL은 그대로 유지했습니다([현재 gate 범위](docs/05-testing/MASTER_GATE_STATUS_2026-11-29.md)·[REPO031](evidence/EV-REPO-031/metadata.md)). 이는 해당4문서의 SIEM 최소조건만 인정하며 전체 조사·튜닝·E2E·포트폴리오/Release는 미완료입니다. 아래9/5 표기는 각 과거 실행 시점의 이력입니다.

> **실제 인증 결과의 관제·조사 연결 (2026-11-29):** [표준 조사 업무](http://127.0.0.1:8878/#work)에 Agent002 auth.log/sshd의 Wazuh 분류·계정 가명·자산 후보·보고서를 연결했습니다. 실제 정상→단일 실패→정상의3행을 원 auth.log/Manager와 대조하고 실패1건의 접수·TTL 거부·표준 재실행·8350B 동일 다운로드를 확인했습니다([실행 기록](docs/04-deployment/AUTHENTICATION_OBSERVATION_EXECUTION_2026-11-29.md)·[INTEL021](evidence/EV-INTEL-021/metadata.md)). 초기 보고서 시점 비교 FAIL과 구버전 프로세스의 업무503을 보존하고 전환 절차를 보완했습니다.310개 영향 검사 통과, 기존14records/AI/웹 보고서·승인 구조/버전·정식gate9/5 유지. 원천 미검토·침해 미확인이고 새 모델/조치0이며 전체 인증 catalogue·Release는 미인수입니다.

> **일일 조회 안내·웹 로그 조사 접수 (2026-11-29):** [표준 관제](http://127.0.0.1:8878/#work)에 reader 기한·정확한 UTC index/KST 날짜 안내와 Agent002 웹 정보 기록의 조사 접수를 연결했습니다. 실제 HEAD1건의 journal→Manager→수집 UI→업무/자산 후보·보고서·중복·60초 만료 거부·표준 재실행 보존을 확인했습니다([실행 기록](docs/04-deployment/SERVICE_OBSERVATION_EXECUTION_2026-11-29.md)·[INTEL020](evidence/EV-INTEL-020/metadata.md)). 원천 NOT_VERIFIED·침해 UNRESOLVED이며 Indexer 문서·현재 신원/영향은 미확인입니다. 기존13records·AI/후보·승인 구조/버전·이전 FAIL·정식 gate9/5를 유지했고 모델/운영 조치0입니다. 다음은 실제 인증 로그의 조사 연결과 확인 가능한 자산 영향 근거입니다.

> **검토 답변→플레이북 개선 후보 연결 (2026-11-29):** 실제 관측 업무의 저장 UNKNOWN2를 같은 AI 검토·답변·개정·고정 보충문서에 결속한 PLAYBOOK_UPDATE 후보1건으로 연결했습니다. 중복 방지·14,933B 동일 보고서/기존13,395B prefix·플레이북 다운로드·표준8878 재시작 보존을 확인했고, [관제 화면](http://127.0.0.1:8878/#overview)에 저장 질문4/미확인3/근거 기록1·관측 후보1과 후속 업무 이동을 표시했습니다([실행 기록](docs/04-deployment/OBSERVATION_FEEDBACK_EXECUTION_2026-11-29.md)·[INTEL019](evidence/EV-INTEL-019/metadata.md)). 이는 저장 상태와 미적용 제안이며 현재 원천/침해·운영 적용·튜닝 성공 집계가 아닙니다. 모델 호출·규칙 변경·자동 조치0, 기존 원문/검토/13업무records·승인 구조/버전·이전 FAIL·정식 gate9/5를 유지했습니다.

> **관측 인텔리전스→실제 AI 조사 연결 (2026-11-28):** [표준 조사 업무](http://127.0.0.1:8878/#work)에 등록 자산 후보·관련 과거 사례·근거/미확인 사항과 승인 모델의 한국어 초안을 연결했습니다. 실제 INFO 관측1건으로 모델 생성1회→별도 로컬 검토/수정 의견→UNKNOWN 질문2개 저장→13,395B 동일 보고서→모델 없는 재실행을 확인했습니다([실행 기록](docs/04-deployment/OBSERVATION_INTELLIGENCE_EXECUTION_2026-11-28.md)·[INTEL018](evidence/EV-INTEL-018/metadata.md)). 현재 자산 신원·취약점 영향·침해는 미확인이며, Debian/patch 자료나 과거 판정을 현재 관측에 합치지 않습니다. 기본 콘솔은 모델을 시작하지 않고 보존 초안을 읽습니다. 승인 VMware/모델/고정 버전·기존 FAIL·정식 gate9/5를 유지하며 다음은 조사 결과의 플레이북·탐지 개선 후보 연결입니다.

> **현재 관제→조사 접수 연결 (2026-11-28):** 표준8878 콘솔에 명시적 읽기 전용 reader와 미검토 수신 목록·시간/규칙/Agent 그래프를 연결하고 현재 관제를 기본으로 바꿨습니다. 실제 정상 웹 INFO1건을 UI에서 로컬 조사 업무로 접수했고, 중복 접수의 동일 업무 반환·4175B 보고서 다운로드/API 일치·60초 만료 후 업무 보존/새 접수 거부를 확인했습니다([실행 기록](docs/04-deployment/OPERATIONAL_CONSOLE_INTAKE_EXECUTION_2026-11-28.md)·[INTEL017](evidence/EV-INTEL-017/metadata.md)). 원천 미검토/accepted=false/침해 미확인과 기존 사건·AI 검토·업무 이력을 유지합니다. 오늘 index의 CORE23개 읽기만 명시 구성했으며 검토 종료는2026-11-29 09:00 KST입니다. 모델 호출·탐지 규칙/VMware 변경0, 정식 gate9/5와 이전 FAIL은 유지했습니다. 다음 묶음은 새 업무의 자산 인텔리전스·승인 모델 브리핑 연결입니다.

> **JSON decoder 수정·표준 실행 전환 (2026-11-28):** 실제 Suricata stats504필드가 Wazuh 기본256한계를 넘는 원인을 재현했고, local override512 적용 후 같은 원문의504필드와 기존 alert52필드/규칙을 확인했습니다. 변경 후46.47초·실제 수신150건 증가 구간의 새 오류0, 새 정보성 웹 로그1건의 journal→Manager→Indexer→API/화면 일치를 확인했습니다([실행 기록](docs/04-deployment/JSON_DECODER_AND_STANDARD_EXECUTION_2026-11-28.md)·[WAZUH011](evidence/EV-WAZUH-011/metadata.md)). 현재 콘솔은 [표준 host launcher](scripts/run_soc_console.py), Wazuh는 [canonical Compose](wazuh/docker/docker-compose.yml)를 사용합니다. [표준 실행·배포 절차](docs/04-deployment/STANDARD_EXECUTION_AND_DEPLOYMENT.md)에 private 설정·선택 자료 실패·원복 경로를 정리했습니다. 승인 구조/모델/버전·기존 사건/검토/업무·이전 FAIL·정식 gate9/5를 유지했습니다. 미래512초과 자료·장기 부하·전체 SIEM/Release는 미인수입니다.

> **VM·Agent 복귀와 실제 웹 로그 연결 (2026-11-28):** 승인4VM을 기동하고 Sensor001·Victim002의 기존 Agent4.14.7 자동 재연결을 확인했습니다. 기존 웹 서비스의 journald→Agent002→Manager 정보 규칙100130→Indexer의 동일 문서1건→[수집 로그 화면](http://127.0.0.1:8878/#collection)을 실제 HEAD200 요청으로 대조했습니다([실행 기록](docs/04-deployment/WEB_LOG_COLLECTION_EXECUTION_2026-11-28.md)·[WAZUH010](evidence/EV-WAZUH-010/metadata.md)). 이는 정보성 수집 경로의 한정 PASS이며 침해/SQL 실행 판정·전체 수집 정상의 PASS가 아닙니다. 앞선 실제3회 FAIL·설정 시험 실패·첫 색인0건을 보존했습니다. Agent/등록키·VMware구성/버전·모델·기존 사건/AI/정식 gate9/5는 유지했고, 별도 JSON 필드 수 오류는 미해결로 기록했습니다.

> **실제 수집 로그 연결 (2026-11-28):** [수집 로그](http://127.0.0.1:8878/#collection)에 기존 Manager 운영 로그·수신 경보 메타데이터·Agent/컨테이너 상태를 명시 조회로 연결했습니다. 실제 조회25행은 보존 경보5행·시간대 미확인 운영20행이며 현재 공격 집계에 포함하지 않습니다. VMware 실행 VM0개·Sensor/Victim Agent Disconnected로 게스트 실시간 수집은 미확인입니다. [연결 계획·ELK 구분](docs/04-deployment/LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md)·[실행 기록](docs/04-deployment/COLLECTION_LOGS_EXECUTION_2026-11-28.md)·[INTEL016](evidence/EV-INTEL-016/metadata.md). 영향91검사·접근성 수정 후11검사·실제 화면 필터를 확인했고 승인 구조/버전·이전 FAIL·기존 사건/AI/업무·정식 gate9/5를 유지했습니다. 새 ELK/rsyslog 원격 포트·게스트 설정은 적용하지 않았습니다.

> **보존 서버·DB 후속 조사 (2026-11-28):** 지정 수집 범위에서 해당 요청의 access/DB 감사로그를 찾지 못했습니다. 과거 서비스·요청 전 리스너 단서를 추가해 [업무](http://127.0.0.1:8878/#work)를 WAITING/revision8로 기록하고 [보충 절차2](playbooks/supplements/03_web_server_db_followup_2026-11-28.md)에 반영했습니다([실행 기록](docs/04-deployment/SERVER_DB_FOLLOWUP_EXECUTION_2026-11-28.md)·[INTEL015](evidence/EV-INTEL-015/metadata.md)). SQL 실행·침해는 미확인입니다. 영향97검사·실제 표시/다운로드를 확인했고 승인 구조/버전·원 판정/AI·이전 FAIL/EV014·정식 gate9/5는 유지했습니다.

> **조사 답·플레이북 환류 (2026-11-28):** 질문2건을 실제 PCAP/EVE로 대조해 [원본 업무](http://127.0.0.1:8878/#work)와 기존 개선 후보·[플레이북 보충](playbooks/supplements/03_web_reviewed_questions_2026-11-28.md)에 연결했습니다([실행 기록](docs/04-deployment/REVIEWED_QUESTION_ANSWERS_EXECUTION_2026-11-28.md)·[INTEL014](evidence/EV-INTEL-014/metadata.md)). 두 요청의 method/path/q는 같고 lab표식·시각만 다릅니다. SQL 실행·침해는 서버/DB 근거 부족으로 미확인입니다. 업무WAITING/revision7, 기존 후보applied=false·원 판정/AI·승인 구조/버전·이전 FAIL·정식 gate9/5 유지.

> **AI 질문→조사 체크리스트 (2026-11-28):** [업무 화면](http://127.0.0.1:8878/#work)에 채택된 새 웹 질문2건의 조사 상태·분석가 답·기존 근거 인용과 별도 저장/보고서를 연결했습니다([실행 기록](docs/04-deployment/AI_QUESTION_CHECKLIST_EXECUTION_2026-11-28.md)·[INTEL013](evidence/EV-INTEL-013/metadata.md)). 영향201통과/1제외와 분리 사본의 실제 화면·저장·재조회·다운로드 흐름을 확인했습니다. 원본 종료 업무·원 판정/AI 검토·승인 구조/버전·정식 gate9/5는 유지하며, 근거 기록을 새 실증·침해 판정·조치 승인으로 표시하지 않습니다.

> **GUI 대상 재검색 (2026-11-28):** [컴퓨터 유즈 검색](docs/04-deployment/DEBIAN_COMPUTER_SEARCH_2026-11-28.md)에서도 Debian/brief 컨테이너는 일치하지 않았고 Bookworm 이미지2개는 Unused였습니다. soc-victim은 Powered off로 관측했으며 원 Debian 자산과의 신원 연결·현재 OpenSSL 관측은 미확인으로 유지합니다. Docker GUI 개방에 따른 엔진 자동 기동은 기록하고 VM 전원·버전·원 판정/AI·이전 FAIL은 유지했습니다.

> **Debian 현재 신원 조회 (2026-11-27):** [읽기 전용 수집 경로·runtime 조회](docs/04-deployment/DEBIAN_CURRENT_IDENTITY_EXECUTION_2026-11-27.md)는 원 inventory/DB의 내부 연결을 확인했지만 현재 동일 대상의 endpoint·장비 신원을 확인하지 못했습니다. 현재 loaded OpenSSL 버전/시각은 미수집이며 영향은 미확인입니다. 기존 제품 코드·승인 구조/버전·원 기록·이전 FAIL·정식 gate는 유지합니다.

> **Heartbleed 원천 대조 (2026-11-27):** CVE-2014-0160의 패키지/전체 버전·원 관측 시각·생산자 판정을 [자산 카드](http://127.0.0.1:8878/#assets)·AI 참고 주석/보고서에 연결했습니다([실행 기록](docs/04-deployment/HEARTBLEED_SOURCE_IMPACT_EXECUTION_2026-11-27.md)). 원천은 수정 기준 충족 기록이지만 source 출처·현재 실행 연결이 부족해 현재 영향은 미확인입니다. 승인 구조/버전·원 AI/검토·이전 FAIL·정식 gate를 유지합니다.

> **자산 CVE·KEV 연결 (2026-11-27):** [자산 카드](http://127.0.0.1:8878/#assets)에 명시 CVE의 공개 등재·사본 미등재·자료 출처를 표시하고 AI 참고 주석/보고서에 연결했습니다([실행 기록](docs/04-deployment/ASSET_KEV_EXECUTION_2026-11-27.md)). 기존 모델 원문·검토와 자산 영향/침해·운영 승인을 구분하며 승인 구조/버전·이전 FAIL·정식 gate를 유지합니다.

> **기본값·외부 자료 정리 (2026-11-27):** 합성 IOC의 운영 판정 사용과 고정 AI-ready를 제거하고 레거시 HTTP 쓰기를 차단했습니다. [공식 스킬·CISA KEV 채택](docs/04-deployment/EXTERNAL_RESOURCE_ADOPTION_2026-11-27.md)과 [232영향 검사·실제 앱 확인](docs/04-deployment/SAFE_DEFAULTS_EXECUTION_2026-11-27.md)은 로컬 범위이며 승인 구조/버전·기존 기록·전체 gate 상태를 유지합니다.

> **새 웹 사건의 검토 기반 개선 후보 (2026-11-27):** [조사 화면](http://127.0.0.1:8878/#work)에서 web-sql-20261126-01의 실제 브리핑·최신 로컬 ACCEPT에 연결한 PLAYBOOK_UPDATE 후보1건을 등록하고 사건/업무 보고서·후속 기준으로 연결했습니다([실행 기록](docs/04-deployment/REVIEWED_WEB_CANDIDATE_EXECUTION_2026-11-27.md)·[INTEL007](evidence/EV-INTEL-007/metadata.md)). 후보는 PROPOSAL_ONLY/applied=false이며 룰 변경·재시험 결과가 아닙니다. 기존 AI 포함 보고서12,003B는 정확한 prefix로 보존했고 원 판정·AI 검토/업무 journal·승인 VMware/모델/버전·이전 FAIL·정식 gate를 유지했습니다. 영향 검사는 최신159PASS이며 최초2개 시험 대기 오류도 보존합니다.

> **조사 업무→후속 조사·개선 검토 (2026-11-27):** [업무 화면](http://127.0.0.1:8878/#work)에서 같은 원천의 다음 조사·미적용 개선 제안·향후 재시험 기준을 확인하고 ‘다음 작업에 입력’으로 기존 메모에 추가할 수 있습니다. 실제 두 업무의 연결과 미확인 자산의 명시적 메모 저장1회, 영향110검사를 확인했습니다([실행 기록](docs/04-deployment/INVESTIGATION_HANDOFF_EXECUTION_2026-11-27.md)·[INTEL006](evidence/EV-INTEL-006/metadata.md)). 검토된 후보 등록은 기존 두 사건 계약을 유지하며 새 웹/미확인 자산에 다른 사건의 ACCEPT를 적용하지 않습니다. VMware·모델/고정 버전·원 판정/AI 검토/운영 승인·이전 FAIL·정식 gate는 유지합니다. 재시험은 계획이며 실행 결과가 아닙니다.

> **조사 업무·근거 기반 우선순위 1–2단계 (2026-11-27):** [조사 업무 화면](http://127.0.0.1:8878/#work)에 명시적 등록·담당/다음 작업·상태/종료 이력·설명 가능한 조사 권고·별도 업무 보고서를 연결했습니다. 실제 보존 웹 사건1건과 출처 미확인 Debian 자산1건을 등록했고 앱 재시작 뒤2업무/6개정이 유지됐습니다. 중요도/노출은 UNKNOWN이며 미확인을 낮은 위험으로 바꾸지 않습니다. [실행 기록](docs/04-deployment/INVESTIGATION_WORKFLOW_EXECUTION_2026-11-27.md)·[INTEL005](evidence/EV-INTEL-005/metadata.md)의 한정 구현/화면 경로만 PASS입니다. 원 판정·기존 AI 검토/보고서·운영 승인·VMware/모델/고정 버전·이전 FAIL·정식 gate는 유지합니다. 현재 Wazuh 읽기 조회는 미확인입니다.

> **엔터프라이즈 실제 관제 콘솔 적용 (2026-11-27):** [실제 대시보드](http://127.0.0.1:8878/#overview)에 차콜 화면·핵심 수치·일자/규칙 막대·자산 출처 원형 그래프를 적용하고 기존 사건·자산·AI·근거·검토/보고서에 연결했습니다. 시안 JSON이 아닌 기존 검증된 API를 사용합니다. [영향170개와 실제1440/390px 경로](docs/04-deployment/ENTERPRISE_CONSOLE_EXECUTION_2026-11-27.md)·[UI009](evidence/EV-UI-009/metadata.md)은 한정 UI 인수이며 현재 수집은 미확인으로 유지합니다. 승인 VMware/모델/고정 버전·원 판정/조치 승인·정식 gate·이전 FAIL과 [UI008 이력](docs/04-deployment/FIELDBOARD_UI_EXECUTION_2026-11-27.md)은 그대로입니다.

> **새 자산 AI 신원·근거 수정 (2026-11-27):** [실행 기록](docs/04-deployment/ASSET_AI_RECHECK_EXECUTION_2026-11-27.md)에서 고정 모델의 전후 신원·정확한 기술 표기·보존 실측1사례의 실제 생성→Codex 위임 로컬 채택→동일 보고서를 확인했습니다([INTEL004](evidence/EV-INTEL-004/metadata.md)). 관측 요약·범위 설명은 실측값에서 정리한 문장 중 모델 선택이고 조사 질문은 모델 작성임을 화면/보고서에 명시합니다. [검토용 자산 화면](http://127.0.0.1:8878/#assets)에서 demo-web의 실제 초안/검토를 읽을 수 있으며 모델은 종료했습니다. 이전 INTEL003·v2–v8 FAIL, VMware·모델/런타임·고정 버전·원 판정/조치 승인·정식 gate9/5는 유지합니다. 이 한 사례의 PASS를 전체 모델/Release 인수로 확대하지 않습니다.

> **세 프로젝트 자산 연결 1–2단계 (2026-11-27):** [통합 자산 화면](http://127.0.0.1:8877/#assets)에 SOC·취약점 분석·AI 대응의 읽기 전용 결과 어댑터, 명시적 자산 연결, 출처별 카드와 보고서·AI 검토 경로를 구현했습니다. 실제 보존 자료는 SOC4사건·Debian332판정·대응1사례/제품 VEX2개입니다. Debian 회차는 **NOT_VERIFIED**라 기본 실측 집계와 AI에서 제외하고, 세 대상을 같은 서비스로 합치지 않습니다. 실제 새 자산 모델1회는 **FAIL**, 실제 자산 AI 검토/보고서 인수는 **BLOCKED**이며 원 응답과 의미 오류를 보존했습니다. 기존 사건의 실제 AI·검토 이력은 유지합니다. [실행 기록](docs/04-deployment/INTEGRATED_ASSETS_EXECUTION_2026-11-27.md)·[INTEL003](evidence/EV-INTEL-003/metadata.md). VMware·고정 모델/버전·원 판정·조치 승인·정식 gate는 변경하지 않았습니다.

> **AI 조사 브리핑 (2026-11-26):** [브리핑 화면](http://127.0.0.1:8876/#investigation)의 보존 실측에서 새 웹 사건을 열면 한국어 관측 요약·관련 사건 비교 질문·증거 확인 질문과 E1/R1/K1 근거를 읽고 채택/기각·별도 수정 의견을 같은 보고서에 남길 수 있습니다. 기존 판정은 코드가 보존하고 AI 입력에서는 분리했습니다. 고정 Qwen2.5 7B Q4_K_M/Ollama0.33.3의 **새 웹1건 근거 정합성과 실제 검토/보고서 흐름만 PASS**이며 앞선3회 FAIL을 보존했습니다. 최종 영향59검사·[실행 기록](docs/04-deployment/AI_INVESTIGATION_BRIEFING_EXECUTION_2026-11-26.md)·[AI004](evidence/EV-AI-004/metadata.md). 모델 전반의 품질·전체 Release 인수는 별도이며 VMware·모든 고정 버전은 유지했습니다. 아래 기록은 각 실행 시점의 이력입니다.

> **인텔리전스 작업대 1–2단계 (2026-11-26):** [인텔리전스 화면](http://127.0.0.1:8875/#intelligence)에서 새 실측 웹 사건을 포함한 공통 카드와 자산·행동별 관련 사건을 탐색할 수 있습니다. 보존된 사건4건/선택 경보6건을 대상으로 자산·행동 필터, 원천 시각순 이력, 연결 근거, 조사 화면 이동을 확인했습니다. [실행 기록](docs/04-deployment/INTELLIGENCE_WORKSPACE_EXECUTION_2026-11-26.md)·[INTEL002](evidence/EV-INTEL-002/metadata.md). 모델 호출·VM/버전 변경 없이 기존 판정·AI 검토 범위를 유지했습니다. 다음 개발은 이 문맥을 사용하는 AI 조사 브리핑입니다. 아래 기록은 각 실행 시점의 이력입니다.

> **새 경보의 Snort·Manager 대조 (2026-11-26):** [실행 기록](docs/04-deployment/CURRENT_CASE_SNORT_MANAGER_EXECUTION_2026-11-26.md)·[E2E008](evidence/EV-E2E-008/metadata.md)에서 `web-sql-20261126-01`의 원 정상/표식 PCAP을 고정 Snort 기본 경로로 읽어 전체 경보0/1·기타0을 확인했습니다. 같은 Manager 원행의 full_log와 EVE본문1,300B가 정확히 일치했고 기존 문서 metadata23개도 대조했습니다. **이 두 입력·새1건 범위만 PASS**이며 새 트래픽·룰/서비스/버전/권한 변경0, 소유 unit 정리·ONLINE23 유지입니다. 이전 UTF8/Snort FAIL·봉인 조사 facts·원장9/5·전체 Release BLOCKED는 그대로입니다. 아래 이전 기록은 각 관측 시점의 이력입니다.

> **현재 reader·새1건 조사 연결 (2026-11-26):** [실행 기록](docs/04-deployment/CURRENT_READER_AND_CASE_EXECUTION_2026-11-26.md)·[E2E007](evidence/EV-E2E-007/metadata.md)에서 오늘 index의 CORE23 reader와 새 정상/표식0/1·paired PCAP/EVE·동일 Wazuh1건→현재 행→14단계 보존 조사·보고서를 연결했습니다. [8874 미리보기](http://127.0.0.1:8874/)는 오늘/15분/100건·60초 유효시간과 검토 종료 **11-27 09:00 KST**를 지킵니다. 15분 밖이면 현재 목록은 비워지고 보존 실측의 `web-sql-20261126-01`에서 같은 조사를 엽니다. 해당 범위만 PASS이며 기존2index/mapping·승인 구조/버전·이전 실패·원장9/5·전체 Release BLOCKED는 유지합니다.

> **현재 native Wazuh 화면 인수 (2026-11-26):** [실행 기록](docs/04-deployment/NATIVE_WAZUH_GUI_EXECUTION_2026-11-26.md)·[SIEM005](evidence/EV-SIEM-005/metadata.md)에서 사용자가 로그인한 실제 Wazuh Discover의 SYN1·진단3·웹1을 확인했습니다. 정확한 문서/Manager ID·SID/rev·분류와 기존 full_log UTF8 hash가5/5 일치해 **해당 보존5문서의 native GUI 표시만 PASS**입니다. 진단3건의 rule.mitre 필드 부재와 화면 UTC+09:00 표시를 확인했습니다. 웹 T1190은 metadata로 보존하며 침해 성공으로 해석하지 않습니다. 새 시험 송출·배포·모델 추론0, 기존 FAIL·승인 구조/버전·원장9/5·전체 SIEM/E2E/Release BLOCKED 유지. 아래 이전 기록은 각 관측 시점의 이력입니다.

> **현재 검토→개선 환류 (2026-11-26):** [실행 기록](docs/04-deployment/INTELLIGENCE_FEEDBACK_EXECUTION_2026-11-26.md)·[INTEL001](evidence/EV-INTEL-001/metadata.md)에서 기존 웹·진단 실측과 최신 ACCEPT를 불변 개선 후보·SHA 결속 플레이북·같은 보고서에 연결했습니다. 두 사례의 실제 로컬 API/Chrome·중복 저장·새 프로세스 재열람은 이 기능 범위만 PASS입니다. [8872 미리보기](http://127.0.0.1:8872/)는 모델이 꺼진 보존 자료 조회이며 현재 수집이 아닙니다. 새 추론·규칙 배포·조치·지식 승격은0이고 원 판정·이전 FAIL·모델/VMware/고정 버전·원장9/5는 유지합니다. 소프트웨어 검사는 최초371PASS/4FAIL/1SKIP 뒤 오래된 합성 fixture4건을 수정하고 영향48검사를 통과했습니다. 전체 SIEM/ANALYSIS/TUNE/E2E/AI/Release는 BLOCKED입니다.

> **현재 진단 요약의 판정 귀속 (2026-11-26):** [진단 귀속 보완·실제 재검증](docs/04-deployment/DIAGNOSTIC_AI_ATTRIBUTION_EXECUTION_2026-11-26.md)·[AI003](evidence/EV-AI-003/metadata.md)에서 승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3을 유지하고 진단 전용 v6를 검증했습니다. 유효한 Suricata 진단 탐지·잘못된 Wazuh 정찰 분류·후속 사례 검토의 FALSE_POSITIVE 판정을 구분한 검토 서술문을 모델이 정확히 선택하는 범위는 한정 PASS입니다. 이는 자유 요약 정확도의 인수가 아니며 [v6 계약](docs/ai/DIAGNOSTIC_SUMMARY_ATTRIBUTION_V5.md)·EXACT_REVIEWED_ATTRIBUTION_SELECTION metadata로 구분합니다. v5의 잘못된 JSON·v5.1의 표제/문자 오류와 이전 AI002 FAIL·REJECT는 보존했습니다. 최종191개 로컬 회귀와 실제 API의 Codex 로컬 채택·사유 저장·journal 재조회·원 사건/모델 원문 보존·조치0을 확인했으며 인증된 사람의 승인으로 표시하지 않습니다. 웹 입력 SHA는 같고 이번 웹 추론은0입니다. 모델 서버 종료 후 [8871 단일 사례 미리보기](http://127.0.0.1:8871/)는 역사 초안 조회로 남기고 기존8870은 유지했습니다. 승인 모델·VMware·고정 버전·원장9/5는 그대로이며 **자유 요약 품질·전체 AI 기능·Release는 BLOCKED**입니다. 아래 기록은 각 실행 시점의 이력입니다.

> **이전 한국어 초안·로컬 검토 (2026-11-26):** [한국어 AI 초안·검토 구현과 재검증](docs/04-deployment/KOREAN_AI_DRAFT_REVIEW_EXECUTION_2026-11-26.md)·[AI002](evidence/EV-AI-002/metadata.md)에서 승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3으로 웹·진단을 각1회 생성했습니다. 한국어·근거 문장 선택·기법 빈 배열·위험null은 두 사례에서 한정 PASS입니다. 웹 원 요약은 근거 대조를 통과했지만 **진단 원 요약은 유효한 EVE와 분류 오류를 혼동할 수 있어 명료성 FAIL**입니다. 실제 Chrome 화면에서 웹 채택·진단 기각과 별도 수정 요약 저장·journal 재조회·원문/기존 판정 보존·조치0을 확인했습니다. 이는 사용자 위임 Codex의 자기표시 로컬 검토이며 인증된 사람의 승인이 아닙니다. [검토 계약](docs/ai/CASE_AI_REVIEW_CONTRACT.md)과 [보존 자료 검토 미리보기](http://127.0.0.1:8870/)를 연결했고, 소유 모델 서버는 종료했습니다. 미리보기는 역사 cache 조회이며 상시 모델 가용성 인수가 아닙니다. VMware·모델/IDS/SIEM 고정 버전·원장9/5를 유지하며 **전체 AI 기능·Release는 BLOCKED**입니다. 아래 기록은 각 실행 시점의 이력입니다.

> **이전 실제 모델 연동 (2026-11-26):** [지식2문서의 검토·등록](docs/04-deployment/KNOWLEDGE_REGISTRATION_EXECUTION_2026-11-26.md)·사건별 입력 준비에 이어, 사용자 C안의 [승인 ADR-019](docs/02-architecture/ADR-019-MODEL-RUNTIME-ACTIVATION.md)에 따라 Qwen2.5 7B-Instruct Q4_K_M을 유지하고 Ollama0.33.3을 제한 적용했습니다. [실제 연동 기록](docs/04-deployment/LOCAL_MODEL_INTEGRATION_EXECUTION_2026-11-26.md)·[AI001](evidence/EV-AI-001/metadata.md)의 native03에서 보존 사례2건의 실제 생성은 확인했지만, **의미 검토는 FAIL**입니다. 웹 초안은 승인된 무해 표식의 BENIGN 판정을 분류 오탐과 혼동하고 T1190을 제시했고, 진단 초안은 근거 없는 “이상 없음”과 T1046을 제시했습니다. 원 사건 검토·판정은 보존했으며 조치는 생성하지 않았고 소유 서버는 종료·cache는 보존했습니다. [REPO030](evidence/EV-REPO-030/metadata.md)의402개 로컬 회귀는 해당 코드 범위의 결과이며 실제 출력의 의미 인수를 대신하지 않습니다. **실제 AI 기능의 전체 인수와 전체 Release는 BLOCKED**입니다. VMware·IDS/SIEM 고정 버전·원장9/5와 [suricatasc의 서비스 전환 범위 차단](evidence/EV-HOST-032/metadata.md)을 유지합니다. 아래 “최신” 문단은 각 시점의 이력입니다.

> **최신 source·운영 준비 (2026-11-26):** [REPO028](evidence/EV-REPO-028/metadata.md)에서 저장소 인증 규칙을 검증한 중립 volume rev3로 반영했고85개 로컬 회귀를 확인했습니다. [HOST028](evidence/EV-HOST-028/metadata.md)·[HOST029](evidence/EV-HOST-029/metadata.md)·[HOST030](evidence/EV-HOST-030/metadata.md)은 실제 ServiceIO/SC readonly·ABI, 소유 unit 두 normal stop, critical27/패키지/PSI·host 표본 범위입니다. [HOST031](evidence/EV-HOST-031/metadata.md)에서 새 ServiceIO02의 실제 읽기와 STATE 두 값의 순수 구현도 확인했습니다. 이전 실패는 보존했고 **운영 auth 배포는0**입니다. 다음은 실제 Root admission/core/operator·primary Ref·시작 준비/복구 경계입니다. fresh 양 role VALIDATION 사본·원 EVE/Wazuh·전체 gate와 원장9/5는 남아 있습니다. 아래 이전 “최신”은 각 시점의 이력입니다.

> **최신 원문·판정 경계 (2026-11-26):** [HOST026](evidence/EV-HOST-026/metadata.md)에서 Sensor12경로·운영 원문 사본2개와 별도 저장소 사본을 읽기 전용으로 확보했습니다. [C2 수정](docs/04-deployment/C2_CLAIM_BOUNDARY_EXECUTION_2026-11-26.md)·[REPO027](evidence/EV-REPO-027/metadata.md)은 네트워크 C2/유출 분류만으로 침해를 확정하던 core/batch 경로를 미해결 후보로 교정했고 관련503개 로컬 합성 회귀를 통과했습니다. [Component 구현](docs/04-deployment/AUTH_RULE_PROMOTION_COMPONENT_EXECUTION_2026-11-26.md)·[HOST027](evidence/EV-HOST-027/metadata.md)의282fake와 실제 소유 chroot 파일 검사도 완료했지만 운영 배포·서비스 제어·실제 사건 판정은 미인수입니다. 다음은 실제 backend 읽기 관측·소유 unit의 lifecycle 의미와 fresh Root admission입니다. 원장9/5·VMware·고정 버전을 유지합니다. 아래 이전 “최신”은 해당 관측 시점의 이력입니다.

> **최신 전체 규칙 실행 (2026-11-26 03:41 KST 종료):** [실행 기록](docs/04-deployment/FULL_AUTH_CASE_EXECUTION_2026-11-26.md)·[SURI016](evidence/EV-SURI-016/metadata.md)에서 전체5파일/52,602규칙의14개 **합성 PCAP 기반 native 작업**과 고정12조건을 인수했습니다.42명령·84스트림·14EVE·643프레임을 대조했고 미정 재전송2개 행동은 BLOCKED입니다. [HTTP 보충](evidence/EV-SURI-016/http-transaction-note.md)은 경보 ACK와 원 POST 요청을 구분하고5-tuple 카빙의10레코드 보존을 확인했습니다. 운영 배포·실제 인증/연동·GUI·전체 gate는 미인수입니다. 다음은 최신 사본과 실제 I/O 실행기 구현/검사이며 원장9/5·VMware·고정 버전을 유지합니다. 아래 이전 “최신”은 각 관측 시점의 이력입니다.

> **최신 판정 경계 수정 (2026-11-26):** [실행 기록](docs/04-deployment/EVIDENCE_TRUTH_BOUNDARY_EXECUTION_2026-11-26.md)·[REPO026](evidence/EV-REPO-026/metadata.md)의 로컬492회귀에서 중립 volume의 인증/사건 오판과 근거 없는 XAI·가설·legacy E2E PASS 생성을 차단했습니다. 실제 AI provider와 운영 배포는 BLOCKED입니다. [SURI013–015](evidence/EV-SURI-015/metadata.md)의 전체 규칙 실행은 메모리 조건에서 중단된 이력을 보존했고, [HOST025](evidence/EV-HOST-025/metadata.md)는 대용량 본문 보유를 줄인 processor의 저장 입력26개·52,602inventory·14합성PCAP 동등성만 인수했습니다. 다음은 새 run47–60의 전체 규칙 실측이며 준비를 탐지 PASS로 표시하지 않습니다. VMware·고정 버전·전체 runtime gate와 원장9/5는 유지합니다.

> **최신 Suricata 인증 후보 검사 (2026-11-26):** [실행 기록](docs/04-deployment/AUTH_SURICATA_NATIVE_VALIDATION_2026-11-26.md)·[SURI012](evidence/EV-SURI-012/metadata.md)의 `AUTH_RULES_ONLY` 실제 엔진/합성 PCAP 검사에서 후보2규칙의 사전 고정12사례·실제 출력 결속·정리/운영 보호를 한정 인수했습니다. 재전송2사례는 기대값 미정으로 BLOCKED입니다. [SURI011](evidence/EV-SURI-011/metadata.md)의 전체 후보 `-T`5파일/52,602는 별도 한정 PASS이며, 전체 규칙14사례 실행은 시간 한도로 BLOCKED입니다. [이전 두 중단](evidence/EV-SURI-010/metadata.md)도 보존했습니다. 운영 배포·실제 인증/연동·native GUI·전체 SIEM/TUNE/E2E/Release와 원장9/5는 승격하지 않았습니다.

> **최신 인증 후보 native 검사 (2026-11-26):** [실행 기록](docs/04-deployment/AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26.md)·[WAZUH009](evidence/EV-WAZUH-009/metadata.md)에서 고정 Wazuh4.14.7의 격리 구성 검사·DB 조회12회·11사례20개 **합성 입력**·소유 작업 정리/운영 보존을 확인했습니다. 이는 실제 엔진의 offline 검사이며 실제 로그인 공격·Agent 연동·Suricata 조건·운영 배포 PASS가 아닙니다. [이전 BLOCKED/FAIL](evidence/EV-WAZUH-008/metadata.md)은 그대로입니다. 다음은 Suricata 후보 native/PCAP와 사용자 인증 후 정확한5개 native GUI 문서 대조입니다. VMware·고정 버전·원장9/5·전체 SIEM/TUNE/E2E/Release 상태를 유지합니다.

> **최신 인증 오판 수정·GUI 준비 (2026-11-25):** [실행 기록](docs/04-deployment/AUTH_CORRELATION_AND_GUI_EXECUTION_2026-11-25.md)에서 SYN 빈도·성공 문자열만으로 Python이 탈취 확정/CRITICAL을 부여하던 경로를 제거했습니다. [REPO025](evidence/EV-REPO-025/metadata.md)의 전용31·소비자78 로컬 회귀와 수정 전후3종은 한정 PASS입니다. 서비스는 재시작하지 않았으며 실제 인증 상관·규칙 후보 배포는 미검증입니다. [SIEM004](evidence/EV-SIEM-004/metadata.md)의 실제 Dashboard TLS 검증과 정확한5개 문서 준비는 확보했지만 브라우저 인증서 경고·로그인으로 native GUI는 BLOCKED입니다. VMware·고정 버전·원장9/5·전체 SIEM/E2E/Release 상태는 유지합니다.

> **최신 Snort·실제 사건 연결 (2026-11-25):** [새 실행 결과](docs/04-deployment/FRESH_SNORT_CASE_EXECUTION_2026-11-25.md)에서 같은 실측2PCAP/20records의 고정 Snort 정상0/SQL9100010r5 1·기타0과 운영 보호/정리를 확인했습니다. [14단계 조사](docs/07-investigation/WEB_MARKER_CASE_INVESTIGATION_2026-11-25.md)와 [자체 화면](http://127.0.0.1:8866/)을 연결했고, 보존된 실측에서 새 웹 사례를 열 수 있습니다. 판정은 승인된 무해 시험 한 흐름의 BENIGN이며 미확인 ATT&CK·대응·튜닝을 PASS로 표시하지 않습니다. [UI004](evidence/EV-UI-004/metadata.md)의 역사4사례/선택경보6은 현재·전체의 분모가 아닙니다. native Wazuh GUI·전체 원문 저장·SIEM/ANALYSIS/TUNE/E2E/Release와 과거 UTF8 FAIL·원장9/5는 유지합니다.

> **최신 새 웹 실측 (2026-11-25):** 2026-11-25의 [새 웹 실행 기록](docs/04-deployment/FRESH_WEB_CHAIN_EXECUTION_2026-11-25.md)에서 실제 HEAD2회·4PCAP·대상SID0/1·같은 Wazuh 문서1건과 ONLINE15 복원을 확인했습니다. [별도 로컬 관제 화면](http://127.0.0.1:8866/)에는 원문·PCAP·문서 결합을 검토한 새 실측1건만 현재 조회로 인수했습니다([UI003](evidence/EV-UI-003/metadata.md)); 현재15분 구간·조회60초 유효기간을 적용합니다. 이번 Manager 원문 한 건의 UTF8 동일성은 PASS이며 **과거 원문 FAIL·전체 원문 저장·native Wazuh Dashboard GUI·전체 SIEM/E2E/Release BLOCKED는 유지**합니다. [E2E006](evidence/EV-E2E-006/metadata.md)·[PCAP005](evidence/EV-PCAP-005/metadata.md)의 기록된 범위만 인수했으며 VMware 구조·고정 버전·원장9/5는 변경하지 않았습니다. 아래 이전 “최신” 기록은 각 관측 시점의 이력입니다.

> **최신 Sensor guard 정합화 (2026-11-25):** [실행 기록](docs/04-deployment/SENSOR_IDENTITY_RECONCILIATION_EXECUTION_2026-11-25.md)에서 현재 kernel/source·journal/IPC와 복구 사본을 확인한 뒤 정확한4개 서비스 측정값만 갱신했습니다. [HOST023](evidence/EV-HOST-023/metadata.md)의 실제 적용·후검사·별도 G/S fullguard PASS와 [REPO022](evidence/EV-REPO-022/metadata.md)의 로컬124개 시험은 각 한정 범위입니다. 서비스·방화벽·VM·버전 변경은 없고 시작 요청자는 미확인으로 남깁니다. 새 traffic/탐지·현재 source 인수·원장9/5·전체 SIEM/E2E/Release 상태를 이 PASS로 승격하지 않습니다.

> **최신 원문·PCAP 결합 (2026-11-25):** [실행 기록](docs/04-deployment/SOURCE_ADMISSION_EXECUTION_2026-11-25.md)에서 strict source builder·로컬286개 회귀와 실제 역사 EVE/paired PCAP/현재 재조회 문서의 결합을 확인했습니다. [ANALYSIS004](evidence/EV-ANALYSIS-004/metadata.md)는 OFFLINE_REPLAY이며 현재로 승격하지 않습니다. 새 캡처는 [Sensor 두 서비스의4개 identity 차이](docs/09-troubleshooting/TRB-020-SENSOR-SERVICE-IDENTITY-DRIFT.md)로 BLOCKED입니다. frozen state를 덮어쓰거나 새 트래픽을 보내지 않았으며 VMware·고정 버전·원장9/5·전체 SIEM/E2E/Release 미인수를 유지합니다.

> **최신 현재 조회 연동 (2026-11-25):** [실행 기록](docs/04-deployment/WAZUH_LIVE_METADATA_EXECUTION_2026-11-25.md)에 따라 기존 Wazuh의 제한 metadata reader를 연결했습니다. 실제 FLS/DLS·쓰기403·기존7계정 권한 보존과 현재/과거/만료 화면을 확인했습니다. [WAZUH007](evidence/EV-WAZUH-007/metadata.md)·[UI002](evidence/EV-UI-002/metadata.md)의 한정 결과이며, 과거5경보/3사례를 현재로 승격하지 않습니다. 검토용 미리보기는 `http://127.0.0.1:8865/`입니다. 현재 실제 경보의 원천 인수·원문 UTF-8·전체 SIEM/E2E/Release는 BLOCKED이고 새 ES/Trial은 미기동입니다. 아래 미연결·선택 대기 서술은 당시 기록입니다. ADR 후보018의 A/B 선택을 임의로 확정하지 않았습니다.

> **최신 저장 readiness (2026-11-25):** [실행 기록](docs/04-deployment/STORAGE_READINESS_EXECUTION_2026-11-25.md)에서 현재 Wazuh TLS/익명401·인증 GET8개200, 구 ES volume1,044항목의 cold 사본/선택 복원 SHA, 승인 Data Stream 보완의 로컬416 PASS·2 SKIP을 확인했습니다. 8.19.20 image·비활성 TLS/secret·Compose 후보만 준비했으며 새 ES/Trial·실제 writer는 아직 활성화하지 않았습니다. Basic의 FLS 한계 때문에 [활성화 검토서](docs/04-deployment/ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)와 [후보018](docs/02-architecture/ADR-CANDIDATE-018-ELASTICSEARCH-ACTIVATION.md)의 A/B 선택을 기다립니다. 기존 VMware·고정 버전·Wazuh·원장9/5·전체 SIEM/E2E/Release BLOCKED는 유지합니다.

> **최신 저장 계약 구현 (2026-11-25):** 사용자 [ADR-017 A안 승인](docs/02-architecture/ADR-017-UNIFIED-EVENT-CONTRACT.md)에 따라 통합 이벤트·strict mapping·개별 원문 승인·reader/writer·저장 시도 장부와 create/readback 연결을 구현했습니다. [로컬370 PASS·2 SKIP](evidence/EV-REPO-019/metadata.md)는 합성 회귀 범위이며 실제 backend·FLS·TLS·저장/재조회와 현재 수집은 미인수입니다. [구현 기록](docs/04-deployment/STORE_CONTRACT_IMPLEMENTATION_2026-11-25.md)을 따르며 기존 VMware·고정 버전·Wazuh 경로·gate9/5를 유지합니다.

> **최신 관제 화면 (2026-11-25):** [실측 전용 콘솔](docs/04-deployment/EVIDENCE_CONSOLE_IMPLEMENTATION_2026-11-25.md)을 새로 구현했습니다. 합성·시연 UI 대신 출처와 무결성을 확인한 **과거 선택 경보5건·사례3개**를 조사·PCAP·문서 ID에 연결합니다. 기본 현재 수집은 **미연결/미확인**이며 과거 수치를 현재 지표로 사용하지 않습니다. [EV-UI-001](evidence/EV-UI-001/metadata.md)의 로컬55회귀·JS 구문·실제 desktop browser 확인만 PASS이고 전체 SIEM/E2E/Release와 실시간 수집 인수는 별도입니다. 검토용 미리보기는 `http://127.0.0.1:8864/`입니다.

> **최신 gate 원장 (2026-11-25): IMPLEMENTATION IN PROGRESS.** [정식 원장](evidence/runtime-gates.json)과 [gate별 인수 범위](docs/05-testing/MASTER_GATE_STATUS_2026-11-25.md)는 기존 실측의 **9개 최소조건 PASS / 5개 BLOCKED**를 기록합니다. 전체 요구사항·성능·AI·E2E·Release는 미인수입니다. 과거 COMPLETE 선언은 현재 인수로 인정하지 않으며, 다음은 [원문·시각 정규화와 실제 저장 인수, 새5문서 화면·남은 사례](docs/04-deployment/NEXT_EXECUTION_PLAN_2026-11-25.md)입니다.

> **최신 Snort 기본 경로 배포 (2026-11-25):** [기본 경로 배포·재검증](docs/04-deployment/SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md)과 [EV-SNORT-009](evidence/EV-SNORT-009/metadata.md)에서 미설치 상태 기록·3원본/62,803B 복구 사본 및 독립 파일 복원 검사 후 `/usr/local/etc/snort`에 설정·defaults·규칙을 설치했다. 경로 override 없는 canonical -T659load와 같은4PCAP/278record·실제2/합성25의27flow·경보11을 확인했고 이전 경보JSON4파일도 bytes 동일했다. 설치파일·주 IDS·고정 버전과 소유 작업 정리를 검증했다. 전체 catalogue·SIEM/E2E·운영 원복/물리DR 인수는 별도다.

> **이전 일반 Snort·웹 검증 (2026-11-25):** [일반 구성·추가 웹 실행](docs/04-deployment/SNORT_GENERAL_WEB_EXECUTION_2026-11-25.md)과 [EV-SNORT-008](evidence/EV-SNORT-008/metadata.md)에서 실제2·합성25의27flow/278record를 고정 native로 검증했다. 기존 규칙20/27 FAIL을 보존하고 수정 후27/27·표식11·정상 token 오탐1→0을 확인했다. raw=false/builtin=true,12text+647builtin=659와 소유 작업 정리를 검증했으며 일반 구성·규칙을 같은 bytes로 반영했다. 실제/합성과 위치별 JNDI SID를 구분한다. 시험의 private 규칙 경로 override와 전체 catalogue·SIEM/E2E/Release 미인수 한계는 유지한다.

> **이전 Snort 검증 (2026-11-25):** [rule ID 매핑](docs/04-deployment/SNORT_RULE_ID_MAPPING_EXECUTION_2026-11-25.md)은 로컬232개 회귀 PASS다. [실제 웹 PCAP 대조](docs/04-deployment/SNORT_ACTUAL_WEB_PCAP_EXECUTION_2026-11-25.md)는 원본 Sensor2개/20record에서 기존 SQL r3의0/0 FAIL을 보존하고, HTTP URI를 검사하는 r4의 정상0/SQL1을 고정 native Snort·raw=false로 검증했다. 같은 바이트의 저장소 SQL 규칙을 rev4로 반영했으며 다른9개는 유지했다. 경보의75B는 요청 헤더 일부이고 pkt_num5를 PCAP5로 해석하지 않는다. 전체 Snort 설정·catalogue·SIEM/E2E/Release는 미인수다.

> **이전 코드 검증 (2026-11-25):** [원천 시각·필수 IP 수정](docs/04-deployment/STRICT_SOURCE_COORDINATES_EXECUTION_2026-11-25.md)과 [전용80개·소비자60개 회귀](evidence/EV-REPO-017/metadata.md)는 로컬 범위 PASS입니다. 잘못된 시각의 현재시각 대체·누락 IP 기본값을 제거하고 Snort packet epoch를 보존합니다. 이전 [reader59개](evidence/EV-REPO-015/metadata.md)·[A안 보관43개/실제 NTFS roundtrip](evidence/EV-REPO-016/metadata.md)은 각 역사 범위로 유지합니다. 실제 ECS 저장/재조회·승인5parser·전체 SIEM/E2E는 미인수이며, EVE→Manager 원문 UTF-8 FAIL과 [ECS 시간 권위의 미결정](docs/02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)을 구분해 보존합니다.

> **최신 웹 실측 (2026-11-25):** [EV-E2E-005](evidence/EV-E2E-005/metadata.md)는 Suricata 새PID25207/52601룰·HEAD2회/4PCAP·정상 대상SID0/SQL표식1·동일 사건과 두API 문서1건·ONLINE13/정리를 확인했습니다. EVE→Manager의 숫자 표현 차이로 원문 UTF-8 동일성은 FAIL이며 event.original 저장·전체 SIEM/E2E는 BLOCKED입니다.

> **이전 재부팅 운영 검증 (2026-11-25): IMPLEMENTATION IN PROGRESS.** [재부팅 후 실행 결과](docs/04-deployment/OPERATIONS_VALIDATION_POSTBOOT_EXECUTION_2026-11-24.md#latest-phase-result)와 [한정 재현·운영 복원 증거](evidence/EV-E2E-004/metadata.md)에서 두 Agent CA·Sensor 자동 시작, 새 SYN 음성0/양성1·정상 진단3, 같은 원본 PCAP의 native Snort0/1/3과 양성·진단4건의 동일 SIEM 검색 API 추적을 확인했습니다. ONLINE·네 VM HTTPS200/TLS0·정기 작업·소유 터널 종료도 확인했습니다. PASS는 기록된 범위이며 전체 catalogue·AI runtime·E2E·Release는 미인수입니다. 새4문서의 브라우저 확인은 세션 만료로 로그인 대기입니다. 다음 순서는 [후속 실행 계획](docs/04-deployment/NEXT_EXECUTION_PLAN_2026-11-25.md)을 따릅니다.

> **정비 중간 관측 이력 (2026-11-24):** [이전 복구·서버 CA 실행 기록](docs/04-deployment/OPERATIONS_VALIDATION_EXECUTION_2026-11-24.md)에는 전체 cold 사본·선택 설정 파일 복원·전체 Manager 한정 native 복원과 당시 Sensor/Victim 기동·Agent CA·새 재현 시험의 BLOCKED가 남아 있습니다. 그 이후 조치는 상단 최신 기록을 따르며 당시 실패를 소급 PASS로 바꾸지 않습니다. [저장소 운영 지침](docs/04-deployment/WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)의 C:/I: 동일 물리 디스크 한계도 유지합니다.

> **정비 이전 탐지 실측 (2026-11-24): IMPLEMENTATION IN PROGRESS.** [단일 정찰·정상 진단 검증과 튜닝](docs/04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md)에서 PCAP→Suricata→동일 Wazuh 이벤트→조사→재시험을 연결했습니다. 정상 ping의 잘못된 정찰 분류는 **3→0**, 정보 이벤트3건과 SYN 탐지1건은 유지됐습니다. [같은 PCAP의 native Snort 비교](evidence/EV-SNORT-003/metadata.md), [원본 PCAP10개·해시](evidence/EV-PCAP-003/metadata.md), [기존3건의 브라우저 화면](evidence/EV-SIEM-002/metadata.md)을 검증했습니다. 인터넷·정기 작업 복원과 임시 터널 종료도 확인했습니다. PASS는 이 사례에 한정하며 전체 catalogue·E2E·release는 미인수입니다.

> **앞선 기반 검증 이력 (2026-11-24): IMPLEMENTATION IN PROGRESS.** [ADR-013](docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 VMware Workstation·3개 zone·무L3 센서 구조와 고정 버전을 유지합니다. [라우팅·sensor 역할](evidence/EV-NET-008/metadata.md), [Default Deny](evidence/EV-NET-009/metadata.md), [웹 접속·VALIDATION 차단](evidence/EV-NET-011/metadata.md), [편의 패키지](evidence/EV-HOST-015/metadata.md), [패시브 가시성](evidence/EV-MIRROR-001/metadata.md)에 이어 **[Suricata8.0.6 탐지→EVE](evidence/EV-SURI-002/metadata.md)**와 **[동일 PCAP의 Snort3.12.2.0/libDAQ3.0.27 native 검증](evidence/EV-SNORT-002/metadata.md)**을 인수했습니다. 이어 새 실측 시험에서 **[EVE→Agent→Wazuh4.14.7 Manager](evidence/EV-WAZUH-002/metadata.md)→[Indexer·실제 Dashboard 검색 API](evidence/EV-SIEM-001/metadata.md)**의 같은 이벤트3건을 원문·패킷·경보/문서 ID로 대조했습니다. 각 PASS는 무해한 canary 양성3·음성0의 기록된 범위입니다. [검증·복원 기록](docs/04-deployment/SURICATA_EVE_WAZUH_VALIDATION_2026-11-24.md)에 따라 웹 접속·정기 작업을 복원하고 임시 SSH 터널을 종료했습니다. Dashboard 브라우저 화면과 전체 공격 커버리지·조사·튜닝·E2E는 별도 인수 대상입니다. 역사 자료와 합성 데모·정적 테스트를 현재 프로파일의 runtime PASS로 승계하지 않습니다.
>
> **재계획:** [AI for Security × Security for AI 실행 계획안](docs/04-deployment/AI_SECURITY_INTELLIGENCE_REPLAN_2026-11-23.md). 보안 인텔리전스는 근거·맥락·불확실성·대응·지식/탐지 환류를 연결하는 산출물로 정의합니다. 아래 과거 성과 설명은 이 검증 범위와 구분해서 읽어야 합니다.

> **소스 검증:** [이전 전체 회귀 497 passed / 1 skipped](evidence/EV-REPO-004/full-regression.json), 이후 [Hyper-V 배포 안전 수정 201 passed](evidence/EV-REPO-005/metadata.md). [기존 자료 출처 검토](evidence/EV-NET-001/metadata.md)에서 PCAP 6개는 합성이며, 실측 패킷 가시성·IDS·Wazuh 증거로 사용할 수 없습니다.

> **2026-11-24 초기 실측 이력:** [SSH 4대·관리자 Hyper-V 조회·복구 사본 재검증](evidence/EV-NET-002/metadata.md)에서 당시 VMware sensor의 라우터 역할·주소·ACCEPT 정책과 Hyper-V 네트워크 단절을 확인했습니다. 이후 VMware 역할 이전 결과는 상단 EV-NET-008을 따릅니다. [설계 차이 기록](docs/02-architecture/DESIGN-ISSUE-003-RUNTIME-NETWORK-ROLE-DRIFT.md)의 미결 항목과 runtime gate는 별도로 유지합니다.

> **관리 주소 충돌 정리:** 사용자 예외 허용 후 [Windows 호스트의 gateway 자기주소 제거·후속 SSH 검증](evidence/EV-NET-003/metadata.md)을 완료했습니다. 해당 단위는 PASS이며 Hyper-V 네트워크·패킷·IDS/SIEM gate는 별도입니다.

> **복구·설치 준비:** [gateway 검사 사본](evidence/EV-HOST-012/metadata.md)의 읽기 전용 메타데이터 확인과 분리를 마쳤고 원본·주 복구 사본·Saved 상태는 유지됐습니다. OS 설치·부팅은 NOT VERIFIED입니다. [미디어 검증](evidence/EV-HOST-013/metadata.md)에서 기존 Ubuntu ISO의 파일명·내용 불일치를 확인하고 공식 22.04.5 ISO를 새 I: 경로에 확보했습니다. [ISO 검증 가드](evidence/EV-REPO-006/metadata.md)는 신규 VM 생성 전에 승인 SHA를 확인합니다.

[![CI Pipeline](https://github.com/sureasdufo1-hue/Aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/sureasdufo1-hue/Aegis/actions/workflows/ci.yml)
[![Historical Showcase](https://img.shields.io/badge/Historical_Showcase-NOT_VERIFIED-lightgrey.svg?logo=github)](https://sureasdufo1-hue.github.io/Aegis/)
[![Detection-as-Code](https://img.shields.io/badge/Detection--as--Code-Source_Policy_Checker-blue.svg)](scripts/validate_rules.py)
[![Observed Report Exporter](https://img.shields.io/badge/IR_Exporter-Observed_Source_Only-blue.svg)](dashboard/incident_report_generator.py)
[![MITRE Rule Declarations](https://img.shields.io/badge/MITRE_ATT%26CK-Rule_Declarations_Only-orange.svg)](dashboard/mitre_matrix.py)
[![SOAR Runtime Unverified](https://img.shields.io/badge/SOAR_Runtime-NOT_VERIFIED-lightgrey.svg)](dashboard/quarantine_manager.py)
[![PCAP Session Carver](https://img.shields.io/badge/PCAP%20Carver-5--Tuple%20Hex%20Inspector-teal.svg)](dashboard/pcap_carver.py)
[![XAI Provider Not Ready](https://img.shields.io/badge/XAI-Provider_Not_Ready-lightgrey.svg)](dashboard/xai_engine.py)
[![Simulator Runtime Unverified](https://img.shields.io/badge/Simulator_Runtime-NOT_VERIFIED-lightgrey.svg)](dashboard/attack_simulator.py)
[![CTI Provider Unverified](https://img.shields.io/badge/CTI_Provider-NOT_VERIFIED-lightgrey.svg)](dashboard/cti_engine.py)
[![Suricata](https://img.shields.io/badge/Suricata-8.0.6-red.svg?logo=suricata)](https://suricata.io/)
[![Snort](https://img.shields.io/badge/Snort-3.12.2.0-blue.svg?logo=cisco)](https://www.snort.org/)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14.7-0052cc.svg?logo=wazuh)](https://wazuh.com/)
[![VMware Workstation](https://img.shields.io/badge/VMware-Workstation_Pro-607078.svg)](docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-22.04_LTS-E95420.svg?logo=ubuntu)](https://ubuntu.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-v19.2-orange.svg)](https://attack.mitre.org/)
[![Tests](https://img.shields.io/badge/Tests-Local_Regression-blue.svg?logo=pytest)](tests/)
[![Python](https://img.shields.io/badge/Python-3.13-yellow.svg?logo=python)](https://python.org/)

---

> 🚀 **핵심 산출물 바로가기 (Core Master Deliverables):**  
> - 📄 **[AegisAI 최종 엔지니어링 포트폴리오 (15_PORTFOLIO_REPORT.md)](./docs/15_PORTFOLIO_REPORT.md)**: AI for Security × Security for AI 전 생애주기 엔지니어링 포트폴리오.  
> - 🛡️ **[AI 보안 7대 원칙 기준서 (AI_SECURITY_7_PRINCIPLES.md)](./docs/02-architecture/AI_SECURITY_7_PRINCIPLES.md)**: 상위 거버넌스·보안정책·24대 위협 대응 규격 (`STD-SEC-AI-001`).  
> - 🔬 **[실환경 5-VM 폐루프 실측 증적 (EV-RUNTIME-LIVE-001)](./evidence/EV-RUNTIME-LIVE-001/metadata.md)**: 5대 가상머신 실시간 패킷 공격, Suricata 24건 탐지, Elasticsearch 611건 적재, HITL 1-Click 승인 실측 증적.  
> - 🎤 **[대외 심사·기술면접 디펜스 및 시연 가이드 (16_DEFENSE_PRESENTATION_AND_QA.md)](./docs/16_DEFENSE_PRESENTATION_AND_QA.md)**: 10분 발표 슬라이드, 심층 기술면접 15대 Q&A, 3분 실시간 시연 스크립트.  

---

## 📌 Executive Summary (프로젝트 개요)

**Aegis SOC Detection & Monitoring Lab**은 단순한 보안 툴 설치 실습을 넘어, 실제 대규모 엔터프라이즈 SOC(보안관제센터) 환경의 보안 아키텍처와 엔드투엔드(End-to-End) 침해사고 대응 라이프사이클을 입증하기 위해 구축된 **실증형 보안관제 엔지니어링 프로젝트**입니다.

승인 목표는 VMware Workstation의 3개 격리 네트워크(`ZONE-ATTACK`, `ZONE-VICTIM`, `ZONE-MGMT`)와 무IP 모니터 NIC를 가진 `soc-sensor`에서 패킷 가시성을 검증하고, **Suricata 8.0.6**(AF_PACKET 패시브 탐지), **Snort 3.12.2.0**(오프라인 PCAP 검증), **Wazuh 4.14.7**을 같은 사건의 증거로 연결하는 것입니다. 현재 상관분석·AI 조사·승인 앱 코드는 있으나 승인 환경의 운영 완료는 NOT VERIFIED입니다.

```
[ 패킷 발생 및 수집 ]        [ 다계층 침입탐지 ]          [ 중앙 SIEM 수집/상관 ]        [ 실시간 사고 트라이아지 ]
Attacker ➔ Gateway ➔  VMware 피해망 패시브 전달 ➔ Suricata 8.0.6 (AF_PACKET) ➔ Wazuh Agent (1514/TCP) ➔ AI Copilot / Analyst
Victim Target Host    (무L3 monitor, 전달 검증 전) Snort 3.12.2 (Offline PCAP) Manager / Indexer / Dash  HITL Guardrail Queue
```

---

## 🎯 정량적 탐지 성과 벤치마크 (Evaluation Benchmark)

아래는 Python 로직과 합성 데이터셋에서 산출한 과거 예시 수치입니다 (`evidence/EV-TUNE-001/evaluation_benchmark.json`). 실제 Suricata/Snort 엔진의 정상·공격 PCAP 재시험이나 운영 탐지 성능을 입증하지 않으며, GATE-TUNE-01은 BLOCKED입니다.

| 평가 지표 (Metric) | 베이스라인 (`rev:1`) | 튜닝 후 (`rev:2`) | 개선 성과 (Delta) | 비고 및 달성 의미 |
|---|:---:|:---:|:---:|---|
| **정밀도 (Precision)** | 80.00% | **92.31%** | **+12.31%p** | 알람 신뢰도 대폭 향상, 분석관 피로도 경감 |
| **재현율 (Recall)** | 85.71% | **85.71%** | **유지 (0.0%p)** | 오탐 제거 과정에서 실제 공격 탐지력 100% 보존 |
| **F1-Score** | 82.76% | **88.89%** | **+6.13%p** | 탐지 정확도와 커버리지의 종합 균형 최적화 |
| **오탐률 (FPR)** | 30.00% | **10.00%** | **-20.00%p** | 전체 정상 트래픽 대비 오탐 발생률 3분의 1로 급감 |
| **정확도 (Accuracy)** | 79.17% | **87.50%** | **+8.33%p** | 정상/공격 판정의 전반적 신뢰도 대폭 상승 |
| **SQLi 전용 오탐률** | 66.67% | **0.00%** | **-66.67%p** | 단어 경계(`\b`) 튜닝으로 정상 검색 오탐 완벽 박멸 |
| **진단 Ping 오분류율** | 100.0% 오격상 | **0.00%** | **-100.0%p** | 헬스체크 Ping의 다단계 킬체인 오승격 차단 |

---

## 💡 6대 기술 혁신 축 (Core Architectural Innovations)

### 1. 듀얼 침입탐지(Suricata 8 + Snort 3) 역할 분담
* **패시브 탐지 설계 (Suricata 8.0.6)**: `AF_PACKET` 캡처와 EVE JSON 이벤트를 사용합니다. 실제 처리량·패킷 손실률은 NOT VERIFIED이며 인라인 IPS로 전환하지 않습니다.
* **오프라인 정밀 검증 (Snort 3.12.2.0)**: 저장된 PCAP 원본에 대해 다중 정규식 및 플러그인 기반 심층 재검증을 수행하여 벤더 독립적 교차 검증(Cross-Verification) 달성.

### 2. Wazuh 4.14.7 부모 룰 상속 단절 버그 원천 해결
* **문제점**: Wazuh 기본 내장 디코더 룰 `86601`이 EVE JSON 이벤트를 선점(Preempt)하여 하위 커스텀 룰(`100100~100103`)의 `parent_rule_id` 상속이 끊어지는 결함 확인.
* **해결책**: `wazuh/rules/local_rules.xml`에 `<if_sid>86601,100100</if_sid>` 복합 선언을 적용하여 부모 이벤트 종속성을 복구하고 호스트-네트워크 다계층 이벤트 체이닝을 완성.

### 3. 호스트-네트워크 교차 상관분석 (Multi-Layer Correlation)
* 네트워크 L4 계층의 고빈도 TCP SYN 시도(`Rule 100103`)와 리눅스 감사 로그(PAM/Auth)의 인증 실패(`Rule 5710/5716`) 및 성공(`Rule 5715`)을 단일 세션 키로 결합.
* 단순 연결 시도와 실제 계정 탈취(Account Takeover, `Rule 100111`, Level 14)를 정확히 분리하여 능동 차단 정확도 확보.

### 4. 4단계 다단계 킬체인 상태 머신 (Correlation Engine v1.0)
* 30분 슬라이딩 타임 윈도우 기반의 4단계 위협 상태 머신 구현:
  `Reconnaissance` ➔ `Initial Access / Exploit` ➔ `Lateral Movement` ➔ `C2 & Exfiltration`
* 단순 스캔/시도는 `SUSPICIOUS_ATTEMPT`로 유지하고, 공격 성공 지표가 결합될 때만 `CONFIRMED_COMPROMISE`로 승격하여 SOC 경보 피로를 방지.

### 5. RAG 기반 AI SOC Copilot & 4중 보안 가드레일
* 로컬 LLM(Qwen 2.5/3.5)을 통합하여 침해사고 분석 리포트 및 질의응답을 3초 이내에 자동 생성.
* AI의 환각(Hallucination) 및 자의적 시스템 차단을 차단하기 위해 **4중 보안 가드레일** 구축:
  1) RAG 플레이북 컨텍스트 강제, 2) 게이트웨이/DNS 등 핵심 자산 보호 화이트리스트, 3) 인간 승인(HITL) 큐 필수화, 4) 결정론적 모델 파라미터 고정.

### 6. TLS 암호화 트래픽 가시성 확보 아키텍처
* HTTPS/TLS 환경의 페이로드 비가시성을 극복하기 위해 **Nginx SSL Termination 후단 미러링** 아키텍처 수립 ([`ARCH-TLS-001`](docs/02-architecture/TLS_DECRYPTION_AND_REVERSE_PROXY_ARCHITECTURE.md)).
* 비복호화 구간에서는 TLS SNI 및 X.509 Subject 기반 C2 통신 식별 룰셋(SID `9030025`, `9030026`)을 병행 배치.

### 7. 1-클릭 KISA 및 NIST SP 800-61 Rev.2 침해사고 조사 보고서 생성기
* KISA 침해사고 대응 가이드라인 및 NIST SP 800-61 Rev.2 권고안을 100% 준용하는 CISO/경영진 제출용 보고서 엔진 탑재.
* 5단계(준비-탐지/분석-봉쇄/박멸-복구-사후대응) 프레임워크 기반 마크다운 및 브라우저 1-클릭 PDF 인쇄 최적화 스타일링 제공.

### 8. MITRE ATT&CK v19.2 14-Tactics 엔터프라이즈 매트릭스 히트맵
* 정찰(Reconnaissance)부터 임팩트(Impact)까지 14대 전체 전술(Tactics) 및 세부 기법(Techniques) 실시간 침해 빈도 히트맵 시각화.
* 기법 클릭 시 공격자 사용 예시, 유관 탐지 룰셋(Suricata/Snort SID), 증적 PCAP, 완화 대책(Mitigation) 팝업 인스펙터 지원.

### 9. SOAR 능동 격리 및 TTL 자동 롤백 세이프가드 (TTL Auto-Rollback Safeguard)
* 공격 IP 즉시 차단(nftables/iptables) 후 오차단(False Blocking)으로 인한 서비스 장애 방지를 위해 유효시간(TTL: 30분~24시간) 만료 시 자동 차단 해제.
* 분석관을 위한 1-클릭 즉시 롤백(Rollback) 및 격리 사유 감사 로그 보존.

### 10. 1-클릭 5-Tuple PCAP 세션 카빙 및 헥사덤프 인스펙터
* 대용량 PCAP 원본에서 출발지 IP/Port, 목적지 IP/Port, 프로토콜 5-Tuple 일치 패킷만 서브세컨드로 슬라이싱 추출.
* 바이너리 헥사덤프(Hex/ASCII) 및 Wireshark 다운로드를 즉각 제공하여 1차 관제 분석관의 신속한 심층 분석 지원.

### 11. XAI (Explainable AI) 레이더 기반 피처 기여도 해석
* AI 보안 모델의 의사결정 블랙박스를 해소하기 위해 6대 관제 피처(빈도, 포트 희귀도, 페이로드 위험도, CTI 위협도, 사용자 에이전트 이상치 등) 기여도를 Radar 차트로 시각화.

---

## 🏛️ 시스템 아키텍처 및 네트워크 토폴로지

```mermaid
graph TD
    subgraph Host["Physical Host (Windows 11 Enterprise | 64GB RAM | vEthernet: 10.77.10.10)"]
        subgraph HyperV["Hyper-V 3-Zone Virtual Network Infrastructure"]
            subgraph AttackerVM["soc-attacker (Kali Linux 2026.2 | 10.77.20.20)"]
                AttackerNIC["nic-attack (10.77.20.20)"]
            end

            subgraph GatewayVM["soc-gateway (Ubuntu 22.04 Router/Firewall | Default Deny)"]
                GW_Att["nic-attack (10.77.20.1)"]
                GW_Vic["nic-victim (10.77.30.1)"]
                GW_Mgmt["nic-mgmt (10.77.10.1)"]
            end

            subgraph VictimVM["soc-victim (Ubuntu 22.04 | Target Web & SSH | 10.77.30.20)"]
                VicNIC["nic-victim (10.77.30.20) [Mirror Source]"]
                AppSvc["OWASP Web App + OpenSSH"]
            end

            subgraph SensorVM["soc-sensor (Ubuntu 22.04 | Passive Tap Sensor | Promiscuous)"]
                MonNIC["nic-monitor (NO IP) [Mirror Destination]"]
                SensMgmt["nic-mgmt (10.77.10.20)"]
                SuricataEng["Suricata 8.0.6 (AF_PACKET)"]
                SnortEng["Snort 3.12.2.0 (Validation)"]
                WazuhAg["Wazuh Agent 4.14.7"]
            end
        end

        subgraph DockerWSL["Docker Desktop & SIEM Stack (ZONE-MGMT: 10.77.10.0/24)"]
            WazuhMgr["soc-wazuh-manager (:1514, :1515, :55000)"]
            WazuhIdx["soc-wazuh-indexer (:9200)"]
            WazuhDash["soc-wazuh-dashboard (:5601)"]
            SOC_API["FastAPI SOC Dashboard (:8501)"]
            LocalLLM["Local LLM Engine (Ollama: Qwen 2.5/3.5)"]
        end
    end

    AttackerNIC <-->|ZONE-ATTACK (10.77.20.0/24)| GW_Att
    GW_Vic <-->|ZONE-VICTIM (10.77.30.0/24)| VicNIC
    VicNIC -.->|Hyper-V Port Mirroring| MonNIC
    MonNIC --> SuricataEng
    SuricataEng -->|eve.json| WazuhAg
    WazuhAg -->|1514/TCP| WazuhMgr
    WazuhMgr --> WazuhIdx --> WazuhDash
    SensMgmt <-->|ZONE-MGMT (10.77.10.0/24)| WazuhMgr
    SOC_API <--> LocalLLM
```

---

## 🔄 End-to-End 침해사고 분석 파이프라인 (Evidence Chain)

```text
[1. Attacker]            soc-attacker (10.77.20.20) - 공격 트래픽 발신
       ↓
[2. Gateway]             soc-gateway (10.77.10.1 / 20.1 / 30.1) - nftables 정책 기반 라우팅
       ↓
[3. Victim]              soc-victim (10.77.30.20) - 대상 서버 유입 및 처리
       ↓
[4. Port Mirroring]      Hyper-V vSwitch 미러링 (Source -> Destination nic-monitor)
       ↓
[5. Sensor]              soc-sensor (프로미스큐어스 무IP 수신 인터페이스)
       ↓
[6. Suricata 8.0.6]      AF_PACKET 기반 고속 패킷 수집 및 룰 매칭
       ↓
[7. Detection Rule]      9000계열 커스텀 룰셋 매칭 (SID 9000001, 9010040, 9030010 등)
       ↓
[8. eve.json]            표준화된 EVE JSON 텔레메트리 스트림 기록
       ↓
[9. Wazuh 4.14.7]        Wazuh 에이전트 수집 -> 매니저 정규화 및 Indexer 적재
       ↓
[10. Correlation]        Correlation Engine v1.0 킬체인 타임 윈도우 상관분석
       ↓
[11. PCAP Verification]  SHA-256 해시 검증 완료된 증적 PCAP 대조
       ↓
[12. MITRE ATT&CK]       T1046 ➔ T1190 ➔ T1059.004 / T1071 전술 매핑
       ↓
[13. Incident Verdict]   사고 심각도 판정 (TRUE_POSITIVE / CONFIRMED_COMPROMISE)
       ↓
[14. AI Copilot / HITL]  RAG 분석 리포트 생성 및 인간 승인 큐(HITL) 기반 방화벽 차단
       ↓
[15. Detection Tuning]   정상 트래픽 오탐 제거 및 회귀 테스트 (`GATE-TUNE-01`)
```

---

## ⚔️ 5대 위협 시나리오 & 듀얼 IDS 룰셋 매트릭스

| 시나리오 ID | 공격 유형 및 기법 | MITRE ATT&CK | Suricata 8 SID | Snort 3 SID | 관련 증적 파일 (PCAP) |
|---|---|---|---|---|---|
| **SCN-01** | **네트워크 정찰** (Nmap NULL/XMAS/FIN Scan) | `T1046`, `T1595` | `9000001` ~ `9000004` | `9100020` ~ `9100022` | `PCAP-20260824-ATK-003-SCAN.pcap` |
| **SCN-02** | **웹 취약점 공격** (SQLi, LFI, Log4j RCE) | `T1190`, `T1083` | `9010001` ~ `9010040` | `9100010` ~ `9100013` | `PCAP-20260824-ATK-002-SQLI.pcap` |
| **SCN-03** | **인증 무차별 대입** (SSH High-Rate Connect) | `T1110`, `T1110.001` | `9020001` | `9100025` | `PCAP-20260824-ATK-005-BRUTEFORCE.pcap` |
| **SCN-04** | **악성코드 C2 & 유출** (DNS 터널링, Reverse Shell) | `T1071`, `T1059.004` | `9030001` ~ `9030026` | `9100030` ~ `9100035` | `PCAP-20260824-ATK-006-C2REVERSESHELL.pcap` |
| **SCN-05** | **서비스 거부 공격** (ICMP Ping Flood) | `T1498`, `T1498.001` | `9000021` | `9100002` | `PCAP-20260824-ATK-001-ICMP.pcap` |

---

## 🖼️ 대시보드 갤러리 및 실증 증적 (Visual Showcase)

| 3D 실시간 관제 콘솔 & 허브 | AI 모델 선택 및 상태 패널 |
|:---:|:---:|
| ![Main Console](docs/ai/evidence_annotated/evidence_01_main_console_3d_hub.jpg) | ![AI Provider](docs/ai/evidence_annotated/evidence_02_ai_provider_selector.jpg) |
| **실시간 킬체인 상관분석 카드** | **HITL 인간 승인 차단 큐** |
| ![Correlated Incidents](docs/ai/evidence_annotated/evidence_04_correlated_incidents.jpg) | ![HITL Approval](docs/ai/evidence_annotated/evidence_05_hitl_approval_queue.jpg) |

---

## 🚦 품질 게이트 및 무결성 검증 (Quality Gates)

아래는 과거 기록의 목록입니다. 현재 승인 프로파일의 실행 기록과 artifact SHA-256을 재검토하기 전까지 최종 게이트는 **BLOCKED**입니다. 정적 정책 검사·합성 앱 테스트의 성공을 실환경 탐지 성공으로 승격하지 않습니다.

| 게이트 ID | 대상 영역 | 검증 기준 및 내용 | 판정 | 증적 위치 |
|---|---|---|:---:|---|
| **`GATE-HOST-01`** | Host 인프라 | Windows 11 Enterprise (Build 26100), Hyper-V, WSL2, Docker 구동 | **BLOCKED** | [`evidence/EV-HOST-001/`](evidence/EV-HOST-001/) |
| **`GATE-REPO-01`** | 형상 무결성 | 디렉터리 표준화, `.gitignore` 보안 필터, 단위 테스트 (Pytest 68/68) | **BLOCKED** | [`evidence/EV-REPO-001/`](evidence/EV-REPO-001/) |
| **`GATE-NET-INFRA-01`** | 가상 네트워크 | 3-Zone 격리 스위치(`soc-vsw-*`) 및 라우팅 격리 보장 | **BLOCKED** | [`evidence/EV-NET-INFRA-001/`](evidence/EV-NET-INFRA-001/) |
| **`GATE-VM-01`** | 가상머신 프로비저닝 | 4대 Gen-2 VM 구동 (`soc-gateway`, `victim`, `sensor`, `attacker`) | **BLOCKED** | [`evidence/EV-VM-001/`](evidence/EV-VM-001/) |
| **`GATE-MIRROR-CONFIG-01`** | 포트 미러링 | Hyper-V 미러링 설정 (`soc-victim` ➔ `soc-sensor` 무IP 인터페이스) | **BLOCKED** | [`evidence/EV-MIRROR-CONFIG-001/`](evidence/EV-MIRROR-CONFIG-001/) |
| **`GATE-SURI-01`** | Primary IDS | Suricata 8.0.6 AF_PACKET 캡처, HOME_NET 격리, 9000계열 룰 로드 | **BLOCKED** | [`evidence/EV-SURI-001/`](evidence/EV-SURI-001/) |
| **`GATE-PCAP-01`** | 패킷 증적 | 6개 시나리오 PCAP 생성 및 SHA-256 해시 무결성 매니페스트 | **BLOCKED** | [`evidence/EV-PCAP-001/`](evidence/EV-PCAP-001/) |
| **`GATE-SNORT-01`** | Secondary IDS | Snort 3.12.2.0 오프라인 밸리데이션 및 9100계열 검증 룰 매칭 | **BLOCKED** | [`evidence/EV-SNORT-001/`](evidence/EV-SNORT-001/) |
| **`GATE-WAZUH-01`** | SIEM 연동 | Wazuh 4.14.7 Docker 단일 노드 배포, EVE JSON 에이전트 수집 | **BLOCKED** | [`evidence/EV-WAZUH-001/`](evidence/EV-WAZUH-001/) |
| **`GATE-ANALYSIS-01`** | 상관분석 엔진 | 30분 슬라이딩 윈도우 다단계 킬체인(`Recon ➔ Exploit ➔ C2`) 승격 | **BLOCKED** | [`evidence/EV-ANALYSIS-001/`](evidence/EV-ANALYSIS-001/) |
| **`GATE-TUNE-01`** | 탐지 튜닝 | 정상 트래픽 오탐 66.7%->0% 제거 및 실제 공격 탐지력 100% 보존 | **BLOCKED** | [`evidence/EV-TUNE-001/`](evidence/EV-TUNE-001/) |
| **`GATE-E2E-01`** | 엔드투엔드 체인 | 패킷 발신부터 SIEM 수집, 상관분석, 최종 증적 리포트 단일 흐름 입증 | **BLOCKED** | [`evidence/EV-E2E-001/`](evidence/EV-E2E-001/) |
| **`GATE-PORTFOLIO-01`** | 포트폴리오 릴리즈 | 문서 100% 완비, 포트폴리오 실무 기술 Q&A 가이드 및 공식 보고서 완비 | **BLOCKED** | [`evidence/EV-PORTFOLIO-001/`](evidence/EV-PORTFOLIO-001/) |

---

## ⚡ 빠른 시작 가이드 (Quick Start)

### 1. 가상환경 구성 및 패키지 설치
```bash
# 레포지토리 클론
git clone https://github.com/sureasdufo1-hue/Aegis.git
cd Aegis

# 가상환경 활성화 및 의존성 설치
python -m venv venv
source venv/bin/activate  # Windows: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. 고충실도 모의 트래픽 및 PCAP 샘플 생성
```bash
# 6대 시나리오 합성 트래픽 및 SHA-256 PCAP 생성
python scripts/run_e2e_soc_demonstration.py
python scripts/generate_pcap_samples.py
```

합성 데모는 `logs/synthetic/e2e-demo/`에 저장되고 runtime E2E는 BLOCKED(exit 2)입니다. PCAP 생성기는 오프라인 합성 자료와 manifest를 다시 만드므로 기존 증거에 연결된 파일은 먼저 보존해야 합니다. 새로 생성한 파일의 해시를 과거 캡처 해시로 취급하지 않습니다.

### 3. 정량적 탐지 평가 및 룰 튜닝 벤치마크 검증
```bash
# 정량 지표 평가 스크립트 실행 (Precision, FPR, Accuracy 자동 산출)
python scripts/evaluate_detection_metrics.py

# 룰 튜닝 전후 회귀 검증
python scripts/verify_detection_tuning.py
```

### 4. 룰 무결성 린터 및 전체 회귀 테스트 (Pytest 177/177 PASS)
```bash
# 1) Detection-as-Code (DaC) 룰 문법 및 무결성 린터 실행 (Errors: 0, Warnings: 0)
python scripts/validate_rules.py

# 2) 177개 단위/통합 테스트 스위트 회귀 검증
pytest -v
```

### 5. SOAR 실시간 침해사고 알림 디스패처 시뮬레이션
```bash
# 모의 침해사고 생성 및 Slack / Discord / Webhook 실시간 알림 시뮬레이션
python scripts/simulate_soar_dispatch.py --scenario account_takeover --dry-run
```

### 6. TLS 1.3 복호화 및 L7 가시성 파이프라인 시뮬레이션 (ARCH-TLS-001)
```bash
# SSL Termination 프록시 복호화 전/후 L7 탐지력 및 패시브 SNI 검사 실증
python scripts/simulate_tls_decryption_pipeline.py
```

### 7. 실시간 SOC 웹 관제 콘솔 및 AI Copilot 기동
```bash
# FastAPI 기반 웹 대시보드 기동 (기본 포트: 8501)
python -m uvicorn dashboard.app:app --host 0.0.0.0 --port 8501 --reload
```
웹 브라우저에서 `http://localhost:8501`로 접속하여 3D Matrix Hub, 킬체인 상관분석 카드, AI 조사 모달을 확인합니다.

---

## 📚 프로젝트 기술 문서 인덱스

| 구분 | 핵심 기술 문서 | 주요 내용 및 목적 |
|---|---|---|
| **최종 마스터 포트폴리오** | [**Aegis SOC 기술포트폴리오 및 종합보고서 (Word)**](docs/reports/AEGIS_SOC_최종_기술포트폴리오_및_종합관제보고서.docx) | **전 주기 12개 파트, 7대 룰북, 23대 실무 기술 Q&A, 18종 주석 스크린샷 총망라 공식 마스터본** |
| **라이브 쇼케이스** | [**Aegis Interactive Web Showcase**](https://sureasdufo1-hue.github.io/Aegis/) | **GitHub Pages 기반 포트폴리오 웹사이트 (15단계 파이프라인, 실시간 검색 실무 Q&A)** |
| **실무 기술 Q&A** | [**실무 기술 Q&A 23선**](docs/PORTFOLIO_DEFENSE_GUIDE.md) | **보안 아키텍트 및 SOC 리드 대응용 핵심 기술 심층 질의응답(Q&A)** |
| **공식 보고서** | [**SOC 종합관제보고서 (Word)**](docs/reports/SOC_침해유형별_탐지대응룰북_및_종합관제보고서_한글가독성_전면개정본.docx) | 18개 주석 증적 스크린샷과 7대 룰북이 수록된 공식 운영 보고서 |
| **01. 요구사항** | [`docs/01-requirements/README.md`](docs/01-requirements/README.md) | 망분리, 듀얼 IDS, SIEM 요구사항 정의서 (FR / NFR) |
| **02. 아키텍처** | [`docs/02-architecture/README.md`](docs/02-architecture/README.md) | HLD, 시스템 토폴로지 및 [TLS 복호화 아키텍처](docs/02-architecture/TLS_DECRYPTION_AND_REVERSE_PROXY_ARCHITECTURE.md) |
| **03. 상세설계** | [`docs/03-design/README.md`](docs/03-design/README.md) | LLD, nftables 방화벽 룰셋 및 디코더 매핑 명세서 |
| **04. 구축계획** | [`docs/04-deployment/README.md`](docs/04-deployment/README.md) | 30단계 구축 공정표 및 런타임 베이스라인 |
| **05. 테스트** | [`docs/05-testing/README.md`](docs/05-testing/README.md) | 12대 테스트 케이스(TC) 및 자동화 실행 가이드 |
| **06. 탐지공학** | [`docs/06-detection/README.md`](docs/06-detection/README.md) | Suricata vs Snort 문법 비교 및 MITRE ATT&CK 매핑 |
| **07. 조사표준** | [`docs/07-investigation/README.md`](docs/07-investigation/README.md) | 14단계 침해사고 조사 표준 절차서 (NIST SP 800-61 준용) |
| **08. 침해사고** | [`docs/08-incident/INC-20260824-001.md`](docs/08-incident/INC-20260824-001.md) | 실제 다단계 킬체인 침해사고 심층 분석 보고서 |
| **09. 장애해결** | [`docs/09-troubleshooting/README.md`](docs/09-troubleshooting/README.md) | 포트 미러링 미도달, Wazuh 디코더 상속 등 실무 트러블슈팅 기록 |

---

## 🛡️ License & Contact
- **Project Name**: Aegis SOC Detection & Monitoring Lab
- **Repository**: [https://github.com/sureasdufo1-hue/Aegis.git](https://github.com/sureasdufo1-hue/Aegis.git)
- **License**: MIT License
- **Author**: Aegis Detection Engineering & SOC Operations Team
