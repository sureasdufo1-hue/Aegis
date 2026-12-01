# reader 재검토·새 실측1건의 현재→조사 연결

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**.

## Phase Result

Phase: 오늘 reader 범위 재검토, 새 정상/표식 대조, 현재 경보1건의 보존 조사·보고서 연결.
Status: **PASS — 아래 한정 인수 범위만**.

### Completed

[적용 전 검토](CURRENT_READER_AND_CASE_REVIEW_2026-11-26.md)에 따라 기존 계정/role/mapping을 재사용했다. 기존 `.24`/`.25`의24-leaf permission은 보존하고, 실제 UUID `VGL2PUx4RsWX5iaherxXIg`를 확인한 `wazuh-alerts-4.x-2026.11.26`에 CORE23-leaf entry만 PATCH1회 추가했다. DLS6조건·GET/Search·cluster/tenant 권한 없음은 유지했다. 새로운 계정·암호·own_index 변경0이다.

새 application은 오늘 index 하나만 최근15분/최대100건으로 읽는다. cache5초·freshness60초·수동 조회, **검토 종료2026-11-27 09:00 KST(00:00 UTC)**를 명시했다. 자동 날짜 확대·기한 연장·admin reader fallback이 없다. application 만료는 backend 계정/role의 자동 폐기를 뜻하지 않는다.

### Runtime Values

| 항목 | 실제 관측 |
|---|---|
| 새 source | `2026-11-26T10:53:43.474708Z` / KST19:53:43.474708 |
| Root 수신 | `2026-11-26T10:53:51.570526Z`, 원 수신 시각 보존 |
| 대상 | `10.77.20.20:45130 → 10.77.30.20:80`, 승인 무해 HEAD 표식 |
| 탐지 | Suricata9010001/r3, 정상 대조0건/표식1건 |
| Wazuh | `.26` index / `lWJ9F6IBdv-_rbnYfkFy`, 같은 source metadata1건 결속 |
| 조사 | `web-sql-20261126-01`, 같은 원문·PCAP·문서의14단계 보존 조사·동일 Markdown |
| 복귀 | G/S ONLINE generation23, finalized/unarmed·원래 full guard6조건, 네 VM 새 HTTPS200/TLS0 |
| 미리보기 | `127.0.0.1:8874`, lifespan off, 모델 호출0. 기존8873 listener는 변경하지 않음 |

BENIGN은 사용자 위임 Codex가 직접 수행한 무해 표식 한 흐름의 근거 검토다. 인증된 사람의 승인이나 일반 탐지 정확도·SQL 실행·침해 성공을 뜻하지 않는다. 원천/Manager 시각과 보고서 생성 시각을 구분한다.

### Implementation

기존 `ReviewedRetainedCases`에 caller가 명시한 expected_case_id와 facts의 일치를 요구하도록 확장했다. 기본 옛 case ID와 기존 AI2사례는 유지했다. 기존 LiveConsoleAdapter의 admission은 그대로이며, app이 같은 snapshot의 보존 case·metadata/source hash·rawref·manifest·index/doc·source timestamp·ONLINE commitment를 다시 대조한 행에만 조사 링크를 붙인다. 공개 등록 endpoint·자동 원천 탐색·새 서비스/DB는 없다.

화면에서 현재 행을 선택하면 **같은 경보의 보존 조사**로 명시적으로 범위를 바꾼다. 원 시각은 바꾸지 않는다. 현재 TTL 만료는 행/집계를 비우고 보존 조사·보고서는 유지한다. 현재 전체 사건 집계는 여전히 미검증이다.

### Tests

구현 묶음 뒤 관련 **370PASS**, 실제 UI schema 보완 뒤 해당 **17PASS**다. 겹치는 시험을 합산하지 않는다. 원본 경계 조건을 완화하지 않고 실제 alert schema에 없는 evidence_id를 case의 exact evidence_id로 결속하도록 바로잡았으며, 모순된 alert evidence_id가 주어지면 계속 거부한다. 기존 deprecation 경고는 보존했다. 신규 시험/retained module Ruff와 Python compile 검사를 수행했고 패키지를 설치/업그레이드하지 않았다.

실제 데이터로 확인한 범위:

- 최종 r05의 두 HEAD·4PCAP EOF/checksum/가시성·소유 capture 정리·EVE0/1·원 수신±600초·exact Wazuh1건을 기존 검증기로 확인했다. 현재 helper는 PID/실행파일/YAML/규칙/AF_PACKET/monitor무L3/52601·failed0·skipped0를 유지하며 `suricatasc` 실행 대신 기존 pinned AF_UNIX peer/소유권 검사를 재사용했다.
- 새 reader의 actual FLS 강제 full_log/packet/original/message projection은200+빈 source였다. cluster/security/다음 날짜는403, 관리 조회로 실제 존재를 확인한 다른 source 문서는 reader404였다. data write probe0이다.
- 실제 HTTP의 현재1건→같은 case→같은 report Markdown과 실제 Chrome의 행 클릭·14단계 조사·download 완료 이벤트를 확인했다. 다운로드 파일 전체 bytes/SHA는 별도 검증하지 않았다.
- 실제60초 TTL 뒤 현재 경보/집계 비움과 보존 조사·보고서 유지, 수동 새로고침의 정상 복귀를 확인했다. 서로 다른 조회창의 returned/withheld 수치는 고정하지 않았고 EPS·전체 사건 수·차단 성과를 만들지 않았다.

### Failures Preserved

첫 실행의 SSHException은 전환/HEAD 전 중단됐고, 새 읽기 전용 연결에서 원래 ONLINE15 guard를 확인했다. 원인은 NOT VERIFIED다. r02는 기존 고정 SHA의 YAML이5개 경로인데 adapter가4개로 가정해 전환 후 checkpoint에서 중단됐고 ONLINE17 복귀했다. r03은 정상 HEAD1회 뒤 중첩 실행 폴더의 offline dependency 경로 오류로 중단, ONLINE19 복귀했다. r04는 정상 HEAD1회 뒤 `/run` 부모 디렉터리 갱신 시각을 engine epoch에 포함한 비교 오류로 중단, ONLINE21 복귀했다.

최종 r05는 원 검증기의 실행 깊이를 유지하고 기존 YAML5개를 그대로 확인했다. 전체 raw IPC proof는 보존하되 process/socket/owner identity와 무관한 부모 directory mtime/ctime을 epoch 비교에서 분리했다. PID·socket inode/권한/peer·config/source hash 검사는 유지했다. 실제 기록의 차이가 두 directory time뿐임을 먼저 대조했다. 최종 r05 두 HEAD는 PASS이고, 이번 작업 전체 송출은 **정상3회+표식1회=4 HEAD**다. 실패 run을 삭제하거나 성공으로 바꾸지 않았다.

reader 사전 비교의 server `masked_fields=[]` 차이와 field-caps 부모 object 처리 중단도0변경 이력으로 보존했다. field-caps stdout의29는 부모를 포함한 response entry 수이며23개 scalar grant와 구분한다. 최초 UI는 없는 alert 필드를 필수로 검사해 fail-closed였고, 이를 수정한 후 실제 화면을 다시 확인했다.

### Evidence

[EV-E2E-007](../../evidence/EV-E2E-007/metadata.md)의 선택 관측·현재 화면·같은 조사·보고서·manifest, protected runtime의 원 PCAP/EVE/HTTP BODY/SSH/IPC/실패·복귀/JUnit·preimage를 연결한다. HTTP BODY·rendered UI·native 원문을 혼동하지 않는다. 앱 source/docs의 변경 전 사본8개를 먼저 보존했다.

### Issues

현재15분 밖의 사례는 current에서 사라지고 보존 실측에서 조회한다. 새1건의 Manager full_log UTF8 전체 비교·Snort 같은 새 PCAP·실제 ECS event.original 저장은 이번에 인수하지 않았다. 과거 UTF8 FAIL과 이전 BLOCKED를 유지한다. 새 계정/모델/허니팟·ES/Trial·collector framework·서비스 전환은 추가하지 않았다.

### Changes

기존 app/retained registry/console JS·관련2시험, private 명시 실행/주입·reader role의 한 entry·증거/문서를 변경했다. VMware/주소/NIC/센서무L3·고정 버전·탐지 룰·IDS 서비스 변경0. 승인된 출구 mode의 일시 전환 후 ONLINE 복귀는 위에 별도 기록했다.

### Git

Branch: main. Commit: 이번 없음. SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`. dirty 변경 보존, stage/commit/push 없음.

### Gate

오늘 reader/새1건 source→current→보존 조사·보고서: PASS. 정식 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, **9 최소 PASS/5 BLOCKED** 유지. 전체 SIEM/ANALYSIS/TUNE/E2E/AI/Release를 승격하지 않는다.

### Next Phase

새 source의 Snort 동일 PCAP 비교와 필요한 Manager 원문 비교를 기존 도구로 좁게 닫는다. 원문 저장의 ADR018 선택과 서비스 전환 조건은 해당 작업에만 적용한다. reader의 다음 날짜/기한은 새 명시 검토 없이 늘리지 않는다.
