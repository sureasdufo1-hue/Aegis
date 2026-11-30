# EV-ELK-012 — 보존 표식 경보의 Manager·EVE·ELK 연결

**PASS — 후행03의 보존 원행 한 건 연결만.** 초기01의 내부 선별 FAIL과02의 사전 차단은 보존한다. 원 네트워크 실행은 BLOCKED·복구만 ONLINE26이며, 이번 결과는 현재 신규 경보·침해·원천 적격성·총괄 실행 PASS가 아니다.

Evidence ID: EV-ELK-012  
Requirement: 지정된 Manager LF 원행 한 건과 원 EVE·제한 ELK 문서의 연결 대조  
Design: 승인 ADR013/014·ADR024/025, 기존 Manager source binding·원문 비복사·미검토 판정 유지  
Implementation Phase: 정상 HEAD1·무해 문자열 HEAD1의 보존 결과에 대한 독립 Wazuh 읽기 후행03  
Test: 새 인계·현재 자원 확인 후 정확 Manager inspect→하루 archive metadata/최대1MiB 선별 exec→inspect 각1회  
Scenario: 보존 SID9010001/rev3, flow1661446284956519; 원 SQL 문자열 지표이며 SQL 실행·침해 시험 아님  
Timestamp: 후행03 UTC2026-11-30T00:07:48.025659~00:07:49.837833; 원 EVE23:41:57.660139Z는 변경하지 않음  
Component: 기존 Wazuh Manager4.14.7·로그 볼륨·보존 EVE·ELK8.19.20 metadata DTO  
Expected: 지정 raw SHA의 단일 완성 LF 행과 Manager ID/Agent001/100102 level10·flow/tuple/SID/rev/HEAD/URI 결속  
Actual: 보존된11월29일 압축 로그의 지정 LF1건·Manager ID·원 EVE 및 선택 ELK metadata/ID/hash 일치  
Result: **PASS — 보존 단일 연결 범위; 초기01/02 FAIL·원 실행 BLOCKED 유지**  
PCAP: 재인수 없음; Sensor 단독 파일이나 과거 paired 근거를 이번 가시성 PASS로 승격하지 않음  
Rule: 원천9010001/rev3, 실제 Manager100102/level10·Agent001; 새 규칙 없음  
Incident: source NOT_VERIFIED·accepted=false·UNRESOLVED 유지  
ATT&CK: 원 규칙 metadata와 실제 행위 판정 구분; 침해·SQL 실행 미인수  
Git Commit: 이 문서를 포함한 전달 commit의 Git 이력 참조; 확정 SHA 추정 없음

## 읽은 원천과 제한

기존 source admission은10,676B/SHA `50aa2e08d35bf8afb3b98afc44eb789b7236b038287afd2f9d8aff3b843752e2`, binding SHA는 `64e15a51f547d46d2be74d5cea60fead104d0fb3afbf15f11b91266d422e6aee`다. 같은 정확 Manager ID·hostname/name·image ID/4.14.7·로그 볼륨·StartedAt을 전후 대조했다. 새 source admission·권한·설정 변경은 없다.

보존 EVE append는16,065B/SHA `2fec0e110f8bc4bfb7521816cc37a90c8d3e201679c1114709ec6b46f990f1b5`다. 그 안의 선택 alert는1건, 완성 LF1301B/SHA `bb83b546c70c8bcfea87e74d8219fd325f5c82419e137cece844f14e7809ca16`이며 시각23:41:57.660139Z·10.77.20.20:45130→10.77.30.20:80·SID9010001/rev3·HEAD와 선택 URI를 로컬에서 대조했다. 원문/packet/URI는 이 공개 근거에 새로 복사하지 않는다.

보존 ELK DTO는311,967B/SHA `cbcaa36dff6673a60d3e14449c92a7e89eff95b45e5bc65b4f2d8b6b6cd11b1d`다. HTTP200/CONNECTED로 **반환100·total104**이며 전체 확인이 아니다. 지정 문서 ID `fdae3f52898d08f731ce49620a89cd261e9788679e71257cc0cf1bb9a07d67eb`와 source record SHA `6bb01718b37753e38edbad2dd129b8feecb1b7b4634d0b0bc2bb7cd320a2d834`의 항목은 선택 범위에1건이었다. 이를 현재 새로 조회한 경보나 원문 신원 인수로 표시하지 않는다.

## 최초01 Manager 단회 읽기 — 당시 FAIL

정정된 guard 바이트 pin 영수증 `62ed0351b0eff47dda285a25d8c530935816d06c88f2c105ff85295013d98eca`와 실제 파일 SHA·PID/생성 시각·현재 표본·기한/자원 경계를 먼저 확인했다. native 명령은 **inspect1·exec1·inspect1**뿐이며 모두 exit0/stderr0이었다. exec는 고정 `/var/ossec/logs/alerts/alerts.json`을 O_RDONLY/NOFOLLOW로 열어 snapshot tail≤1MiB의 완성 LF 행만 선별하도록 제한했다. raw/full_log/payload는 출력·새 사본·공개 자료로 내보내지 않았다.

선별 프로그램은 `BOUNDED_SELECTED_MANAGER_LINK_NOT_CONFIRMED / UNAVAILABLE`만 반환했다. 어떤 내부 조건이 실패했는지는 이 출력만으로 확인할 수 없다. 원행0·다수·파일 조건·typed metadata 불일치 중 하나라고 단정하지 않는다. Manager ID와 원행 byte 연결은 미확보이며 추가 읽기/자동 재시도는0이다.

`manager-event-link01.private.json`은4,342B/SHA `cb90f60e64779b51ebc17343c143ef4eabd073e692e7f9de120090d54b10e2d2`다. 원 실행 wrapper의 PASS는 총괄 인수로 사용하지 않는다. ONLINE proof build 실패와 복구 scope를 따르며 원 실행은 **BLOCKED**, 별도 복구 관측은 **ONLINE26**이다. 원 실행 영수증15,866B/SHA `99e4af800ab15f6a23b82c8e7c3ed43326ca80bc20edd4f1169a217a8f773b94`를 변경하지 않았다.

## 최초01 Phase Result

Phase: 보존 단일 표식 경보의 Manager 연결 읽기  
Status: **BLOCKED**

### Completed
- 지정 source binding·Manager 전후 신원, 보존 EVE1건·ELK 선택 문서1건을 각각 확인했다.

### Runtime Values
- 고정 Wazuh4.14.7·기존 로그 볼륨·원 source NOT_VERIFIED; Manager 원행 연결은 미확보.

### Tests
- native 읽기3명령, 추가 ES/콘솔 API·SSH·서비스·모델·권한 변경·원장 쓰기·재시도0.

### Evidence
- 위 보존 source 파일·선택 LF·실제 단회 읽기 영수증의 bytes/SHA.

### Issues
- 내부 선별 거부의 정확한 조건과 Manager ID/원행 연결은 NOT VERIFIED. 총괄 원 실행도 BLOCKED.

### Changes
- 신규 메타데이터/읽기 영수증만 작성. 기존 source·원문·원장·판정·실패 이력은 변경하지 않음.

### Git
Branch: 기존 작업 브랜치 유지  
Commit: 전달 commit의 Git 이력 참조  
SHA: 작성 시점 확정값 추정 없음

### Gate
Gate: 공식 전체 게이트  
Result: **10 PASS / 4 BLOCKED 유지**, 전체 **IMPLEMENTATION IN PROGRESS**

### Next Phase
이번 선별 읽기의 미확보 조건을 먼저 식별한다. 새 표식 송출·재조회·원문 복사로 결과를 덮지 않는다.

## 후행 로컬 원인 검토·02 사전 차단

최초 native 실행에 사용한 프로그램을 로컬에서 재구성한 SHA가 영수증의 `bf6a197a92bcdaa141e4047406f7651db2ada86da571cbbf9fea97694d8498c6`와 정확히 일치했다. 그 원본을 별도 보존하고 AST에서 LF/NUL이 각각 실제1바이트임을 확인했다. 프레이밍 escape 오류로 추정하지 않는다. 기존 source collector와 다른 native timestamp 해석 조건은 검토 대상이나, 실제 실패 원인으로 아직 확정하지 않았다.

원인 단계와 boolean만 구분할 별도02를 준비했으나 **native 실행 전 다시 중단**됐다. UTC2026-11-30T00:03:39에 operation 기한07:03:12.265344는 남아 있었지만 `stop_guard=true`였다. 종료 영수증 파일은 없었으며, 그 이유나 다른 guard의 존재를 추정하지 않았다. source 상태를 무시하거나 guard 파일을 바꾸지 않았다.

`manager-event-link02.private.json`은865B/SHA `7afb060c6a1088d0679997f7642b19111170be145aaa783acaffafc4178a6f6b`로, PREFLIGHT/OPERATION_EXPIRED_OR_STOPPED·native0이다. 추가 날짜별 파일 목록·로그 내용 읽기도0이며, 최초01 FAIL을 원인 확인 성공으로 바꾸지 않는다. 이 문서의 앞5,745바이트 초안도 SHA `67e02948c3e92bd42722694329481c1ae6983ed16055f0eaf7c6ebb5191835b4`의 create-only 사본으로 보존했다.

## root가 보고한 실제 UI — Manager 연결 인수와 별도

root의 실제 CUA 보고에서 Kibana overview의 규칙100102 필터는1건이었다. 같은 **UTC23:41:02~23:42:02**의60초 구간에서 Discover의 선택 문서 `fdae3f52…`·source record hash `6bb01718…`·3,430B·Agent001·level10과 metadata 표를 확인했다. 이는 선택된 보존 자료 한 건의 화면 관측이며, 반환100/total104 전체를 확인한 결과가 아니다. 작성자는 Kibana에 접속하거나 화면을 재조작하지 않았다.

기존 UI 조사 흐름에 업무 `af72c23f-57de-4b03-b0ca-501bcd32a12d`가 명시 등록됐다는 root 보고도 받았다. 원천은 NOT_VERIFIED를 유지하며 이 기록 작성자가 원장을 다시 조회·수정하지 않았다. 이 보고 시점의 Manager 연결은 아직 BLOCKED였다. 업무 등록·보존 화면의 한정 사실을 현재 신규 경보 승인·SQL 실행·침해·총괄 원 실행 PASS로 승격하지 않는다. 후행03의 연결 결과와 별개로 공식 전체 상태는 **IMPLEMENTATION IN PROGRESS**다.

## 후행03 — 인계 후 독립 Wazuh 보존 읽기

root는 이전 ELK 세션의 guard 종료·소유3종 정지를 별도 완료했고, 새 표준 runner의 첫 native TLS_REJECTED로 ELK3종이 정지한 상태에서 **Wazuh 보존 사례 단독 읽기**를 명시했다. `old-session-handoff.private.json`은1,042B/SHA `8f185d17833d7dd4975b85a92d7d06fcaa4aad431f7273eb9e529e4f9ab05e48`다. 옛 `stop_guard=true`를 수정하거나 무시해 ELK를 재개한 것이 아니다. Wazuh는 이 인계와 독립이며 새 서비스·guard·ELK 기동은0이다.

기존 `host_resources()`로 native 직전 RAM20,479,623,168B / C78,027,845,632B / I37,810,204,672B 여유를 확인해5/30/15GiB 기준을 충족했다. 정확한 Manager ID/image/name/볼륨/StartedAt의 전후 일치를 확인하고 **inspect1·exec1·inspect1**만 수행했다. exec는 고정11월29일 archive의 파일 metadata만 최대32개로 식별한 후, 그날의 **`ossec-alerts-29.json.gz`** 한 파일만 읽었다. 다른 날의 파일 내용은 읽지 않았다.

압축 파일은60,634B·link1이었다. O_RDONLY/NOFOLLOW의 FD와 이름·inode·권한·크기·mtime/ctime을 전후 대조했고, gzip 해제는 **최대1MiB**로 제한했다. 실제925,411B에서 EOF가 확인됐고 지정 hash의 완성 LF 행은1건이었다. 전체 로그·회전 무손실·다른 source 행을 인수한 것이 아니다. 원문이나 full_log/payload를 host로 내보내지 않았다.

| 후행03의 동일 항목 대조 | 실제 값 |
|---|---|
| Manager ID | `1795995717.492670` |
| Manager 원행 | 3,430B · SHA `6bb01718b37753e38edbad2dd129b8feecb1b7b4634d0b0bc2bb7cd320a2d834` |
| Manager 기록 시각 | `2026-11-29T23:41:57.718+0000` |
| 규칙·Agent | 100102 / level10 / Agent001 soc-sensor |
| ELK derived ID·document ID | `fdae3f52898d08f731ce49620a89cd261e9788679e71257cc0cf1bb9a07d67eb` |
| ELK 시각 | 원 기록23:41:57.718Z / 수신23:41:57.952849407Z, 서로 구분 |
| EVE·full_log 연결 | source JSON canonical 동일, full_log+원 LF1개의 SHA가 선택 EVE LF1301B/SHA `bb83b546…`와 동일 |
| 선별 필드 | flow1661446284956519·주소/port·SID9010001/rev3·HEAD·URI hash 모두 일치 |

### 확인된 collector 호환 결함

실제 framework Python은 **3.10.20**이었다. 최초01에 추가했던 native `datetime.fromisoformat` 조건을 **위 동일 hash 행의 실제 `+0000` 시각**에 적용하면 `NATIVE_ISO_TIMESTAMP_PARSE_REJECTED`로 거부됨을 내용 없는 boolean/code로 확인했다. 기존 collector가 쓰던 엄격한 timestamp 정규식으로 native 형식을 확인하고 host의 aware 시각 파서로 ELK 시각과 대조해 해결했다. 입력 시각·원행·event ID를 변환해 다시 저장하거나 판정/근거 guard를 약화하지 않았다.

이는 재현 가능한 collector의 시각 파서 호환 결함이다. 최초01 catch에는 내부 단계가 없었으므로, 그것이 당시 유일한 실패 조건이었다고 소급 단정하지 않는다. 01의 generic FAIL,02의 native0 사전 차단과 각각의 원 영수증은 그대로 남긴다. 새 검증 framework·권한 확대·원문 저장 인수를 추가하지 않는다.

`manager-event-link03.private.json`은10,615B/SHA `c3638e41c6e7df4ce538baf51c584e5dafa23fe66edc88a03441764cc9ed8714`다. 추가 ES/콘솔 API·SSH·모델·서비스/권한/자격 변경·원장 쓰기·raw copy는0이다. source NOT_VERIFIED·accepted=false·incident UNRESOLVED를 유지하며 **보존된 한 건의 연결만 PASS**다. 원 네트워크 run의 BLOCKED/ONLINE26 복구·공식10 PASS/4 BLOCKED·전체 진행 중 상태는 바꾸지 않는다.

## 후행03 Phase Result

Phase: 독립 Wazuh 보존 사례의 단일 Manager·EVE·ELK 연결  
Status: **PASS** — 위 선택 원행의 metadata/ID/hash 연결 범위

### Completed
- 날짜 회전 후 실제 하루 archive를 식별하고 최대1MiB 읽기1회로 동일 원행과 EVE·ELK metadata를 결속했다.
- native Python3.10 시각 parser의 실제 거부 조건을 확인해 collector 형식 검사를 정합화했다.

### Runtime Values
- 고정 Wazuh4.14.7·동일 Manager/볼륨, native Python3.10.20·보존11월29일 gzip925,411B 해제 범위.

### Tests
- native3명령·원문/시각 변경0·추가 트래픽/ES API/SSH/모델0. 원01/02 FAIL 유지.

### Evidence
- 최초01/02·원 program pin·새03·인계·보존 EVE/ELK의 선택 hash manifest.

### Issues
- 원 네트워크 run은 BLOCKED, ONLINE26은 복구만 인수. 현재 신규 경보·SQL 실행/침해·회전 무손실 미인수.

### Changes
- private 선별 collector의 고정 단계/형식 해석만 정합화. source·원문·제품 설정·자격·원장 변경0.

### Git
Branch: 기존 작업 브랜치 유지  
Commit: 이 근거를 포함한 전달 commit의 Git 이력 참조  
SHA: 작성 시점 확정값 추정 없음

### Gate
Gate: 공식 전체 게이트  
Result: **10 PASS / 4 BLOCKED 유지**, 전체 **IMPLEMENTATION IN PROGRESS**

### Next Phase
root가 확인한 보존 사례의 화면·기존 조사/보고서 흐름과 이 한정 연결을 결속한다. 같은 native 읽기를 반복하지 않는다.
