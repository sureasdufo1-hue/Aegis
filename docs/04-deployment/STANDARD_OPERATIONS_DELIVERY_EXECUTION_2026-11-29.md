# 표준 관제 운영일 전환·조사 절차 게시·소스 전달

2026-11-29 KST. [표준 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 host 콘솔과 기존 Wazuh를 사용했다. 새 관제 원천이나 인프라를 만들지 않았다. [INTEL028](../../evidence/EV-INTEL-028/metadata.md)은 이번 실제 관측·업무·문안 게시, [REPO032](../../evidence/EV-REPO-032/metadata.md)는 소스 전달 범위다. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

## 현재 관제와 조사

[정확한 날짜 검토](OPERATIONAL_READER_SCOPE_REVIEW_2026-11-29.md)에 따라 실제 존재·UUID·CORE23 scalar mapping을 확인한 `.2026.11.29` permission 하나를 추가했다. 기존 계정·비밀번호·mapping·과거 permission을 보존했고 같은6조건 DLS·GET/Search만 사용했다. 앱은 자정 직후15분 창에 필요한 `.28/.29`만 선택하며 검토 종료는 `2026-11-30T00:00:00Z`다. wildcard·다음 날짜·기한 자동 확대를 추가하지 않았다.

00:02:22Z에 승인 Lab의 Attacker→Victim 정상 HEAD를 한 번 실행해200/body0B를 관측했다. 같은 Sensor HTTP/alert 각1개와 새 Indexer metadata를 대조했다. 응답 banner의 SID2034636/rev2·Wazuh100100/level3이며 alert 방향은 Victim→Attacker다. 원 요청 방향과 구분한다. Manager 원문·새 PCAP은 이번에 수집하지 않았고 이 경로를 전체 SIEM/E2E 인수로 확대하지 않는다.

실제 browser에서 현재 목록·같은 조회창 그래프를 확인하고 업무 `6d19f339-fdce-49d5-a159-f2c1142001b6` 개정1로 접수했다. 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED·중요도/노출 UNKNOWN을 유지했다. journal은18→19 records, 기존18개는 같은 순서·내용이다. 표준8878 재시작 후 같은 업무와8238B 보고서/다운로드 SHA `d357e6740158e464da85dd4559d0a2efb16e66af5a1471c3d908c04ee10a42b8`를 확인했다.

조회 TTL 후 preview의 원천 binding이 UNAVAILABLE로 변해8247B 보고서가 나온 시점도 보존했다. 서로 다른 binding의 보고서에 동일 bytes를 요구한 첫 비교는 FAIL이다. 재시작이 journal의 보존 context를 등록한 뒤 CURRENT로 보인 것은 그 context의 일치이며 현재 수집 신선도나 원천 실측 승인이 아니다. [세 시점 기록](../../evidence/EV-INTEL-028/observed-report-state-transitions.json)을 따르며 첫 출력/FAIL을 덮어쓰지 않았다.

기존 reader로 private 필드 강제 projection은 빈 source, 다른 Agent 문서는404, 관리/cluster/다음 `.30` 조회는403이었다. 문서 쓰기 probe·새 계정·암호 변경은0이다. 읽기 조회의 범위·TTL과 보존 업무의 생존을 분리했다.

## 검토 결과의 수동 절차 게시

기존 후보의 동결 UNKNOWN2와 별도 수정 의견에서 [수동 조사 보충](../../playbooks/supplements/04_observation_evidence_scope_2026-11-29.md)을 게시했다. 6955B/SHA `95dc534e00c49daa1f91d1cfe080e2e18a20d4716422e99c837e833856d11ede`다. 정보성 metadata·등록 자산 후보·과거 사례·직접 확인한 자료의 범위와 시각 역할을 나누고, UNKNOWN 이유와 다음 수동 행동을 기록한다.

후보 업무의 기존 API/UI·고정 핀 다운로드·보고서에 연결했다. 기존17504B 보고서가 새18641B의 정확한 prefix이며 새 SHA는 `854e770ec97acfde8a47c9817ac3826af4a1dff6c312e028afc6728a46fb7259`다. 실제 다운로드가 같았다. 기존 auth19590B·Debian77981B·서비스 웹8105B 보고서는 그대로다.

검토 주체는 Codex의 LOCAL_SELF_REPORTED 절차 문안 검토다. 인증된 사람/운영 승인·RAG 등록·규칙 적용·효과 검증이 아니다. 원 후보 `d8e995…`·보충04 SHA·동결 답·PROPOSAL_ONLY/applied=false와 이전 FAIL을 유지했다. 선택 보충문서의 불가용은 기존 보고서를 막지 않는다.

## 재현 가능한 표준 소스

private 설정/자격·브라우저 산출물·scratch/export ZIP을 Git 전달에서 제외하고, 해시 대상 source/evidence의 원 bytes를 보존하도록 정책을 확정했다. CRLF·LF·혼합 줄바꿈·PCAP13파일의 실제 Git checkout을 먼저 대조했다.

표준 실행의 필요한 코드·정적 UI·설정 예시·공개 자료·시험 의존성204경로만 선택했다. 별도 Git 인덱스/export에서 working→Git blob→checkout의 길이/SHA가 모두 같았다. HEAD 포함615파일의 사본에서 선택14시험 파일을 실행해 **176 passed, 1 warning, exit0**을 얻었다. 앞선 영향66개와 중첩하므로 합산하지 않는다. skip0이며 기존 host 의존성과 Node를 사용했다.

사본에서 실제 표준 CLI를8881로 실행해 기본 bootstrap/root/static/overview200과 보존 경보5·사례3을 확인했다. reader 없는 기본 응답은 수신 NOT_VERIFIED·현재값 미구성이고 optional 업무503은 해당 기능의 미구성이다. 모델·private adapter·새 설치/다운로드0이다. 빈 OS의 의존성 설치·private 조사 상태 전체 재현·새 volume Wazuh 배포·전체 Release는 검증하지 않았다.

source commit의204개 blob을 실제 읽어 현재/export SHA와 다시 대조했다. 실제 stage176개에는 runtime/private/key/VM disk/render 경로가 없었으며 검토한 비밀 패턴에서 차단 발견0이었다. 전체 저장소/과거 이력·미인식 비밀 형식의 안전을 주장하지 않는다. Markdown hard break·기존 EOF blank의 diff whitespace FAIL은 기록하고 승인 문서/보존 snapshot의 bytes를 스타일 때문에 바꾸지 않았다.

## 현재 확인한 다음 배포 대상

00:21:41Z Sensor 읽기에서 실제 경로는 `/etc/suricata/rules/9020-auth-validation.rules`,374B/SHA `43a38deec5478167e03032b9d874104f428f30b2bbc9aa4730649ead20d2166a`, 선언9020001/rev2였다. service는 active/running·PID1605였다. 저장소 `9020-auth-bruteforce.rules`는1161B/SHA `4d98f57c88609aa1581225212e858b78786ce9b85fe4ecd5aa276b3a3b588469`·9020001/9020010 rev3다. 실제 loaded revision 인수는 이번 읽기의 범위가 아니다.

첫 collector는 저장소 파일명을 runtime 경로로 혼동해 없는 경로를 읽었다. 이후 기존 service 문서의 정확한 경로를 사용해 위 값을 확인했다. 파일·서비스 제어0이다. 다음은 복구 사본·구성 검사·기존 서비스 변경 조건을 갖춘 제한 반영이다. 이 배포의 차단을 독립 가능한 조사·인텔리전스 전달 전체에 전파하지 않는다.

## Phase Result

Phase: 표준 현재 관제·수동 조사 환류·소스 전달  
Status: PASS — 위 명시 관측/기능/전달 범위만.

### Completed

- 정확한 운영일 범위 전환, 실제 관측1건의 목록·업무·재시작/보고서, 별도 절차 문안 게시를 확인했다.
- 기존 journal18개·원 후보·모델 lock·이전 FAIL과 선택 보호 파일을 보존했다.

### Runtime Values

- 최종 표준127.0.0.1:8878 PID6868, private `runtime/reader-rollover-2026-11-29/console-standard.private.json`.
- 모델 NOT_REQUESTED/started=false. 소유 preview18696/8879와 export10680/8881을 정확한 명령·listener 확인 후 종료했다. 정상 exit0으로 주장하지 않는다.
- VMware·주소·패시브 Sensor·고정 모델/제품 버전·Manager 서비스는 변경하지 않았다.

### Tests

- 별도 export14파일176 passed·skip0, native 기본 CLI/HTTP, 실제 CUA 접수/다운로드·원본 prefix·재시작 보존.
- 첫 합성 fixture의 현재/동결 답 불일치1 FAIL, 잘못된 helper 스키마/파일명·서로 다른 binding 보고서 비교 중단을 보존했다. 제품 경계를 완화하지 않았다.

### Evidence

- EV-INTEL-028, EV-REPO-032. 원문·자격·사본·native 출력은 제한 ACL의 두 private 작업 디렉터리에 보존했다.

### Issues

- Suricata auth 운영 반영, 전체 조사/튜닝·시나리오·E2E/Portfolio 인수는 남아 있다. Debian 신원/현재 실행 버전·CVE 영향은 미확인이다.

### Changes

- exact-byte/ignore 정책, 표준 소스 전달, 별도 절차 route·읽기 projection/UI·보고서 부록, 정확한 reader entry1개와 새 private 구성.

### Git

Branch: main  
Policy commit: `52476c794ade2e91d7826fb43cd9390788b9fa38`  
Source commit: `0d0449ff7f0be6623ba7d6f0843f8ecf67cddb1e`  
Push: 없음. 다른 누적 변경은 별도 범위로 보존했다.

### Gate

Gate: 정식 원장14개  
Result: 기존10 PASS/4 BLOCKED 유지. 이번 전달/문안 게시를 TUNE·E2E·Release PASS로 승격하지 않는다.

### Next Phase

확인한 auth 운영 파일의 제한 반영과 대표 조사·튜닝의 남은 조건을 닫는다. 이미 확보한 GUI·전체14 PCAP·원문 저장 인수를 다시 선행하지 않는다.
