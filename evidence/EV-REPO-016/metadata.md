# EV-REPO-016 — 원문 아카이브의 로컬 회귀·역사 원문 NTFS roundtrip

Evidence ID: EV-REPO-016
Requirement: AGENTS17·18·24·28; 승인 ADR-015의 framing 포함 record digest keyword와 별도 manifest 관측 연결. 권한·원문보존·출처 분리.
Design: [승인 ADR-015](../../docs/02-architecture/ADR-015-RAW-EVENT-REFERENCE.md). VMware/passive IDS·고정버전 불변. 로컬 파일 package와 field fragment만; live ECS storage 미인수.
Implementation Phase: RawArchive 신설·Windows cross-API 메타데이터 한정교정·원문 보관/재개방/조회.
Test: 최초38중20FAIL18PASS→수정43PASS→style-only최종43PASS. 마지막43을 최종회귀로 사용하며43+43=86이나 이전59를 합산하지 않는다.
Scenario: 단위시험은 SYNTHETIC 입력/fake ACL·policy callback. 별도 actual NTFS는 이미 검토된 EV005 원문2종을3관측으로 보관한 실제 로컬 실행이며 새 Lab event가 아니다.
Timestamp: actual NTFS 2026-11-25T00:58:25.503344+00:00–2026-11-25T00:58:32.914863+00:00; 최종 시험시각은 tests/archive-03-run.json. 공개발행 2026-11-25T01:08:58.146212+00:00. 과거 capture/EVE·Manager 시각은 EV005에 유지.
Component: RawArchive/native968c·currentca2(comment-only AST동일)/현재전용testc95. actual ACL helper PID25332/closedtrue/exit0. IDS native 실행이 아니다.
Expected: 정책·빈파일권한 확인 후만 원문 저장, 정확한 bytes/digest/framing·multimap관측·external seal·재개방·명시 export, 기본 원문 제외.
Actual: 최종43/0/0/0, Ruff2filesPASS, native03 두digest/3관측6037B·재개방/조회/export exact·defaultomit. ACL388은386PASS2FAIL이며 아래처럼 구분.
Result: PASS — 로컬 합성 API 회귀와 해당 역사 원문·NTFS 경로의 roundtrip 한정. live ECS/5parser/일반DLP·RBAC·WORM/전체Release BLOCKED.
PCAP: 새 PCAP·송출·재생 없음. [EV-E2E-005](../EV-E2E-005/metadata.md)의 기존2원문을 중복 복사하지 않는다.
Rule / Incident / ATT&CK: 새 탐지·침해·기법 판정 없음.
Git Commit: 새 commit/stage/push 없음; 기존 main/3db8b8af434e824f664f72f4a31957a8afa9f00d.

## Phase Result

Phase: Local raw archive API and measured historical-input NTFS roundtrip

Status: PASS — 해당 한정 범위

### Completed / Runtime Values / Tests

[최초 JUnit](tests/archive-01.xml)은 실제 local38중20FAIL18PASS다. Windows FD/path ctime을 동일하게 보던 source de9d의 실패를 보존한다. [진단01](diagnostics/metadata-01.json)은 즉시쓰기에서 차이 미재현, [진단02](diagnostics/metadata-02.json)는 의도적25ms 분리 후 ctime만 달랐고 read-only reopen에도 지속됐다. [후속 시간필드](diagnostics/readonly-time-fields.json)에서 mtime·birthtime은 같았다. 해당 관측을 모든 Windows/파일시스템 구현의 원인으로 일반화하지 않는다.

교정은 Windows cross-API ctime 한 필드만 분리하고 같은 API의 ctime 포함 전후 strict 비교를 유지한다. 실제 있는 birthtime과 dev/inode/type/uid/gid/mode/link/mtime/길이는 계속 비교한다. [최종 JUnit](tests/archive-03.xml)은43PASS다. 승인 실패·변조·중단·partial 보존·예산·중복관측·기본 원문 비노출을 시험한다. NTFS 권한을 fakecallback 통과로 대체하지 않는다. [Ruff](checks/ruff-receipt.json)는 기존 설치 도구로2파일만 검사했고 설치·autofix를 하지 않았다.

native03는 source968c 실행이다. currentca2는 documented noqa2comment만 달라 [AST 동일 bridge](product-AST-equivalence.json)로 연결하고 새 native 실행을 만들지 않았다. [현재 source](sources/raw_archive-current.py)·[현재 test](sources/test_raw_archive-current.py), native 당시 및 최초 실패의 정확한 source snapshots를 함께 남긴다. archive02와03의43개를 중복합산하지 않는다. 기존 [59개 증거](../EV-REPO-015/metadata.md)도 별개다.

### Evidence / Actual NTFS / Changes

[실제 receipt](actual-NTFS-receipt.json)·[외부 seal](actual-external-seal.json)·[Root 읽기 closure](actual-root-closure.json)는 해당 NTFS run의 정확한 Root bytes다. 2digest keys/3observations/6037B이며 첫EVE1301B를 다시 보관한 관측은 새 IDS event가 아니다. Manager3435B와 EVE1301B 각각은 기존 SHA와 같고 raw source를 여기에 재복사하지 않는다. manifest4461B/66a5fe…와 seal487B/4889c5…는 external commitment로 연결한다. 원래 source reference는 caller-supplied/upstream NOT VERIFIED이고 retained copy의 stable FD 관측과 별개다. record digest·archive artifact digest·whole sourcefile/PCAP hash를 혼동하지 않는다.

[ACL 선택요약](actual-ACL-summary-selected.json)은 private 전체388응답의 field projection이다. 최초 새빈디렉터리 inspectFAIL2, preparePASS2, directoryinspectPASS332, fileinspectPASS52를 모두 보존하고388전부PASS로 부르지 않는다. source-pinned runner는 새로 만든 두 빈디렉터리만 확인하고 그 경우만 DACL 준비를 요청했다. 선택JSON은 whole native stdout이 아니며 private SID·SDDL은 출력하지 않는다. [정책21판정](actual-policy-decisions.json)은 STORE3/RESOLVE6/RELEASE6/EXPORT_METADATA6 모두 두원문 hash/size/source-type allowlist에 한정했다. 일반DLP·사용자인가 검증이 아니다.

[이전01](history/actual-blocked01.json)은 limit 불일치로 RUN생성 전 BLOCKED, [이전02](history/actual-blocked02.json)는 permissions BLOCKED/partial 유지다. [빈경로 진단 이력](empty-probe-history-selected.json)은 privilege FAIL와 새빈경로 PASS·메모리ACL구성 진단을 원문 roundtrip과 구분한다. 기존 실패 run을 채택·수정·삭제하지 않았다. current source는 기존원본 overwrite/adopt/delete 기능을 제공하지 않으며 WORM·악의적root 완전방어를 주장하지 않는다.

### Issues / Git / Gate / Next Phase

[TRB-019](../../docs/09-troubleshooting/TRB-019-WINDOWS-ARCHIVE-METADATA.md)의 실제관측 범위와 같다. actual permission guard는 해당 로컬 경로·관측 순간의 owner/DACL만 입증한다. 정책 callback은 검토된 두원문 이외 데이터의 자동승격·일반DLP 구현이 아니다. SACL/audit/권한상승 일반인수도 아니다. 기본export는 digest keyword만, 명시원문export는 별도 허용/guard를 요구하는 fragment이며 완전한 UnifiedSecurityEvent나 Indexer/ELK 저장·검색이 아니다.

원래 [EV005 strictUTF8 FAIL](../EV-E2E-005/correlation-and-representation-selected.json)은 유지한다. 이번 것은 최초보존EVE와 Manager를 각각 저장한 것이며 Wazuhfull_log 표현을 원EVE로 되돌리거나 live pipeline을 고친 것이 아니다. 전체5parser/ECS저장·질의·GUI·조사/튜닝·release와 정식 원장9/5는 승격하지 않는다.

Branch: main. Commit/SHA: 새 commit 없음. Gate: 해당로컬회귀/역사원문 roundtrip만PASS, 전체pipeline BLOCKED. Next: 남은 정규화·5parser·live ECS roundtrip은 별도 구현/실측. 발행 준비 중 새test·native·ACL·guest·API·모델 실행0.

[부모 최종 실행 기록](../../docs/04-deployment/RAW_EVENT_ARCHIVE_EXECUTION_2026-11-25.md)은 43개 최종회귀·native03/source968c·currentca2 AST bridge의 범위를 연결한다. Source index는 공개 전 읽은 exact 전체파일 SHA를 보존한다.

Child는 공개 전 실제 Wazuh8값과 JSON/base64/URL 변형·private-key/JWT를 검사했다. 부모 Lab 포함9값 최종 검토는 별도이며 이 발행은 그 완료를 미리 주장하지 않는다.
