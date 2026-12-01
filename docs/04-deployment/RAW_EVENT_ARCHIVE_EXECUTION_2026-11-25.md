# A안 원문 보관·resolver 실행 — 2026-11-25

사용자가 승인한 [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md)의 `keyword 해시 + manifest`를 로컬 파일 보관·resolver로 구현했다. 새로운 서비스·DB·포트는 필요하지 않았다. [증거 EV-REPO-016](../../evidence/EV-REPO-016/metadata.md)에 코드·시험·실측·실패 이력의 범위를 연결한다.

## Phase Result

Phase: ADR-015의 파일 보관·조회 및 명시적 원문 field fragment

Status: PASS

Scope: 아래 repository 회귀와 이미 검토된 역사 원문 두 개의 로컬 NTFS roundtrip. 전체 UnifiedSecurityEvent·5-parser·실제 ECS index 저장/조회 인수는 별도 BLOCKED다.

### Completed

- [RawArchive](../../analyzer/raw_archive.py)는 기존 증거 방식 안에서 새로운 run·record 파일만 배타적으로 생성한다. 이전·부분 실행 폴더를 채택하거나 파일을 덮어쓰지 않는다. 쓰기 도중 인터럽트를 포함한 실패는 그 instance를 재사용하지 못하게 한다.
- framing 포함 실제 입력 bytes의 `sha256:<64 lowercase hex>`를 manifest key로 사용한다. 같은 원문은 여러 observation으로 유지하고 각 보관 파일을 별도로 검증한다. 입력 참조·보관 사본·미검증 upstream 참조와 record/전체 파일 hash 범위를 구분한다.
- 원문·manifest·seal의 길이·SHA와 관측 파일 identity를 검증한다. 외부에 보존한 seal receipt 없이 package를 자동 신뢰하지 않는다. 최종화 후 이 API의 추가 쓰기를 거부하며 filesystem WORM을 주장하지 않는다.
- Windows UNC/device 경로는 첫 filesystem 조회 전에 거부한다. 일반 drive-letter 문법만으로 local volume을 증명하지 않으며, 이번 실행의 guard는 실제 Fixed/NTFS·owner·DACL·reparse 경계를 관측했다.
- 원문 저장·조회 전 명시적 정책과 callback을 요구한다. 원문 반환은 별도 flag·조회 전 인가·검증 후 release 판단을 거친다. 기본 export는 원문을 제외하고, 허용된 명시적 export만 keyword와 정확한 `event.original` field fragment를 반환한다.
- Windows FD와 경로의 서로 다른 `ctime_ns`를 따로 보존한다. 각 API 내부 전후의 전체 metadata 비교, 다른 identity/time 필드·정확한 원문·hash 검사는 유지한다. [TRB-019](../09-troubleshooting/TRB-019-WINDOWS-ARCHIVE-METADATA.md)에 실제 실패·진단·교정을 기록했다.

### Runtime Values

실제 원문 보관은 **2026-11-25 00:58:25–00:58:32 UTC / 한국09:58**에 실행했다. 로컬 Python3.13.14와 PowerShell7.6.9를 사용했다. lint는 설치돼 있던 Ruff0.16.4로 확인했다. 패키지 설치·보안 제품 버전 변경은 없었다.

입력은 [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)의 EVE1301B와 Manager3435B 두 파일이다. 전체 LF 포함 SHA는 각각 `3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc`, `c929024e639cac8c2b1fdd67ba3c7b480a1ebbcbac40fae752c65c9654424bb3`이다. 로컬 reader offset0/FD identity는 원래 guest의 offset/identity가 아니다.

EVE를 한 번 더 add해 **2 digest keys / 3 archive observations / 6,037B**를 보관했다. 이는 multimap의 반복 보관 시험이며 새로운 native 탐지 세 건을 뜻하지 않는다. 재개방 뒤 세 사본의 bytes와 명시적 field fragment의 UTF-8 bytes가 입력과 정확히 일치했다. metadata-only export에는 원문이 없었다.

실제 manifest4461B의 SHA는 `66a5fe7ae105315e37c6ab9de7e6cd42c78952110e3a484a7b43d51c2f01a3b9`, seal487B는 `4889c5bbc7ea7a65b0f7532055a77a0eef3f0d51e0a0dc94bf293d6427fd0c06`이다. raw files·전체 manifest·ACL 원문은 private runtime에 유지하며 기존 원문을 새 공개 dataset으로 중복 반출하지 않는다.

### Tests

최초 전용 시험은 **38개 중20 FAIL /18 PASS**였고 원문을 보존했다. 진단01에서는 재현하지 못했으며, 생성/쓰기 사이25ms를 둔 진단02에서 FD·경로의 `ctime_ns` 차이를 실제 확인했다. 같은 파일의 mtime/birthtime은 일치했다. 교정 뒤43개 회귀가 통과했다. 주석·시험 style 정리 후 **01:03:03–01:03:07 UTC의 최종 시험도43 PASS /0 FAIL /0 ERROR /0 SKIP**였다. 전후4source hash는 같았고 최종 test SHA는 `c95cacdfcf0c222fab552b4b7804e3d3f3e3a7b671a9198d8955f831c435aaec`다. 두 번째43개와 누적해86개로 세지 않는다. 최종 새 제품·전용 test 두 파일의 Ruff 검사도 통과했다.

회귀는 정책 거부·기본 원문 비노출·정확한 재개방·복수 관측·hash 범위·record/manifest/seal 변조·잘못된 외부 seal/경로·배타 생성·예산·부분 실패·인터럽트 이후 재사용 거부를 검사한다. Windows cross-API ctime 차이만 허용하고 같은 FD/같은 path의 ctime 변화와 다른 metadata 변화는 계속 거부한다. 시험의 합성 입력·fake 권한/policy callback은 실제 NTFS 보안 인수가 아니다.

Root의 실제 권한 helper는 **388응답 중386 PASS /2 FAIL**이었다. 두 FAIL은 새 빈 run/records 디렉터리의 최초 ACL 검사다. 각 디렉터리를 현재 사용자와 SYSTEM만 허용하도록 준비한 뒤 통과했고, 원문 파일의 ACL은 쓰기 전에 읽기 전용으로 검증했다. 388개 모두 PASS라고 보고하지 않는다. 정책21회는 STORE3·RESOLVE6·RELEASE6·EXPORT_METADATA6이며, 두 입력의 정확한 hash·길이·source type allowlist에 한정해 모두 허용됐다. 일반 DLP/RBAC 구현·평가가 아니다.

실제 준비01은 실행기의 record/total 상한 조합 오류로 쓰기0건에서 BLOCKED였다. 준비02는 새 빈 폴더의 권한 준비 오류로 원문0건에서 BLOCKED였고 그 partial을 보존했다. 별도의 새 빈 폴더 probe에서 `SeSecurityPrivilege` 실패를 관측한 뒤 DACL 변경분만 적용하는 .NET 방법을 확인했다. 이전 실패 폴더를 채택하지 않고 별도 새 run03에서 위 roundtrip을 통과했다. 각 소유 helper는 exit0/종료를 확인했다. 권한 상승·감사 정책 변경은 사용하지 않았다.

실제 native03의 제품 SHA는 `968cbaa2a6ad7ceb8f924e27508390bea3de30089fbe6443c03e98c70fc5b4f9`다. 그 뒤 제품 수정은 두 callback의 예외 비노출 목적을 설명하는 lint 주석뿐이다. 최종 제품 `ca2eb52d9292470059690e9d2470043d9a231a5dbe3b51555c9add7127c61c11`과 AST가 정확히 같음을 별도 검증했다. 이 정적 동등성은 실제 native 실행을 추가한 것으로 세지 않는다.

### Evidence

- [EV-REPO-016](../../evidence/EV-REPO-016/metadata.md): 전용 JUnit·동결 소스·원문 실측 receipt·ACL 요약·정책·외부 seal·실패 이력·출처 분류.
- [EV-REPO-015](../../evidence/EV-REPO-015/metadata.md): 이전 reader/기존 소비자59개 회귀. 이번에 재실행하거나 보관 시험 수에 합산하지 않았다.
- private `runtime/raw-preservation-2026-11-25/`: `archive-01/02/03` 시험 이력, `measured01/02/03` 실측 영수증, ACL/policy 원문, 새 보관 run, source preimages와 `native-closure-01.json`.

### Issues

- 실제 ECS storage writer·mapping 설치·index 재조회, 승인5-parser/공통 모델·Normalizer·영속 DLQ는 아직 인수가 필요하다. 이 field fragment는 전체 ECS 문서나 해당 요구의 완료가 아니다.
- [DESIGN-ISSUE-005](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 EVE→Manager 원문 UTF-8 일치 FAIL은 유지한다. 기존 native Wazuh Agent 경로에 이 Python 모듈을 배포하지 않았다.
- 저장·반출 guard는 신뢰하는 local 호출자의 실제 정책 판단을 요구한다. 이번 exact-two-input allowlist를 범용 PII 분류·마스킹·server-side 사용자 인가로 확대하지 않는다.
- API의 read-only 상태·metadata 비교는 filesystem WORM·악의적 관리자 차단·원자적 snapshot·모든 동시 변경 탐지를 뜻하지 않는다. 기존 보존/보안정책과 별도 운영 인수가 남는다.
- EVE/Snort의 현재시각 fallback·필수 IP 기본값은 다음 P0 수정 대상이다. native Snort logger에 seconds가 없는 yearless 원문에서 연도를 추정하지 않는다.

### Changes

새 제품 `analyzer/raw_archive.py`, 전용 `tests/test_raw_archive.py`, 승인 ADR·관련 계약 문서, 실행·문제 기록과 선별 증거를 추가했다. 승인 VMware 네 역할·세 zone·고정 주소·무L3 passive 센서와 보안 제품 버전은 유지했다. 원래 PCAP/EVE·이전 봉인 증거는 그대로 보존한다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 기존 작업 변경을 보존한다.

### Gate

Gate: 로컬 원문 보관·resolver·명시적 field fragment  
Result: PASS — 위 시험·역사 원문 두 개의 NTFS 실측 범위  
Gate: 기존 EVE→Manager 엄격한 원문 일치  
Result: FAIL — 이전 실측 그대로  
Gate: live ECS 저장/재조회·전체 SIEM/E2E/Release  
Result: BLOCKED

정식 `evidence/runtime-gates.json` SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`와9개 최소조건 PASS/5개 BLOCKED는 변경하지 않았다.

### Next Phase

source timestamp·필수 IP를 엄격하게 정규화하고 잘못된 입력의 원문·오류 진단·다음 정상 record 복구를 검증한다. 이후 승인된 공통 모델·parser·실제 저장 경로를 연결하고 같은 실측 PCAP의 Snort HTTP 검증·실제 GUI·조사/튜닝을 이어 간다. **IMPLEMENTATION IN PROGRESS**.
