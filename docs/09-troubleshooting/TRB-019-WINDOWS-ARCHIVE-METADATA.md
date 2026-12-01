# TRB-019 — Windows 원문 아카이브의 FD·경로 메타데이터 비교

Date: 2026-11-25 (Asia/Seoul)  
Phase: ADR-015 A안의 로컬 원문 보관·조회 구현 검증  
Status: **PASS — Windows 메타데이터 회귀·역사 2원문의 로컬 NTFS roundtrip 한정. 전체 ECS·Release는 BLOCKED**

## Symptom / Environment

[ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md)는 `aegis.raw_event_ref`를 framing 포함 입력 레코드의 `sha256:<64 lowercase hex>` keyword로 유지하고, 별도 manifest에서 각 관측과 보관 파일을 연결하도록 승인했다. 이 결정은 파일시스템 보관 구현·권한·실제 조회 성공을 자동 승인하지 않는다.

Windows에서 새 [RawArchive](../../analyzer/raw_archive.py) 단위시험을 실행했을 때 최초 38개 중 **20 FAIL / 18 PASS / 0 ERROR / 0 SKIP**였다. 실패 20개는 모두 `ARTIFACT_WRITE_IDENTITY_CHANGED`였다. 당시 제품 SHA는 `de9d48154c1d6a42aad9cdcfd560226a57b0089f21f353d68d18098ca22822cf`이며, 실행 전후 제품·시험·의존성 4개 SHA는 같았다. 입력은 임시 합성 레코드이고 ACL·정책 callback은 시험 대역이다. 실제 로컬 Python 실행과 실제 NTFS 권한 인수를 구분한다.

## Layer / Expected / Actual

실패 지점은 새 파일에 쓰고 `flush`·`fsync`한 뒤 열린 FD의 `os.fstat()` 결과와 파일명의 `lstat()` 결과를 전체 필드로 직접 비교하는 부분이었다. 같은 파일의 identity·길이·정확한 바이트를 보호하려는 의도였으나, 두 API의 `ctime_ns` 의미가 같다는 전제를 포함했다.

| 관측 | 실제 입력·방법 | 직접 관측한 결과 | 판정 범위 |
|---|---|---|---|
| 진단 01 | 새 합성 파일 32B, 생성 후 바로 쓰기 | FD·경로 비교 필드 차이 없음, 정확한 readback | 해당 시도에서는 현상 미재현. 최초 실패를 반박하지 않음 |
| 진단 02 | 다른 새 합성 파일 40B, 생성과 쓰기 사이 의도적인 25ms 간격 | flush 이후 `ctime_ns`만 다름. writer를 닫고 다시 읽기 전용으로 열어도 차이 지속 | 단순히 close하면 같아진다는 설명은 관측과 다름 |
| 진단 02 후속 읽기 | 같은 합성 파일의 time 필드만 재관측 | 두 API의 `mtime_ns`·`birthtime_ns`·identity·길이 일치, `ctime_ns`만 다름. 각 API 내부 before/after 값은 같음 | API 간 비교와 같은 API의 안정성 비교를 분리할 근거 |

후속 관측의 정확한 정수 값은 다음과 같다.

| 필드 | 열린 FD | 명명 경로 |
|---|---:|---:|
| `st_mtime_ns` | 1795567666071457500 | 1795567666071457500 |
| `st_ctime_ns` | 1795567666071457500 | 1795567666045501400 |
| `st_birthtime_ns` | 1795567666045501400 | 1795567666045501400 |

## Verified Cause / Remaining Cause

직접 확인한 구현 결함은 Windows에서 서로 다른 API의 `ctime_ns`까지 같은 값이어야 파일이 같다고 판정한 비교 계약이다. 관측한 차이를 파일 교체·손상으로 확정할 수 없는데도 이 조건이 정상 쓰기 이후의 readback을 차단했다. 실제 바이트는 진단에서 정확히 보존됐다.

Python 3.13 문서는 Windows의 `st_ctime[_ns]`가 deprecated이고 생성 시각에는 `st_birthtime[_ns]`를 사용하도록 설명하며, 필드의 의미와 해상도가 OS·파일시스템에 의존함을 명시한다. [Python 3.13 os.stat_result 문서](https://docs.python.org/3.13/library/os.html#os.stat_result)

CPython 이슈에는 Windows의 `stat`·`fstat` 간 유사한 ctime 차이와 birthtime 일치가 보고돼 있다. 이것은 관련 공식 프로젝트의 사례이며, 현재 설치된 Python 바이너리의 정확한 C 코드 경로·빌드 원인을 입증하는 자료는 아니다. 이 저장소에서 그 내부 원인은 **NOT VERIFIED**다. [CPython #157671](https://github.com/python/cpython/issues/157671)

## Single Change / Re-test

수정 제품 SHA는 `968cbaa2a6ad7ceb8f924e27508390bea3de30089fbe6443c03e98c70fc5b4f9`다. 이전 제품과 두 수정 차분은 private preimage로 보존했다.

- FD↔명명 경로 비교에서 **Windows의 `ctime_ns`만** 제외한다. POSIX 비교에서는 제외하지 않는다. 파일 유형·device·inode·uid·gid·mode·길이·link count·mtime과 실제 존재하는 birthtime은 계속 비교한다.
- 빈 파일의 권한 callback 전후와 읽기 전후에는 FD끼리, 경로끼리 각각 **ctime 포함 전체 메타데이터**를 비교한다. 새로운 파일은 최초 길이 0이어야 한다.
- 생성 FD identity를 쓰기 이후와 연결하고 정확한 길이를 확인한다. close 후 다시 읽어 정확한 바이트·SHA 및 FD 메타데이터를 검증한다. `ctime_ns`와 `path_ctime_ns`는 별도 보존하며, `birthtime_ns`는 실제 속성이 있을 때만 기록한다.
- 정책·ACL 확인 전 원문 쓰기 금지, O_EXCL, 입력·출력 예산, 실패 partial 보존 및 자동 재개 금지는 유지한다. 이 수정은 WORM·악의적인 root와의 경쟁 완전 방어를 보장하지 않는다.

수정 후 [전용 시험](../../tests/test_raw_archive.py)은 **43 PASS / 0 FAIL / 0 ERROR / 0 SKIP**였다. 새 시험은 Windows의 cross-API ctime 차이만 허용하고 다른 identity·mtime·birthtime 차이는 거절함을 확인한다. 같은 API의 ctime 변조는 빈 파일 guard와 읽기 단계 모두에서 계속 거절한다. 실행 전후 제품·시험·의존성 4개 SHA가 같다. 최초 20 FAIL / 18 PASS 기록은 해당 revision의 실패로 유지하며 최종 43개에 합산하지 않는다.

## Separate Actual Acceptance Attempts

실제 로컬 보관 시험은 합성 callback 단위시험과 별도다. 최초 두 시도는 **BLOCKED**로 보존하고 새 run의 결과를 구분한다.

| 시도 | 직접 확인한 결과 | 보관·권한 인수 |
|---|---|---|
| measured01 | `BOUNDED_ARCHIVE_LIMITS_REQUIRED`. runner의 total 8192B와 기본 record 1MiB 조합이 부적합해 RUN 생성 전 중단. 정책 callback 0회, root ACL 조회 1회, partial RUN 없음, 본인 ACL helper exit 0 | roundtrip PASS 아님 |
| measured02 | runner에 `max_record_bytes=4096`만 명시한 별도 시도. `PERMISSIONS_NOT_VERIFIED`, 정책 callback 0회, 새 partial RUN 보존, 본인 ACL helper exit 0 | 본 시도는 BLOCKED로 유지. 아래 새 빈 경로 진단·새 run의 결과와 분리 |
| measured03 | 새 run에서 실제 NTFS 권한 관측 후 역사 원문 2종을 3관측으로 보관·seal·재개방·resolve·명시 export. 2 digest keys / 3 observation IDs / 6037B, 3개 byte equality와 기본 metadata export의 원문 제외 확인, 본인 helper exit 0 | **PASS — 해당 역사 원문과 로컬 NTFS 경로만** |

measured02의 거절 이후 별도 새 빈 디렉터리 probe01에서 `PrivilegeNotHeldException`과 `SeSecurityPrivilege` 요구를 실제 관측했다. 원문 payload는 0개였다. 기존 실패 run은 채택하거나 수정하지 않았다. 기존 ACL의 보호·ACE 제거·추가를 메모리에서만 수행한 별도 진단은 성공했고 디스크 SDDL은 전후 같았다.

helper R05는 R04의 `Set-Acl` 한 호출만 `[IO.FileSystemAclExtensions]::SetAccessControl(DirectoryInfo, DirectorySecurity)`로 교체했다. 현재 사용자 소유·새 빈 하위 디렉터리만 대상으로 기존 ACE를 제거하고 현재 사용자와 SYSTEM의 FullControl만 설정하며, 실제 `Get-Acl` 결과를 다시 검사한다. privilege enable·UAC·audit 변경을 추가하지 않았다. 새 빈 probe02는 실제 **PASS**, Fixed/NTFS·현재 사용자 소유·허용 SID 2개·protected DACL·entries 0을 관측했다. 이 프로브 자체는 원문 roundtrip 시험이 아니다.

공식 PowerShell 소스의 `Set-Acl` 구현은 전체 security descriptor 복사 후 제한된 section으로 재시도하는 경로를 설명한다. 공식 .NET 소스는 `Persist`에서 변경된 Access/Audit/Owner/Group section을 선택한다. 이들은 helper의 API 선택 근거이며, `master`/`main` 소스를 설치 바이너리의 정확한 내부 원인으로 확정하지 않는다. [PowerShell FileSystemSecurity 소스](https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/namespaces/FileSystemSecurity.cs), [.NET FileSystemSecurity 소스](https://github.com/dotnet/runtime/blob/main/src/libraries/System.IO.FileSystem.AccessControl/src/System/Security/AccessControl/FileSystemSecurity.cs)

최종 실제 시도는 2026-11-25 00:58:25.503344–00:58:32.914863 UTC에 실행됐다. runner R03 SHA는 `1949c2879051bdde95b66f0c1ab8de4ae4dd51ac5d20f91411f389d5832b144c`, helper R05 SHA는 `f965d680eb77459cad8213a37bda433e8285b4b3acbb2e95f11976aa66b93c27`다. 원본은 이미 검토된 EV-E2E-005의 EVE 1301B와 Manager 3435B다. EVE를 다시 보관한 세 번째 관측은 새 IDS 이벤트·재송출이 아니다. 실제 보관 파일 3개의 전체 SHA는 각 입력 SHA와 같으며 합계는 6037B다. manifest 4461B와 seal 487B는 외부 seal 영수증으로 연결한다.

ACL 응답 388개는 최초 새 디렉터리 inspect의 FAIL 2개, 해당 빈 디렉터리 prepare PASS 2개, 디렉터리 inspect PASS 332개, 파일 inspect PASS 52개다. 이를 388개 모두 PASS라고 합치지 않는다. 정책 callback 21개는 STORE 3 / RESOLVE 6 / RELEASE 6 / EXPORT_METADATA 6이고 모두 해당 두 입력 allowlist를 통과했다. 소유 helper PID25332는 closed=true·exit 0이며 오류 목록은 비어 있다.

43개 시험의 fake callback과 이 실제 NTFS 관측을 구분한다. measured03은 위 보관 경로의 권한과 원문 roundtrip만 입증하며 일반 DLP·RBAC·WORM·upstream provenance 증명이 아니다. 새 게스트·IDS·Wazuh·Indexer·Dashboard·실제 모델 호출은 이 시도들에서 0회다. live ECS 저장·검색, 원래 EVE→Manager의 엄격한 UTF-8 원문 일치 FAIL과 전체 gate는 그대로 남는다.

## Evidence / Integrity

아래 파일은 private `runtime/raw-preservation-2026-11-25/`에 보존했다. 원문·대형 fixture·권한 SDDL은 이 문서에 복제하지 않는다.

| 기록 | SHA-256 |
|---|---|
| `archive-01-run.json` | `0142a2b226b3b7b608eb8e66ee44be970bfeff36d4d972097df70a9d0ae19f42` |
| `archive-01.xml` — 20 FAIL / 18 PASS | `099688bb33fa0dd892a4cac33d699cd84e06d858c6404936f97c1be2d7fbc284` |
| `pytest-archive-metadata-01/metadata-observations.json` | `98f97eb003068147cb4939729366964797bdbc40ce8f2b79c1e1ca4d27577118` |
| `pytest-archive-metadata-02/metadata-observations.json` | `8571e69ad47d0c9970c1be17aee9f19605bf09bf0b47320c6287d07bc55e15ba` |
| `pytest-archive-metadata-02/readonly-time-fields.json` | `02e14aa6884af97dd2a8ee647779a0d5eb8aba9462e4bc9c6e80e376caa5d5c6` |
| `archive-02-run.json` | `3f60590c5d8d77bd2c4ae7bd9197049d36802a992a993a9a8fdaa6365bc15d95` |
| `archive-02.xml` — 최종 43 PASS | `cbd73b8932d485dbf7081f6d0949f8d6d6a0ca8011e0c4f4241e317c475ab260` |
| `measured01-receipt.json` — BLOCKED | `46bf2a7008d31676e4c9825a148fe44014095e4bf63fb6d8e9eb293139a816cf` |
| `measured02-receipt.json` — BLOCKED | `de72da1710d642de7572189af8f58cfe1a33b39025d860277f7eb2f074123ef3` |
| `empty-acl-diagnostic-01.json` — 메모리 구성만·디스크 변경 0 | `056a34207d1b7a4a005ca61c6c9128f86ee6ad3bbb80e2c992fd1f5c88871e23` |
| `new-empty-acl-probe-01.json` — privilege FAIL | `07c778f1ca0006d8d52e3d77197df16942947342f2339478c8510878d3b952da` |
| `new-empty-acl-probe-02.json` — 새 빈 경로 한정 PASS | `f16cac191addb0ce1597bb1560c984f1e35da0d934d87a3e121639506a5437af` |
| `measured03-receipt.json` — 한정 roundtrip PASS | `fc6b3cf7c5fcfe84cb4f88020c9a632af4ffed56d2ac12efc67090feee1f49af` |
| `measured03-acl.json` — 388개 전체 응답 | `682d8046cb9c6269252e49aa6099270a1c03ee90eb0208505d4299e5f9bfce28` |
| `measured03-policy.json` — 21개 allowlist 판정 | `2862473a23aa945a55711c776918c0a9af2ad364c02673e321d73930385a48fe` |
| `measured03-external-seal.json` | `52ef4c3b98788283e551b3d0aa76a81c8401882ef98102a471c82bde7a9d6661` |

[EV-REPO-016 공개 증거](../../evidence/EV-REPO-016/metadata.md)는 후속 발행·manifest 검증을 마쳤다. 35개 payload·52개 출처를 검증했으며, 위 과거 실패와 한정 PASS 범위는 그대로 보존한다.

## Phase Result

Phase: ADR-015 로컬 원문 아카이브의 Windows 메타데이터 비교 수정  
Status: **PASS — 해당 로컬 메타데이터 회귀·역사 원문 roundtrip 범위만**

### Completed

- 최초 실패와 두 단계의 실제 진단을 보존했다.
- Windows ctime cross-API 비교를 한정 수정하고 로컬 합성 계약 시험 43개를 통과했다.
- 실제 빈 디렉터리 privilege 실패를 보존하고 DACL 변경 API만 한정 수정했다. 새 run의 실제 NTFS 원문 roundtrip을 통과했다.

### Runtime Values

- 진단 02의 ctime 차이와 실제 mtime·birthtime 일치는 위 표에 기록했다.
- 실제 보관 최초 두 시도는 각각 limit·permission guard에서 BLOCKED다. 새 measured03은 2 keys / 3 observations / 6037B의 로컬 roundtrip PASS다.

### Tests

- 최초 revision: 38개 중 20 FAIL / 18 PASS.
- 수정 revision: 43 PASS. 별도 합성 입력·fake callback에 대한 실제 로컬 실행이다.

### Evidence

- 위 private 기록의 전체 SHA와 [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md).

### Issues

- 실제 NTFS 권한 관측은 위 경로·관측 시점에 한정된다. 전체 사용자 인가·DLP·WORM을 검증한 것은 아니다.
- 기존 EVE→Manager의 엄격한 원문 UTF-8 일치 FAIL, 전체 5-parser/ECS 저장·조회와 전체 release gate는 이 수정으로 인수하지 않는다.

### Changes

- 새 문제 기록만 작성했다. 네트워크·서비스·버전·운영 정책 변경 없음.

### Git

Branch: 기존 작업 브랜치 유지  
Commit: 새 commit 없음  
SHA: commit 증거 추가 없음

### Gate

Gate: 로컬 RawArchive 메타데이터 회귀  
Result: **PASS — 43개 전용 시험 한정**  
Gate: 실제 원문 보관·재조회 인수  
Result: **PASS — measured03의 역사 2원문·로컬 NTFS roundtrip 한정, 앞선 BLOCKED 이력 보존**  
Gate: 전체 5-parser / live ECS 저장·조회 / Release  
Result: **BLOCKED — 이 작업에서 인수하지 않음**

### Next Phase

한정 결과를 공개 증거와 연결하고, 남은 parser·정규화·live ECS 저장·조회 계약을 별도로 구현·실측한다. 원래의 엄격한 원문 일치 실패와 기존 partial·실패 영수증을 보존한다.
