# EV-HOST-027 — 소유 chroot에서 실제 파일 I/O 검사

Evidence ID: EV-HOST-027  
Requirement: 운영 transaction 전 실제 파일 primitive의 격리 검사  
Design: 단일 auth 승격 준비 / Root 외부 admission 분리  
Implementation Phase: Phase10–12 제한 배포 준비  
Test: owned-fs-probe01 / Root raw review01  
Scenario: 실제 Linux 시스템 호출, SYNTHETIC 복제 파일, 패킷 송신0  
Timestamp: 2026-11-25 19:33:02–19:33:17 UTC / 2026-11-26 04:33 KST  
Component: auth_fd_io01 / clone selftest01 / soc-sensor의 새 private rootfs  
Expected: 운영 경로에 쓰지 않고 lock·사본·CAS·원자 교체·복제 원복 관측  
Actual: 직접 자식69721 exit0, 정확한 오류 원인/해시/격리 identity와 전후 보호 일치  
Result: PASS — 소유 chroot의 파일 primitive만  
PCAP / Incident / ATT&CK: NOT VERIFIED; 새 IDS·트래픽·인증 시험 없음  
Rule: 후보4d98와 원문43a를 복제 파일에만 사용; 운영 auth 교체0  
Git Commit: 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

Root가 exact absent base/run/rootfs를 held dirFD·create-only/root0700/fsync로 만들었다. 실제 chroot 루트는 `(64512,269251)`, 운영 루트는 `(64512,2)`였다. 생성한 AUTH/STATE/LOCK3개 inode도 외부 운영 대상과 달랐다. 자식은 inert 모듈을 먼저 읽고 fork 전 실제 FD목록0–5가 soft상한1024 안에 있는지 확인한 뒤 stdin과 FD3–1023을 닫고 chroot/chdir(`/`)했다. selftest는 `/`의 실제 held FD와 외부 루트 핀·세 대상의 부재를 확인한 후에만 복제 파일을 만들었다.

실제 flock 비차단 충돌, create-only 사본·journal, auth/state의 정확한 preimage CAS·temp fsync/replace/dir fsync/readback, auth의 복제 원복, 중복 CAS 거부,245,760B stream 해시와 본문 미보유를 확인했다. 잠금 충돌은 정확한 `LOCK_ACQUIRE_FAILURE`와 EAGAIN/EWOULDBLOCK만, 중복 거부는 `NO_AUTOMATIC_CAS_RETRY`만 인정한다. 아무 I/O 오류를 성공으로 세지 않는다. 사전 fake 검토에서 발견한 두 모호한 조건을 닫은 최종 핀으로 실행했다.

복제 auth의 후보 SHA4d98와 원복 SHA43a·사본 SHA43a가 일치했다. 이것은 **운영 복구 시험이 아니다**. 실패/timeout을 포함해 자식 raw stdout·SHA·exit/signal·부분 결과를 private 영수증으로 보존하는 wrapper를 사용했고, 이번 직접 자식은 exit0/강제 회수 없음으로 종료했다. 전체1116B 자식 원문을 다시 파싱해 선택 결과와 대조했다.

운영 AUTH/STATE/LOCK/controller4개의 전체 byte SHA·파일 메타데이터·ancestor identity는 전후 동일했고 initial/final ONLINE15/finalized/unarmed fullguard가 통과했다. SSH를 닫았다. 운영 설정·서비스 제어·IDS 호출·시험 트래픽은0이다. 새 소유 clone 파일은 보존했다. 관리 SSH/sudo 로그·atime·소유 진단 디렉터리 생성은 발생할 수 있다.

## Phase Result

Phase: 파일 I/O component의 실제 격리 검사. Status: PASS — clone 한정.

### Completed

- 실제 커널/파일시스템에서 잠금·사본·교체·복제 원복·거부 조건을 관측했다.
- 운영 경로·원문과 clone의 루트·대상 inode를 분리해 대조했다.
- 결과 원문·보호 가드·자식 종료·SSH 종료를 연결했다.

### Runtime Values

정확한 inode·PID·해시·시각은 [selected](owned-fs-selected.json)를 따른다. 운영 권한이나 현재 전체 상태를 증명하는 값은 아니다.

### Tests

실제 clone probe1회 PASS. 별도의 component Root282회귀는 synthetic draft83/FD58/Service99/host proof42의 **fake** 검사이며 실제 서비스 제어를 포함하지 않는다.

### Evidence

[Manifest](artifact-manifest.json): 고정 source·실제 raw transport/child·전후 guard·Root 검토·관련 fake 검토 해시.

### Issues

ServiceIO의 실제 SC/kernel peer·inactive InvocationID·실제 stop/start와 Root transaction admission은 BLOCKED다. ONLINE 사본은 이후 VALIDATION 사본을 대신하지 않는다. 실제 Lab 복원·Wazuh 연동·전체 gate도 미인수다.

### Changes

운영 source·서비스·망·VM·고정 버전은 유지했다. 신규 private clone 경로만 만들었으며 재사용·삭제하지 않았다.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD 및 manifest.

### Gate

Gate: 후보 운영 승격 / SIEM / E2E / Release. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

실제 service backend의 읽기 전용 관측과 소유 격리 unit의 lifecycle 의미부터 확인하고, 별도 Root admission·복구·fresh 양 role 상태를 결속한다.
