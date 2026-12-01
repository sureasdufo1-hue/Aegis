# Wazuh 복구·저장소 운영 지침 — 실측 기준

기준 자료는 [EV-HOST-016](../../evidence/EV-HOST-016/metadata.md)의 실제 cold04 보존, [EV-HOST-017](../../evidence/EV-HOST-017/metadata.md)의 선택 설정 파일 복원, [EV-HOST-018](../../evidence/EV-HOST-018/metadata.md)의 전체 Manager 한정 native tmpfs 복원이다. 승인 VMware 네 역할·고정 주소·패시브 센서·Suricata/Snort/Wazuh 고정 버전은 유지한다. 이 지침은 디스크 이전·확장·삭제나 새 인프라 도입을 실행하는 승인이 아니다.

## 확보한 사본과 한계

전체 Wazuh 영속 트리 14개의 정지 상태 TAR는 **11,329,839,104 bytes / 10.552GiB**이며, 그중 전체 Manager queue가 **11,284,705,792 bytes / 10.510GiB**다. I:의 새 private 디렉터리에 직접 저장했고 binary stream/disk SHA·전체 EOF·내용과 숫자 metadata 원장을 검증했다. 실제 출처는 RUNTIME이다. 선택한 guest 설정 6개 사본의 111개 파일/link 복원은 별도 실측이며 전체 VM·서비스 복원을 의미하지 않는다.

**C:와 I:는 같은 물리 Disk0의 서로 다른 partition이다.** I: 사본은 변경 실수·선택 파일 복구를 위한 보존 지점이며 Disk0 고장에 대비한 독립 재해복구가 아니다. 전체 OS/VM disk, RTO/RPO, 전체 SIEM 및 무손실 이벤트 연속성은 별도 검증 대상이다.

| cold04 실측 | 시작 | 최종 |
|---|---:|---:|
| C: free | 27.494GiB | 31.486GiB |
| I: free | 71.870GiB | 61.317GiB |
| Docker VHD apparent/allocated | 133,719,654,400 bytes | 같은 값 |

TAR 이외를 포함한 I: free 감소는 11,331,325,952 bytes였다. 이전의 2,105,540,608·6,408,896,512 bytes 불완전 queue 사본과 실패 보고서도 보존한다. 불완전 사본을 정상 archive나 복원 입력으로 재사용하지 않는다.

## 실제로 적용할 한정 작업 예산

일반적인 장기 용량 보장과 이번 한정 시험 조건을 구분한다. 이전 helper의 29GiB guard를 수정하지 않았고 이를 새 전역 설계 최소값으로 소급 정의하지 않는다.

| 실행 단위 | 제한 / admission |
|---|---|
| 새 I: 직접 cold archive | queue 최대 16GiB, 전체 TAR 최대 18GiB, 별도 metadata/input 최대 128MiB, I: reserve 20GiB |
| 새 전체 Manager tmpfs 복원 | root가 명시한 **이번 작업 한정** C: free 29GiB 이상·C: background drift 1GiB 이하·Docker VHD 할당 증가 128MiB 이하·I: free 20GiB 이상 |
| tmpfs 실제 RAM | archive member의 반올림 할당 **11,325,120,512 bytes** + native slack 1GiB + host reserve 8GiB = 시작 시 **20,988,796,928 bytes / 19.547GiB** 이상 |
| 실행 중 RAM / Linux 경계 | host available 8GiB, WSL 실측 ceiling, container memory 14GiB·swap 0, queue tmpfs 13GiB |
| 격리·원본 보호 | 이미지 pin·network none·게시 포트 없음·read-only root·원본 volume 미연결·I: input read-only·새 private output만 writable |

C:에 queue payload를 staging하거나 영속 clone을 만들지 않는다. archive를 I:에서 읽어 Linux tmpfs에 복원하고, 실제 내용·UID/GID/mode/type/link readback, SQLite·native config/start/API를 검증한 다음 소유한 일회용 clone만 정리한다. 이 과정은 영속 디스크 재해복구 시험과 구분한다. inode·ACL/xattr·nanosecond mtime·disabled feed 처리·Filebeat→Indexer/E2E 전체 검증을 숫자 권한/내용 검증으로 대신하지 않는다.

VM 정상 종료로 생긴 RAM·C: 여유는 **일시적인 유지보수 상태**다. 현재 VMX의 네 승인 VM은 각각 4096MiB로 측정됐고 RAM 설정을 변경하지 않았다. VM 기동 후 같은 여유가 유지된다고 가정하지 않는다. 정확한 config/network 사본과 정상 종료 admission을 먼저 확인하고, 필요한 VM만 정상 종료한다. 원래 VM은 승인된 순서와 자원 조건으로 다시 기동하고 실제 boot ID·설정·네트워크·서비스를 확인한다.

## 최초 전체 복원 실패를 보존하는 방법

[TRB-012](../09-troubleshooting/TRB-012-TMPFS-RESTORE-HOST-STORAGE-DRIFT.md)의 실제 tmpfs01은 **C: free 감소 256MiB guard로 BLOCKED**였다. 최소 관측 host available은 13,492,891,648 bytes로 RAM 8GiB 조건보다 컸다. API/configuration·etc·logs의 세 트리만 readback했고 queue·SQLite·native start/API 완료는 검증되지 않았다. 정확한 owned clone을 제거하고 원래 세 컨테이너를 복귀했다.

최초 보고서에는 job 시작 C:/VHD baseline이 없어 shared host 변동의 원인을 특정하지 못했다. 새 R06은 baseline disk/memory/limits를 첫 guard·종료 요청 전에 보존하고, 검사 실패 전에 latest/min/high-water/failing-check를 기록한다. 실제 run02는 [EV-HOST-018](../../evidence/EV-HOST-018/metadata.md)에서 한정 PASS로 인수했다. 11개 Manager tree·전체 queue의 내용/숫자 metadata readback, SQLite5, native 필수 상태와 인증 API를 검증했다. 156개 guard 표본에서 최소 host available13,001,035,776B, 최대 C: drift2,576,384B, VHD 증가0B였다. guard 표본의 범위와 최종 값은 구분하며 특정 C: 증가 원인을 귀속하지 않는다. 새 결과를 기록해도 최초 BLOCKED 결과와 원문은 고치지 않는다.

## 용량 부족을 해결할 다음 운영 선택

1. **현재 단기 경로:** I: 직접 archive와 admission을 통과한 tmpfs 복원을 사용한다. 기존 정상·불완전 자료, 원본 volume·VMDK를 모두 유지한다. 실제 가용량·시간·최대 증가를 새 run마다 기록하고 한계에 도달하면 해당 새 작업을 중단·정리·원본 복귀한다.
2. **독립 복구 사본:** 다른 물리 디스크/독립 장애 영역이 확보되면 새 private 목적지와 용량·ACL·health·장애 영역을 먼저 확인한다. 기존 I: 사본을 원본으로 유지한 채 binary 복사→전체 해시/길이·manifest 대조→복원 검증을 한다. 목적지/경로·피크 공간·원복을 검토하기 전 VM/Docker data 경로를 옮기지 않는다.
3. **장기 증가 예산:** 정상 운영으로 돌아온 뒤 같은 source의 queue/log/indexer apparent·allocated bytes, host C:/I: free, Docker VHD 할당량, bounded PCAP/EVE bytes를 동일 간격으로 다시 관측한다. 보호 자료를 지우지 않고 일별/최대 증가와 보존 요구를 산정한다. 짧은 실험 크기로 30일 보존이나 최대 부하를 보장하지 않는다.

cold04 종료 시 I: free 61.317GiB에서 reserve 20GiB를 제외하면 약 41.317GiB였다. **데이터 증가가 전혀 없다는 산술 조건에서만** 그때와 같은 크기의 사본 3세대, 또는 전체 TAR 상한 18GiB의 새 작업 2회를 계산할 수 있다. metadata·다른 데이터·성장·보존 hold를 고려하지 않은 보장이나 자동 보존/삭제 정책이 아니다. 독립 목적지의 새 한정 cold 작업은 예를 들어 최대 18GiB + metadata 128MiB + reserve 20GiB의 피크를 실제 목적지에서 충족해야 한다. 전체 VM disk 사본은 별도의 실측 용량·일관성·복원 예산이 필요하다.

`docker volume/image/system prune`, `down -v`, 원본 volume·VMDK·checkpoint·불완전 사본 삭제, VHD compaction이나 미확인 파일 정리를 공간 확보의 기본 절차로 사용하지 않는다. 미확인 삭제·소스/버전/정책 완화로 gate를 통과시키지 않는다.

현재 복구 성과는 한정 cold archive 보존·선택 설정 파일 복원·일회용 전체 Manager native/API 복원이다. 영속 VM/전체 SIEM·독립 재해복구·RTO/RPO·무손실성과 정비 후 새 패킷/SIEM 전달은 별도 인수 대상이다. 1515 서버·Agent와 VM 재기동의 최신 진행 상태는 [운영 실행 기록](OPERATIONS_VALIDATION_EXECUTION_2026-11-24.md)을 따른다. GATE-HOST-01 / GATE-E2E-01 / 전체 release는 이 지침으로 승격하지 않는다.
