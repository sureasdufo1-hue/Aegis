# TRB-012 — 전체 Manager tmpfs 복원 중 호스트 C: 여유 변동

Date: 2026-11-24 (Asia/Seoul)  
Phase: 운영 검증 1 — 전체 Manager 데이터의 일회용 native 복원 시험  
Status: BLOCKED  
Scope: 최초 실제 복원 중단·소유한 clone 정리·원래 컨테이너 복귀, 새 한정 작업 예산 준비

## Symptom / Environment

[EV-HOST-016](../../evidence/EV-HOST-016/metadata.md)의 실제 전체 cold archive를 입력으로 `Wazuh-Tmpfs-Restore-20261124-01`을 실행했다. 고정 Manager `4.14.7` 이미지, network none, 게시 포트 없음, read-only root, 전체 11개 영속 트리와 런타임 경로의 tmpfs, queue 13GiB, container memory 14GiB·swap 0을 사용했다. 원본 운영 볼륨은 clone에 연결하지 않았다.

실제 시작 시 host available은 23,060,602,880 bytes였다. 실제 archive member 크기로 계산한 시작 조건은 **20,988,796,928 bytes**였다. 이는 반올림한 파일/member 할당 11,325,120,512 bytes + native slack 1GiB + host reserve 8GiB의 한정 작업 산식이며 VM RAM 크기를 가정한 값이 아니다. 현재 VMX 관측에서 네 승인 VM은 각각 4096MiB이며 이 시험에서 하드웨어 설정을 바꾸지 않았다.

CID·실제 owned image/label/mount 계약, 작은 metadata fixture, 실제 cgroup/no-swap·queue tmpfs 확인과 READY/GO barrier는 통과했다. 이후 **`C free drift256MiB guard`**가 동작해 중단됐다. RAM 부족으로 판정한 결과가 아니다.

## Expected / Actual

| 실제 관측 | 결과와 의미 |
|---|---|
| API configuration | 13개 member, 일반 payload 114,098 bytes의 내용·UID/GID/mode/type/link readback PASS |
| Manager etc | 77개 member, 일반 payload 2,835,682 bytes의 같은 readback PASS |
| Manager logs | 405개 member, 일반 payload 31,538,728 bytes의 같은 readback PASS |
| 전체 queue | 시도 도중 중단. 완료된 queue readback 항목 없음; BLOCKED |
| SQLite·native config/start·API 복원 | 해당 단계 도달·성공 증거 없음; NOT VERIFIED |
| 최소 관측 host available | **13,492,891,648 bytes**, 실행 중 8GiB 조건보다 큼 |
| 중단 원인 | 새 clone 작업에 설정한 전체 host C: free 감소 256MiB 한계 |
| owned clone | `974c3be8e44186f1ddc0d57e8ed5a615c93e74902fe48da258582919817c5a7b`; 동일 image/label/원본 볼륨 미연결 확인 후 stop exit0, 제거 확인 |
| 원래 컨테이너 | Indexer→Manager→Dashboard로 동일 ID/이미지·마운트·승인 실행 포트에 복귀 |

guest 보고서는 `KeyboardInterrupt / Owned clone interrupted`와 세 완료 트리만 기록했다. 이것은 부모 resource guard가 소유한 일회용 clone을 정리한 결과이며, 전체 queue나 native 서비스 복원 성공으로 해석하지 않는다. 완료한 작은 metadata fixture의 입력은 **SYNTHETIC**, Linux 실행/커널 관측은 **RUNTIME**으로 구분했다.

## Root Cause / Observability Limit

R05는 전체 host C: free 감소를 256MiB까지 허용했다. archive payload는 I:의 read-only 입력과 Linux tmpfs 사이에서 처리했으며 C: archive staging을 하지 않았다. 그러나 C: free는 같은 호스트의 다른 작업·VM 일시 파일·backend 활동까지 합한 값이다. 특정 파일/프로세스가 만든 변동으로 귀속할 증거는 확보하지 않았다.

최종 C: free는 38,093,467,648 bytes, Docker VHD apparent/allocated는 133,753,208,832 bytes였다. 이는 앞선 cold archive 기준의 133,719,654,400 bytes보다 32MiB 크다. **R05가 자기 시작 시의 C:/VHD baseline을 보고서에 저장하지 않았기 때문에 이 차이를 R05 단독 증가량으로 계산할 수 없다.** 256MiB guard 동작은 확인됐지만 실제 C: delta의 정밀한 재계산에는 관측 공백이 있다.

기존 설정·볼륨의 불일치나 TAR 손상, RAM 부족이 원인이었다고 주장하지 않는다. 기존 원본과 cold archive는 유지했고, 중단된 tmpfs 내용을 성공 사본으로 남기지 않았다.

## Single Reviewed Change / Prepared Re-test

root는 **새 실행 단위에 한정한 예산**을 명시적으로 채택했다. 과거 보고서나 기존 helper를 수정하거나 예전 실패를 PASS로 바꾸지 않는다.

- 절대 C: free **29GiB 이상**을 유지한다. 이전 helper의 29GiB 값을 낮추지 않으며 이를 새 전역 설계 최소값으로 정의하지 않는다.
- 이 새 한정 작업의 전체 host C: background drift는 **1GiB 이하**, Docker VHD 실제 할당 증가는 **128MiB 이하**, I: free는 **20GiB 이상**이다.
- archive C: staging 금지, 모든 복원 payload는 tmpfs, 전체 11개 트리, 원본 볼륨 제외, 이미지·버전·주소·서비스 정책을 유지한다.
- 실제 member 기반 시작 산식과 실행 중 host available **8GiB** guard, WSL ceiling, container **14GiB/swap0**, queue **13GiB**, owned cleanup·원본 복귀는 유지한다.
- R06은 **첫 guard와 owned stop 이전**에 disk/memory/limits baseline을 별도 private JSON과 최종 report에 저장한다. 모든 guard는 예외를 올리기 전에 latest sample·최소 여유·최대 drift/VHD 증가·실패한 검사와 한계를 기록한다.

VM 정상 종료로 생긴 C: 여유는 일시 운영 상태에 따른 관측이며 영구 용량 확보로 설명하지 않는다. 새 실행도 실제 자원 admission을 만족해야 한다. 실제 full native 재시험 결과는 별도 증거로 판단하며 이 문서는 그 결과를 선취하지 않는다.

## Evidence / Preservation

| 보존한 자료 | SHA-256 |
|---|---|
| `I:/SOC-Lab-Recovery/Wazuh-Tmpfs-Restore-20261124-01/result.json` — 실제 BLOCKED | `829b491e06d7e9ff6caabc19f2074738f17de780ae00027c912034d95c5e9d0f` |
| 같은 private run의 `guest-result.json` — 세 트리만 완료 | `7d2b37115d6cf206adda709c105f5980ff88aa58f0936f8027ea97fd150c4c0f` |
| 같은 run의 `guest-ready.json` | `05ab232a7e34aaeb9e2582102bb90bd9b5a8794f2bf185aaf62b7143293650ea` |
| 같은 run의 `host-go.json` | `c91e6cf5e2263b028f9f840e8337c30bf07b299958f9547793450c4f81d61493` |
| 보존한 실제 R05 controller | `5e8bc6b99901f3331832ff9c2f8afa0496b4a658b9d1645a9d6ec330cbfe438e` |
| 새 한정 작업 R06 controller — 준비만 | `cafbb35f6b3173c5c4d51d89ec88a69c0d79ef9453e5f14fc5cd05bdc1b34c08` |
| 로컬 20개 resource 경계·관측 보존 fixture 보고서 | `294eae84e317ecd849465ba579f9a9e5c672d1c4eb3651e065695563e5ba079a` |

로컬 fixture는 **SYNTHETIC**이며 실제 native 복원 PASS를 대신하지 않는다. 새 R06·private baseline은 ignored `runtime/ops-validation-2026-11-24/`에서 추적한다. 실제 R05 실패·private 자료와 원래 세 컨테이너 복귀 기록은 그대로 보존한다. [EV-HOST-016](../../evidence/EV-HOST-016/metadata.md)의 cold archive PASS와 [EV-HOST-017](../../evidence/EV-HOST-017/metadata.md)의 선택 설정 복원 PASS는 각각의 원래 범위이며 전체 Manager queue/native 복원이나 전체 release로 확대하지 않는다.
