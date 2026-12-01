# TRB-010 — Victim 송신 offload와 캡처 방향 구분

Date: 2026-11-24 (Asia/Seoul)
Phase: 8, 12, 제한된 Lab 정찰의 패킷 가시성·PCAP 검증
Status: PASS
Scope: 새 ingress 캡처와 Sensor 양방향 원본의 방향별 대조 한정

## Symptom / Environment

VMware의 `soc-victim/ens33`과 무L3 `soc-sensor/ens38`에서 실제 `10.77.20.20 → 10.77.30.20` SYN2개 대조군을 동시에 캡처했다. 최초 `recon-syn-neg-20261124-01`은 양쪽 캡처·프로브 자체는 종료했으나 전체 대조가 `Checksum/offload ambiguity; original PCAP retained`로 **BLOCKED**됐다. 이 결과를 성공으로 변경하지 않았다.

| 최초 원본 | records | bytes | SHA256 |
|---|---:|---:|---|
| Sensor 양방향 | 6 | 480 | `e48a600a3ebb085f34b4e6082451d31fdcb8be8ded01600d7dc8f1ca4ad46c96` |
| Victim 양방향 | 6 | 476 | `4a4e69cc23ddee6cb4e9b0682eb037adbbcf1b92f2fac86ab756cf9fac20f591` |

Sensor 원본6개 frame의 IPv4/TCP checksum은 모두 유효했다. Victim의 송신 frame 검사에서 중단됐다. 동일 record 수가 같은 관측 바이트나 검증 성공을 뜻하지 않았다.

## Observed / Expected / Root Cause

읽기 전용 `ethtool -k ens33`에서 Victim의 `tx-checksumming: on`, `tx-checksum-ip-generic: on`을 확인했다. 네트워크·서비스 설정은 변경하지 않았다. 송신 호스트의 offload 완료 이전 캡처와 이후 Sensor 관측의 checksum 차이에 부합한다. offload 비활성화 대조 실험은 수행하지 않았으므로 그 실험으로 원인을 입증했다고 주장하지 않는다.

기대 조건은 실제 Attacker→Victim 트래픽이 Victim 수신 지점과 무L3 Sensor에서 같은 원본 frame으로 관측되고 모든 보존 record가 무결성 검사를 통과하는 것이다. Victim TX를 wire와 동일한 관측 지점으로 취급했던 방법을 교정했다.

## Single Change / Resolution

새 R02 도구에서 **Victim만 `tcpdump -p -Q in`으로 수신 방향을 명시**했다. Sensor는 기존 양방향 패시브 캡처를 유지했다. 인터페이스/IP/route/NIC offload/방화벽·VM 배치·버전은 바꾸지 않았다.

검증은 다음 범위를 모두 유지한다.

1. 양쪽 새 원본 PCAP의 SHA256, 전체 EOF·record 길이·L2·IPv4/transport checksum을 모든 record에 적용한다.
2. Victim의 **모든 ingress record**와 Sensor의 정확한 Attacker→Victim 부분집합을 whole-frame SHA multiset으로 비교한다. primary SYN뿐 아니라 같은 방향의 커널 RST도 포함한다.
3. Sensor의 역방향 응답은 원본에 그대로 보존하고 checksum을 검증한다. Victim 수신 전용 PCAP과 같은 총 record 수를 요구하지 않는다.
4. checksum 예외 허용·보정·PCAP 재작성·실패 record 제거는 하지 않는다. 대조용 방향 선택과 원본 PCAP 변경을 구분한다.

## Re-test / Actual

| 새 실측 | primary probes | Victim ingress records | Sensor 전체 records | Sensor 역방향 records | 결과 |
|---|---:|---:|---:|---:|---|
| `recon-syn-neg-20261124-02` | SYN2 | 4 | 6 | 2 | PASS |
| `recon-syn-pos-20261124-01` | SYN3 | 5 | 8 | 3 | PASS |
| `recon-diag-baseline-20261124-01` | ICMP 요청3 | 3 | 6 | 3 | PASS |

각 새 케이스에서 모든 원본 record의 checksum 검사와 Victim 전체 ingress↔Sensor 동일 방향 whole-frame 대조를 통과했다. 위 PASS는 해당 케이스·방향·관측 창의 인수다. 캡처별 `dropped by kernel=0`을 확인했지만 `received by filter`와 `captured`가 다를 수 있다. **전체 네트워크 packet loss는 NOT VERIFIED**이며 서로 다른 방향의 총 record 차이로 손실률을 계산하지 않는다.

Snort 오프라인 검증에는 checksum이 유효한 **Sensor 전체 양방향 원본 PCAP**을 사용한다. Victim 파일을 재구성해 대신 사용하지 않는다.

## Evidence

private 원문은 `runtime/recon-validation-2026-11-24/` 아래에 보존하며 Git에 추가하지 않는다.

| 실제 기록 | SHA256 |
|---|---|
| 최초 `recon-syn-neg-20261124-01/comparison.json` | `d984a7cb420ca7f8449570958e114237fd43057dfae6d98162cebee342a33e4c` |
| `victim-offload-observation-01.json` | `95a0c1ec3650a325ada179c95b0ff1e79db51a24072435520f2029179a429091` |
| 재시험 `recon-syn-neg-20261124-02/comparison.json` | `0125c6a5d0e036382940e7ee776cccab40b144d2d0a501c7b724d2024ffa9a4b` |
| `recon-syn-pos-20261124-01/comparison.json` | `8332c9bd4ee09de3e4ceba4fd9ca274e5a9a0bc003cef2e69ac831baa223e006` |
| `recon-diag-baseline-20261124-01/comparison.json` | `7416624294f888d1a800171ba56ea2ea8927cdd6d50a0bbd249b5ce75b9c0a4b` |

R02 capture/probe/검증기의 고정 source pin은 `helper-pins-r02.json`, 합성 로컬56개 시험은 `helper-selfvalidation-r02.json`에 별도로 보존한다. 합성 시험을 위 실측 PASS의 근거로 사용하지 않는다.

관련: [시험 계획](../05-testing/RECON_CASE_VALIDATION_PLAN_2026-11-24.md), [Snort 비교](../06-detection/RECON_SYN_THRESHOLD_COMPARISON_2026-11-24.md), [실행 기록](../04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md).

## Rollback / Limits

이전 소스·실패한 최초 원본·감독 기록을 보존했다. NIC나 서비스 설정을 변경하지 않았으며 소유한 일시적 tcpdump만 종료했다. 이전 Victim 양방향 파일을 성공으로 재분류하지 않는다. 재현 대상 밖의 전체 트래픽·처리량·재부팅 지속성·전체 E2E는 이 변경으로 검증하지 않았다.
