# TRB-011 — 소유한 Wazuh 재시작과 client.keys inode 검증

Date: 2026-11-24 (Asia/Seoul)  
Phase: Wazuh의 실측 진단 오분류 수정·재시험  
Status: PASS  
Scope: 명시된 Manager 재시작 뒤 client.keys inode 교체를 별도 기록한 제한된 검증

## Symptom / Environment

고정 Wazuh4.14.7의 정상 ICMP 정찰 오분류를 수정하는 최초 적용 R04에서, native 후보 검사와 소유한 Manager 재시작 명령은 exit0이었으나 후속 보호 파일 대조가 `Protected configuration/key bytes or metadata changed`로 중단됐다. 해당 실행과 원복 결과는 **BLOCKED**로 보존한다.

실제 차이는 `/var/ossec/etc/client.keys`의 inode `2168972 → 100127`이었다. 파일 내용·SHA·168bytes·uid0/gid999·mode0640·device2096·link count1은 같았다. inode를 모든 단계에서 불변으로 가정했던 검사가 소유한 재시작 후의 원자적 교체를 구분하지 못했다.

최초 예외 처리에서 디스크의 이전 `local_rules.xml` 바이트는 복원됐지만 보호 파일 검사에서 다시 중단돼 두 번째 재시작이 완료되지 않았다. 따라서 **디스크 파일 복원과 당시 실행 중인 규칙 상태를 같은 것으로 판정하지 않았다**. 이 시점의 loaded rules는 NOT VERIFIED로 인정하고 후속 복구 기록에 명시했다.

## Expected / Bounded Change

규칙 파일의 단일 host bind inode·ACL을 보존하고 다른 보호 설정·키 내용·권한은 변경하지 않아야 한다. 이를 유지하면서 R05는 다음 조건에서만 client.keys inode 교체를 허용했다.

1. 해당 실행이 소유한 `wazuh-control restart`의 실제 exit0 완료를 먼저 확인한다.
2. **재시작 이후** `/var/ossec/etc/client.keys` 한 경로에만 inode 차이를 허용하고 전후 값을 기록한다.
3. 파일 SHA·바이트 수·uid/gid·mode·device·link count1 및 다른 검사 필드는 같아야 한다. 내용·권한·장치·링크 수 차이는 계속 거부한다.
4. 후보 native 검사 후와 live 파일 편집 후에는 기존의 엄격한 inode 동일 검사를 유지한다. 다른 보호 파일과 host bind의 inode/ACL은 예외 대상이 아니다.
5. 재시작 완료가 불확실하면 자동 재시도·겹친 재시작으로 복구됐다고 선언하지 않고 소유 프로세스를 먼저 확인한다.

키 내용 검사나 권한 정책을 완화하지 않았으며, live 키 파일의 chown/chmod로 불일치를 숨기지 않았다. 이 예외를 임의의 파일 변경 허용으로 확대하지 않는다.

## Resolution / Re-test

R05는 최초 BLOCKED 보고서의 정확한 SHA와 미확인 loaded 상태를 확인한 뒤 새 복구 단위에서 진행했다. 고정 이미지의 격리된 native `wazuh-analysisd -t`가 exit0인 것을 확인하고, 검토한 후보 규칙 바이트를 같은 host bind inode에 적용한 다음 소유한 Manager 재시작을 한 번 수행했다.

| 실제 항목 | 후속 결과 |
|---|---|
| 격리된 후보 native 검사 | exit0, 원본 볼륨 쓰기0; 소유 검증 컨테이너 부재 확인 |
| 소유한 `wazuh-control restart` | exit0 |
| 필수 daemon 상태 | analysisd·remoted·authd·db running 확인 |
| `wazuh-control status` | exit1 관측. 비활성화한 선택 daemon이 있어 필수 daemon의 실제 running 출력과 함께 판단 |
| client.keys inode | `100127 → 20056`, 별도 기록 |
| client.keys 내용·권한·장치·링크 | SHA·168bytes·uid0/gid999·0640·device2096·link count1 유지 |
| host `local_rules.xml` bind | 같은 inode·ACL 유지, 검토한 후보 바이트와 일치 |
| 기타 보호 설정·키 | 검사한 내용·권한·메타데이터 유지 |

이 구성·복구 검사 PASS는 탐지·튜닝의 완료를 대신하지 않는다. 이후 새 live SYN 탐지1건 유지와 정상 진단3건의 정보 분류·잘못된 MITRE 부재를 별도 추적했다. 결과는 [후속 조사 인수](../07-investigation/RECON_CASE_RETEST_CLOSURE_2026-11-24.md), [EV-TUNE-002](../../evidence/EV-TUNE-002/metadata.md), [EV-WAZUH-003](../../evidence/EV-WAZUH-003/metadata.md)에서 연결한다.

## Evidence / Preservation

원문·복구 사본은 ACL이 제한된 Git 제외 private 경로에 보존한다. 키 바이트·암호·JWT·인증서는 이 문서에 포함하지 않는다.

| 실제 보고서 | SHA256 |
|---|---|
| `runtime/wazuh-preparation-2026-11-24/config-20261124-01/recon-wazuh-recon-tune-20261124-01/result.json` — R04 BLOCKED | `c79a2f99515d2782cfc0df7d59437805607f1705bd516cf7ddc884302b4f8f17` |
| 같은 private 기준 경로의 `recon-wazuh-recon-tune-20261124-02/result.json` — R05 범위 내 PASS | `1e60f222e99fbf63ae4ea327e3f81278ba511ad07d264767bac25ea7d04d2812` |

최초 실패 보고서·당시 원본 XML·복구 중간 상태와 R05의 inode 교체 기록을 그대로 유지했다. 최초 시도를 성공으로 다시 쓰지 않았다. 검사한 구성 사본과 보존한 원본 볼륨은 **전체 queue 백업이나 전체 복구 시험 성공을 뜻하지 않는다**. 전체 복구 가능성·재부팅 지속성·전체 Release는 별도 인수 대상이다.
