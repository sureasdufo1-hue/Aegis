# 제한된 SYN 패턴의 Suricata / Snort 실측 비교

기준일: 2026-11-24, Asia/Seoul. 승인 ADR-013·ADR-014, 패시브 Suricata8.0.6, 오프라인 Snort3.12.2.0/libDAQ3.0.27을 유지한다.

## 검증 범위

대상은 `10.77.20.20 → 10.77.30.20`, TCP 목적지22·80·443과 무해한 ICMP 진단이다. 이 문서는 고정된 세 PCAP의 실제 엔진 결과를 비교한다. SYN 빈도는 관측 신호이며 특정 도구·악성 의도·열린 포트·침해 성공의 증명이 아니다. 정상 진단 ICMP에는 ATT&CK를 매핑하지 않는다.

| 실측 입력 | primary probe 수 | Sensor 원본 record 수 | Suricata 경보 | Snort 경보 |
|---|---:|---:|---:|---:|
| SYN 대조군 | 2 | 6 | SID9000005/rev1: 0 | SID9100023/rev1: 0 |
| 제한된 SYN 패턴 | 3 | 8 | SID9000005/rev1: 1 | SID9100023/rev1: 1 |
| 정상 ICMP3왕복 | 3 | 6 | SID9000020/rev2: 3 | SID9100001/rev2: 3 |

primary probe와 경보 수를 혼동하지 않는다. SYN 양성의 한 경보는 세 번째 원본 SYN에 연결됐다. 응답·커널 RST도 원본 PCAP에 남아 있어 총 record 수가 primary probe 수보다 클 수 있다. 각 Snort 분석은 새 프로세스에서 같은 Sensor 원본 PCAP을 읽었다.

## 저장소 소스와 실측 구성

- 새 canonical SYN 소스: [`9101-recon-syn.rules`](../../snort/rules/9101-recon-syn.rules), SID9100023/rev1. 실제 native helper의 SYN 규칙 한 줄과 동일하다. 줄바꿈을 제외한 규칙 SHA256은 `ad3fe292607cee1fa8bad3602ffd7ae8129df92ee7f1bbaea47b4d4f4833c277`이다.
- 기존 canonical 진단 SID9100001/rev2는 [`9100-local.rules`](../../snort/rules/9100-local.rules)에 한 번만 유지했다. 새 `.rules` 파일에 복제하지 않았다.
- [`recon-validation.lua`](../../snort/config/recon-validation.lua)는 실제 native 검증에서 사용한 **독립된 전체 구성의 동일 바이트 사본**이다. SHA256: `76221dee855a4fca1de45257f0b57c77b1f30c5dc3e85a6fa627577e31441fd2`.

독립 구성은 두 선택 규칙을 inline으로 포함하고 다른 `.rules` 파일을 include하지 않는다. 따라서 이 구성과 canonical 전체 규칙을 함께 로드하지 않는다. 기존 `snort/config/snort.lua`는 이번 검증 대상이 아니며 이 파일을 추가했다고 전체 catalogue가 native 검증된 것은 아니다. 저장소 파일 추가는 게스트 배포 작업과 구분한다.

SYN 규칙 자체에는 rate 필터를 넣지 않았다. 실제 검증된 Lua 구성은 해당 SID에 다음 설정을 결합한다.

```lua
event_filter = { { gid = 1, sid = 9100023, type = 'both', track = 'by_src', count = 3, seconds = 10 } }
```

이 구조는 고정 Snort 소스의 [공식 Lua 예시](https://github.com/snort3/snort3/blob/14aeb09f5a0856812dbe08ead3c21f99e8860aa0/lua/snort.lua#L214)와 [event_filter 파서](https://github.com/snort3/snort3/blob/14aeb09f5a0856812dbe08ead3c21f99e8860aa0/src/main/modules.cc#L1542)를 대조하고 실제 Sensor의 `-T` 및 PCAP 실행으로 검증했다. Snort `detection_filter`는 임계치를 초과하는 조건이므로 Suricata `threshold` 문자열을 그대로 옮기는 방법을 사용하지 않았다.

같은 세 입력에서의 결과 일치를 인수한다. 네 번째 이후의 이벤트, 장시간 지속·재전송·시간 경계·동시 출처 등 모든 입력에서 두 엔진이 동등하다는 주장은 **NOT VERIFIED**다.

## 원본과 증거 연결

| 실측 케이스 | 같은 Sensor 원본 PCAP SHA256 |
|---|---|
| `recon-syn-neg-20261124-02` | `888e14b3c01fafcef4c8234378cd3370020bcfb51da0e1ac310f194c8b55fb78` |
| `recon-syn-pos-20261124-01` | `c97adffa3951ba18d66421ff32e18391f2628e2b865eed0f3c3f154e0910c0d0` |
| `recon-diag-baseline-20261124-01` | `8d9157f90503fd45fbf0f8ad6238b9a0efdb75bcf8724cc044140f57dc9bc13f` |

실측 명령·원문·상관분석은 Git 제외 private runtime 아래 보존한다.

- `runtime/suricata-integration-2026-11-24/recon-snort-native-baseline-01.json`: 실제 native 결과의 outer SHA256 `6101da371f52ff0211bbd954168ae7a21c57eac096818c6f63803fb8a67457a4`.
- `runtime/recon-validation-2026-11-24/native-snort-baseline-case-plan-01.json`: 실측 입력 계획 SHA256 `4964499a390122e875701d11527e09c4dc41334ebca4d7aa6130ab06632fbd42`.
- `runtime/recon-validation-2026-11-24/native-snort-baseline-correlation-index-01.json`: 같은 실제 패킷과 신규 live EVE의0/1/3건 연결. 독립 수집 도구의 전체 gate BLOCKED는 그대로 보존한다.
- [TRB-010](../09-troubleshooting/TRB-010-VMWARE-TX-OFFLOAD-CAPTURE-DIRECTION.md): 최초 양방향 Victim 캡처의 checksum 중단과 ingress 재시험 근거.
- [시험 계획](../05-testing/RECON_CASE_VALIDATION_PLAN_2026-11-24.md), [실행 기록](../04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md).

## Phase Result

Phase: 13–14, 제한된 실제 정찰/진단 PCAP의 secondary IDS 비교
Status: PASS

### Completed

실제 Sensor에서 버전·DAQ·native loader closure·구성 검사를 통과한 뒤 같은 원본 세 PCAP을 분석했다. 경보를 원본 `pkt_num`·seconds·IP ID·주소/포트·TCP sequence 또는 ICMP ID/sequence/payload와 대조했다.

### Runtime Values

Snort3.12.2.0, libDAQ3.0.27, `/opt/soc-lab/snort-3.12.2.0`. 위 독립 구성 SHA와 actual 결과가 일치한다.

### Tests

실제 native `-T`·각 PCAP 전체 record 분석·0/1/3 경보 대조: PASS. 저장소 source 중복 SID와 native 구성 동일 바이트 확인을 별도 수행한다. 합성 로컬 fixture는 실측 결과로 사용하지 않는다.

### Evidence

위 실제 원본 SHA·native 결과·상관분석 인덱스. 제한된 실측 범위의 증거이며 전체 프로젝트 완료 증거가 아니다.

### Issues

전체 catalogue, 모든 threshold 경계의 동등성, Wazuh 튜닝 후 live 재시험·전체 E2E는 이 검증으로 인수하지 않는다.

### Changes

저장소 canonical SYN 규칙과 검증된 독립 구성·설명을 추가했다. 게스트·기존 runtime prefix·방화벽·VM·버전·기존 전체 구성은 변경하지 않았다.

### Git

새 커밋 없음. 기존 작업 트리를 보존한다.

### Gate

Gate: 위 세 원본 PCAP과 두 선택 규칙의 native Snort 오프라인 비교
Result: PASS

### Next Phase

실제로 확인한 Wazuh 진단 오분류 수정과 새 live SYN/진단 재시험은 별도 원문·동일 이벤트 연결로 인수한다.
