# TRB-014 — Agent 생존 확인과 실제 CA 설정 응답의 판정 기준

Phase: Wazuh Agent 17·18, 운영 검증 2

Status: PASS — 관측기 수정과 아래에 명시한 실제 관측 범위

## 증상과 관측값

`soc-victim`의 부팅 후 읽기 전용 검사가 실패했지만, 실제 systemd 상태는 `Type=forking`, `ActiveState=active`, `SubState=running`, `MainPID=0`이었다. Sensor도 수동 시작 후 같은 형태를 보였다. 이후 CA 설정 적용 뒤 Manager API 조회에서는 XML 옵션 이름인 `server_ca_path`가 없다는 이유로 두 Agent의 loaded-config 검사가 중단됐다.

이 두 결과는 관측기의 잘못된 전제였다. 별도로 Sensor가 `disabled` 상태로 부팅되어 `inactive/dead`였던 현상은 **실제 자동 시작 실패**다. 관측기 수정이나 수동 시작 성공으로 이 부팅 실패를 지우지 않는다.

## 원인과 한정된 수정

- 기존 관측기는 `MainPID>0`을 필수 조건으로 두었다. 실제로는 Agentd와 logcollector가 fork한 뒤 PID1의 자식으로 살아 있었고, 해당 systemd unit cgroup에 속했다. 새 Agent 전용 공통 코드와 읽기 전용 관측기는 loaded·active/running·대기 Job 없음에 더해 정확한 실행 경로의 두 daemon이 각각 한 개씩 살아 있는지 확인한다. PID·start ticks·PPID·exe·UID·cmdline hash·cgroup을 반복 관측하며, zombie·중복·다른 cgroup·PID 교체는 거부한다. `MainPID=0`은 실제 값으로 기록한다. Manager가 사용하는 기존 공통 코드는 변경하지 않았다.
- Wazuh **4.14.7** XML parser는 `server_ca_path`를 `cert_cfg->ca_cert`에 저장한다. 같은 버전의 `getClientConfig()` serializer는 이 값을 API의 **`server_certificate_path`**로 내보낸다. 새 관측기는 이 정확한 native 필드를 선택하고 승인 경로와 일치할 때만 인수한다. XML 이름으로 된 API 필드의 부재를 CA 미설정으로 해석하지 않는다. 이전 필드로의 fallback이나 느슨한 CA 판정은 추가하지 않았다.

고정 버전의 [XML parser](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.7/src/config/client-config.c)와 [실제 응답 serializer](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.7/src/client-agent/config.c)를 대조했다. 보존한 원문의 SHA-256은 각각 `c5b32042b8c01e7b427261f0da150bb3db2ceae0cce9ae9694dd937cbce205b1`, `d33a6907a4905a12b38254174b0bcb0b1d4f6f7c241cbaedae9a481ff06e679d`다.

## 실제 재검증

| 관측 | 실제 결과 | 보존한 전체 artifact SHA-256 |
|---|---|---|
| Sensor 읽기 전용 readiness02 | PASS; 정확한 기존 config/key/parent·PREPARE03, native4.14.7, 실제 daemon 두 개와 cgroup 확인. 당시 unit은 disabled | `aecd4c9b0b5c96202929a840525b2ab3e30d04c90ccd57a7088d3e16a3edbba8` |
| Victim 읽기 전용 readiness02 | PASS; 같은 source guard와 실제 daemon 확인. unit은 enabled | `47edcbc716813bfdfc30ebf5368dd10ad1dc003c2943ec2addb04ffe826157b9` |
| 적용 후 실제 API R03 | PASS; 001·002 active1514, 양쪽 native API의 `server_certificate_path=/var/ossec/etc/enrollment-root-ca.pem`, enabled=yes, manager10.77.10.10, port1515 | `1edfb3ce53627754add63965bb19d286d952857552bf7a57a6fe0a1028f4c59f` |

API R03는 승인 CA·hostname·leaf를 모두 검증했다. 조회 전후 Manager의 기존 001·002 key 파일 SHA·inode·UID·GID·mode가 동일했다. 응답 전체·authorization password·토큰은 저장하지 않았으며, 선택한 비밀 아닌 필드와 응답 hash만 기록했다.

26개 native-process 경계 fixture와 10개 native-field 선택 fixture는 **SYNTHETIC 로컬 검사**다. 위 표의 실제 관측을 대신하지 않는다. 이전 Victim의 MainPID 판정 실패와 API R01·R02의 BLOCKED 기록은 원본 그대로 보존한다.

## 남는 검증 경계

Agent Active1514, XML·`agentd -t`, loaded-config API, Python1515 handshake, 별도 native trust fixture는 각각 다른 증거다. 어느 하나로 실제 새 등록을 PASS로 추정하지 않는다. Sensor의 자동 시작은 enable 후 별도 정상 reboot와 새 PRE/POST·backup·daemon/CA 재검증으로 확인했으며, 그 실제 증거는 [EV-WAZUH-005](../../evidence/EV-WAZUH-005/metadata.md)에 구분해 기록했다. 이 관측기 수정 기록만으로 새 EVE 사슬, 전체 E2E 또는 release를 인수하지 않는다.

실제 출처는 ignored `runtime/ops-validation-2026-11-24/root-20261124-01/`의 두 readiness02 보고서와 `effective-enrollment-postapply-20261124-03/result.json`이다. 기존 [EV-WAZUH-004](../../evidence/EV-WAZUH-004/metadata.md)는 당시 중간 상태의 봉인 기록으로 보존한다.
