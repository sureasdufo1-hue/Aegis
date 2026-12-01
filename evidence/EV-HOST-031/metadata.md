# EV-HOST-031 — typed command ServiceIO02의 실제 읽기 검사

## Phase Result

Phase: typed command 관측·비교 결속 및 STATE 두 측정값 구현. Status: **PASS — 아래 읽기/순수 함수 범위만**.

### Completed

- ServiceIO01 원본을 유지하고 고정 원본·typed 계약 bytes로 별도 ServiceIO02 클래스를 구성했다. ExecStart/ExecStop의 path·원래 argv 배열·ignore_errors를 비교하고 실행 PID·시각·종료 metadata와 CLI 원문을 별도로 검증·보존한다.
- 실제 unit 조회를 typed properties의 두 번 읽기로 감쌌다. 다른 unit 속성 및 같은 typed 원문/설정/runtime의 안정성을 확인했다. 기존 제어·no-reissue·waiter·Suricata graceful1/0 기준은 상속하며 완화하지 않았다.
- STATE의 정확한 PID·unit 시작 시각 두 leaf를 제안·검증하는 순수 함수를 구현했다. sensor359f·finalized/unarmed VALIDATION·실제 generation·unit/network 일치와 전체 나머지 state/history 불변을 요구한다. 이 함수는 쓰기나 권한을 제공하지 않는다.

### Runtime Values

2026-11-25T21:11:19.490190–21:11:34.373104Z(2026-11-26KST)의 실제 읽기 검사다. Sensor PID48708/start_ticks5608092/4UID110, Suricata8.0.6 RELEASE·AF_PACKET_DEV/workers, SC loaded52,601/failed0/skipped0·ens38 무L3를 확인했다. `rule_files=5`는 YAML 설정 경로의 수이며 파일별 활성화 증명이 아니다.

typed ExecStart는 실행 파일 이름을 포함한 실제 argv10개, ExecStop은 `/usr/bin/suricatasc -c shutdown`의 argv3개를 각각 배열로 확인했다. command runtime의0은 미기록된 관측값이며 MainPID0이나 프로세스 부재의 증거가 아니다. unit InvocationID는 `d62898671885424dae49dac2a65842d6`, unit 시작 시각은56,080,935,307µs다. `/proc` tick과 이 단위를 혼용하지 않는다.

### Tests

로컬 SYNTHETIC 회귀는 원 service99+typed 계약56+새 service29의184개 PASS와 readonly wrapper33개 PASS, STATE 순수 함수73개 PASS를 구분한다. 관련 Ruff PASS다. Root는 새 wrapper33개와 STATE73개를 직접 재실행했다. 이는 전체 프로젝트의 테스트 분모가 아니다.

실제 읽기1회에서 native 명령40개·typed unit bracket2개·SC 원문 관측1개, 보호12파일의 FD/name/ancestor·STATE 불변 및 fullguard를 대조했다. 외부 initial/final fullguard도 exact6 checks/ONLINE15·state SHA동일·uid0/sensor를 확인했다. SSH3요청을 종료했다. 파일 쓰기·락 획득·서비스 제어·공격 트래픽은0이다.

STATE 함수는 별도 저장된 실제 ONLINE15 원문에 대해 `FINALIZED_UNARMED_SENSOR_VALIDATION_REQUIRED`로 거부했고 제안 bytes를 만들지 않았다. 이 검사는 저장 원문의 순수 재판독이며 새 guest 관측이나 실제 VALIDATION 변경이 아니다.

### Evidence

[선택 관측](selected-observations.json), [artifact 핀](artifact-manifest.json), private `runtime/auth-service-probe-2026-11-26/service-typed-readonly-*` 및 `runtime/auth-rule-promotion-2026-11-26/`의 source·회귀·순수 ONLINE 거부·독립 감사 기록을 연결한다. native receipt702,561B/SHA `903c6dbf596fcdf9e1202ec2e3c098f959d71c472445ba85087f3a4113cd1f9f`다.

### Issues

운영 제어 전 필요한 Root admission/factory/core/operator는 미완성이다. 이 readonly run은 `_policy`의 실제 control 권한이나 운영 stop/start를 인수하지 않는다. 주 서비스의 Ref context는 아직 없고, Ref 없이 inactive 기록이 유지된다고 가정하지 않는다. 상속한 시작 waiter가 active/pre-exec·UID 전환·미준비 SC를 즉시 차단할 수 있어 엄격한 born handle 아래 준비 읽기/재조정 설계도 남아 있다. 읽기 실패를 회피하기 위해 제어를 재전송하지 않는다.

STATE helper는 dict의 생산자 진위·freshness·시각 단위의 실제 출처를 증명하지 않는다. Root가 실제 unit/network 원문·동일 process·fullguard·FD/lock/CAS·자기 쓰기를 결속해야 한다. 순수 함수의 positive fixture는 SYNTHETIC이며 실제 VALIDATION/운영 쓰기 인수가 아니다.

### Changes

새 typed service·순수 STATE 모듈·readonly wrapper·회귀와 증거만 추가했다. 운영 auth374B·YAML·STATE·원 ServiceIO01·VMware 구조·주소·고정 버전·방화벽·원장을 유지했다.

### Git

Branch:main. 이번 작업의 stage/commit/push 없음. HEAD:`3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 이력).

### Gate

Gate: ServiceIO02 readonly acquisition 및 명시한 순수 함수 검사 **PASS**. 운영 auth admission/배포/복구·실제 인증/연동과 전체 SIEM/TUNE/E2E/Release **BLOCKED**. 기존 원장9개 최소 PASS/5개 BLOCKED는 변경하지 않았다.

### Next Phase

실제 Root admission/core/operator에 검증한 모듈과 전체14 native proof·fresh 양 role VALIDATION·사본·critical/package/PSI·host/guest 자원을 결속한다. primary Ref·엄격한 시작 준비/재조정과 복구 경계를 구현·검토한 뒤 제한 배포한다. **IMPLEMENTATION IN PROGRESS**.
