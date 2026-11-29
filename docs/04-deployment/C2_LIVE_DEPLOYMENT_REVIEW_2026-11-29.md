# C2 규칙의 Suricata 운영 반영 검토

2026-11-29 KST. 승인 VMware·passive AF_PACKET·고정 버전을 유지하는 기존 custom rule 배포다. [방향 수정](C2_DIRECTION_EXECUTION_2026-11-29.md)의 offline 결과와 live 결과를 구분한다. 이 문서는 실행 또는 탐지 PASS가 아니다.

## 실제 변경 범위

1. 현재 운영 `/etc/suricata/suricata.yaml`11458B/SHA `c5ec320c6f2a5a7fb4b55e192afa370e3a098642b373ee6a6cd8d36d1b443bad`의 `rule-files`에 `/etc/suricata/rules/9030-malware-c2.rules` 한 항목만 추가한다. 저장소 YAML 전체로 덮어쓰지 않는다.
2. 새 custom file은 현재 저장소2649B/SHA `360865ff8edaa07d7d50c5f357b99fa31e5d930aac19d00e8cd79a87b9bd4e5a`,7개 rule 행이다. SID9030010/rev3은 TCP client의 `/bin/sh` 문자열 지표이며 실행·침해 증명이 아니다.
3. 현재 PID1605/start_ticks20751/unit start207517165/boot `c5747480-9d6a-4ff5-a7e0-293865a7b9e6`에 pidfd로 단회 SIGUSR2를 전달한다. 매 직전 identity·cohort·기존 가드·자원을 확인한다. stop/start·미검증 suricatasc 실행·STATE/방화벽/VM/버전 변경은 없다.

07:02:12Z 관측은 기존 가드6개 PASS, 차이0, MemAvailable2094200KiB·primary RSS682956KiB·디스크3177525248B였다. 이후에도 같은 값이라고 가정하지 않는다. argv는 `--af-packet -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid --user suricata --group suricata`이며 `-S`/추가 include가 없다. read-only socket의 peer는1605:110:110, 현재52602/failed0/skipped0·마지막 reload01:09:19.187997Z다.

## 사본·검사·적용

`/var/lib/soc-lab-ops/c2-live-20261129-01`의 create-only root-private 경로에 원 YAML·STATE·전체 source metadata와 정확한 rule/support 입력을 보존한다. file·backup/input/task/parent 디렉터리를 fsync한다. 새 운영 C2 file은 처음에 부재여야 한다.

기존 auth 검사의 sandbox 방식으로 전체6rule-file/2support의 native `-T`를 수행한다. matching 설정은 유지하고 log/socket/cache/profiling 출력만 격리한다. 별도 root/root transient unit은 MemoryMax1GiB/swap0/Tasks64/CPU100%/wall180초를 유지한다. 52609/failed0/skipped0·exit0·입력 보존·소유 unit 종료가 필요하다. 검사와 reload를 겹치지 않는다.

재로드 직전 MemAvailable>=1.5GiB·swap0·memory PSI full avg10<=1·디스크>=2GiB+8MiB를 확인한다. 기존 primary RSS와 신규 검사의 MemoryMax1GiB 내 성공을 이용해 추가 엔진의 여유를 평가한다. 이는 실제 피크 측정값이 아니라 검사에 적용한 상한이다. 기존 협력 lock·정확 source·socket peer를 유지하고, 두 candidate 파일을 root:suricata0644로 fsync/원자 설치한 뒤 원본 내용+추가 한 줄만인지 readback한다. intent를 먼저 저장한 다음 단회 신호를 전달한다. timeout이나 불명확 응답에 신호를 반복하지 않는다.

재로드 시각 진전·완료 로그·52609/failed0/skipped0·동일 primary·6개 가드·다른 source를 확인한다. 합계 증가는 개별 SID의 실제 live 탐지 증거가 아니므로 해당 항목은 따로 미확인으로 남긴다. 기존 SYN/POST 수량 표식을 인증 실패로 승격하지 않는다.

## 중단·복구

source/identity/가드/자원 불일치면 적용하지 않는다. 신호 전 실패는 실제 변경 여부를 먼저 읽어 판단한다. 현재 YAML과 C2 파일이 정확히 자기 설치 SHA일 때만 원 YAML 사본과 신규 파일 부재 상태로 되돌리는 별도 복구를 수행한다. 새 C2 파일을 보존 private 경로로 옮기고 원 YAML을 원 root:suricata0644로 복원한 뒤 구성 검사·동일 primary의 실제 복귀를 확인한다. 신호 후에는 파일 복원만으로 엔진 복구 PASS를 선언하지 않는다. 실제 복구는 미실행이며 blind retry/강제 종료는 없다.

기존 default-deny 정책은 유지한다. live 양성을 만들려고 Victim→Attacker 경로를 열거나 spoof/injection을 하지 않는다. 합성 offline EVE를 운영 로그에 넣지 않으며, 전체 Wazuh/C2/E2E나 gate 인수는 별도다.

근거: [8.0.6 rule reload](https://docs.suricata.io/en/suricata-8.0.6/rule-management/rule-reload.html)는 `-S` 미사용 시 YAML의 rule-files를 다시 읽으며 두 엔진 전환 동안 추가 메모리를 사용한다. [8.0.6 UNIX socket](https://docs.suricata.io/en/suricata-8.0.6/unix-socket.html)의 기존 read-only 관측 명령만 사용한다. suricatasc 패키지/소유권 문제와 cold-start 전환을 해결한 것으로 표시하지 않는다.
