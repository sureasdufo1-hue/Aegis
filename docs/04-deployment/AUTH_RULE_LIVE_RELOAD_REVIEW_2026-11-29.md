# 인증 규칙 단회 live reload 수동 변경 검토

2026-11-29 KST. 사용자 승인 범위의 현재 auth 정합화를 위한 구체적 operation이다. [구현 방법 결정](../02-architecture/DESIGN-ISSUE-013-AUTH-LIVE-RELOAD.md)을 따르며 이 문서 자체는 적용/탐지 PASS가 아니다.

## 변경 범위와 실제 입력

- Source: `suricata/rules/9020-auth-bruteforce.rules`,1161B/SHA `4d98f57c88609aa1581225212e858b78786ce9b85fe4ecd5aa276b3a3b588469`. SURI016의 검증 후보와 같은 bytes다.
- Runtime target/rollback: `/etc/suricata/rules/9020-auth-validation.rules`,374B/SHA `43a38deec5478167e03032b9d874104f428f30b2bbc9aa4730649ead20d2166a`,root0:110/0644. 다른 규칙/YAML은 편집하지 않는다.
- Primary: PID1605/start_ticks20751/unit start207517165,boot `c5747480-9d6a-4ff5-a7e0-293865a7b9e6`. `/usr/bin/suricata` SHA `f685229a071e492b7e05e29d9185bec4dbd66feb2793f3244751ff5f2afe1037`,argv SHA `73eb5155ed7ddf4ff406f4f9e40dece2f5349abb0f831edb10d1b16297d6a087`·원 cgroup을 확인했다. 실행 직전 다시 일치해야 한다.
- 실제 read-only AF_UNIX의 kernel peer는1605:110:110,primary fd7/kernel inode27121이다. 8.0.6 RELEASE·AF_PACKET_DEV/workers·ens38·52601/failed0/skipped0·직전 reload `2026-11-28T11:30:34.813977+0000`을 관측했다. `/var/run`→`/run`의 같은 socket inode를 확인하며 CLI는 실행하지 않는다.
- 현재 YAML·managed rules45,352,269B·기존 lab/recon/web 규칙·classification/reference의8개 보존 입력 SHA가 기존 source/support pin과 같다. YAML에 threshold-file·다중 tenant·dataset rule 파일은 미구성이며 실제 argv의 추가 include/-S도 없다. 새 자료가 발견되면 cohort를 추측하지 않고 중단한다.

## 먼저 닫을 측정값 차이

기존 ONLINE23/finalized/unarmed·주소/라우팅·설정·owned/other NFT는 유지된다. Gateway의 nftables 시작시각·ssh/networkd의 PID/시작시각5개, Sensor의 nftables 시작시각·ssh/Suricata/networkd의 PID/시작시각7개만 현재 관측과 다르다.

현재 actual unit/kernel identity와 위 정확한 old→new 값에 결속한 일회 수동 갱신만 허용한다. 기존 락·원문/metadata 사본·원래 fullguard의 후보 확인·STATE 원자 교체/readback·실제 fullguard를 지킨다. 기존 재부팅 도구의 PRE/POST 조건이나 generation13 계약을 바꿔 실행하지 않는다. mode/generation/phase·서비스 상태/구성·다른 STATE 필드는 바꾸지 않고 재부팅 원인을 확정하지 않는다. 불확실하면 추가 쓰기 없이 중단하며 auth 교체/신호는 하지 않는다.

## 적용 순서

1. 두 role의 원래 whole guard 통과와 정확한 primary/입력 cohort·socket peer·현재 자원을 다시 확인한다. 기존 협력 락을 nonblocking 획득한다.
2. 호스트·게스트의 제한 private 사본에 운영374B bytes·metadata와 현재 STATE·cohort manifest를 보존한다. 새 디렉터리/파일만 만들며 원본·이전 사본을 덮어쓰지 않는다.
3. rule 관련 vars와 전체5규칙/2support의 같은 bytes를 사본으로 고정하고 auth만 candidate bytes로 대체해 전체 native 구성 검사를 수행한다. 로그/pid/socket/cache/profiling만 기존 sandbox 방식으로 격리하며 matching/decoding은 바꾸지 않는다. root/root의 별도 transient unit·ProtectSystem=strict/inputs RO·MemoryMax1GiB/swap0·Tasks64·CPU100%·wall180초/CPU120초를 사용한다. UID110 검사와 같다고 쓰지 않는다. failed/skipped0·52602, 실제 종료·원본 cohort 보존과 로그를 확인한다.
4. 현재 MemAvailable·서비스 RSS와 검사 자원 결과로 두 엔진의 동시 메모리 여유를 확인한다. 구성 검사와 reload를 겹쳐 실행하지 않는다. 현재 guest 디스크 관측은3,300,196,352B이며 기존2GiB 보존 여유와 이번 사본/출력 한도를 유지한다. 이 관측을 영구 자원 보장으로 쓰지 않는다.
5. 같은 primary·old source·cohort·락/guard가 유지될 때 auth 한 파일을 root0:110/0644로 원자 교체하고 full SHA/readback을 확인한다. 신호 직전에 실제 운영의 YAML/전체 입력이 그 native 검사와 같은 rule 의미·bytes인지 다시 대조한다. 검사 후 source가 변했으면 적용하지 않는다.
6. intent를 먼저 보존하고 검증한 primary에 SIGUSR2를 한 번 전달한다. 실제 reload 완료 로그·시각 진전·SC52602/failed0/skipped0·primary identity/원래 가드·보존 입력을 대조한다. timeout/불명확 응답에 재전달하지 않는다.
7. r3의 실제 대상 경보를 최소한으로 확인한다. 기존 offline 양성/음성 자료의 의미를 보존하며 합성을 실측 인증 실패로 승격하지 않는다. 정상·승인 Lab 표식에 필요한 확인만 수행하고 Wazuh의 중립100103·source/행동 판정을 구분한다.

## 복구와 중단

기존374B 사본은 source1278B나 candidate1161B와 혼용하지 않는다. 자기 교체 bytes/metadata와 정확 primary가 확인된 때만 별도 명시 복구로 old 파일을 되돌린다. 신호 전 실패는 source 복구, 신호 후에는 같은 엔진의 실제 복귀 확인까지 필요하다. 파일 복원·signal exit0만으로 복구 PASS를 선언하지 않는다. 알 수 없는 PID/bytes·guard·자원 실패는 먼저 읽기로 재조정하며 blind retry·강제 종료·VM/방화벽 변경을 하지 않는다.

이 검토는 고정 버전의 [공식 reload 동작](https://docs.suricata.io/en/suricata-8.0.6/rule-management/rule-reload.html)과 [읽기 socket 명령](https://docs.suricata.io/en/suricata-8.0.6/unix-socket.html)을 사용한다. 미검증 `suricatasc` 패키지/소유권·cold-start transaction·전체 인증 상관·전체 Release는 해결된 것으로 표시하지 않는다.
