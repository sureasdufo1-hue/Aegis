# auth r3의 Snort 대응 규칙·같은 보존 PCAP 실행

2026-11-29 KST. [매핑](../06-detection/AUTH_VOLUME_SNORT_COMPARISON_2026-11-29.md)·[EV-SNORT-011](../../evidence/EV-SNORT-011/metadata.md). 승인 VMware·IP·무L3 monitor·Suricata Primary·Snort offline Secondary와 고정 버전을 유지했다. 새로운 트래픽·캡처·인증 시험은 수행하지 않았다.

## 구현과 복구 사본

현재 guest canonical을 먼저 읽어 config3975B/SHA `fe462391de116b99f74bc7a9426e1cef4a2113d56e19228602bba1880a95cbd8`, rules3140B/SHA `d2eaee5d106c75cf78a47385104bb8404a9e22ea500971b1ae50cc6df1eb2117`이 작업 전 저장소 사본과 같음을 확인했다. 기존 defaults55688B/SHA `080c0ee5d9fdbe55ad0beec9cd406dc719aa87af193bbf768b229be6bd482eba`와 binary12505432B/SHA `1af07c0fb5afb2c614190f61076bf726c75e6e7c4da63d3112017d4674b72811`도 결속했다.

변경 전 전체 소스와 기존 source-test의 create-only host 사본은 `runtime/auth-live-reload-2026-11-29/snort-auth-before-*`에 있다. native03은 guest `/var/lib/soc-lab-ops/snort-auth-20261129-03/backup/`에 기존 config/rules/defaults를 create-only로 쓰고 fsync한 뒤 배포했다. host의 최초 canonical 읽기 원문·SHA도 보존했다. 운영 rollback 실행·물리적으로 독립된 DR을 시험했다고 주장하지 않는다.

원 rules12행을 그대로 두고9100040/41 rev1을 추가했으며 이번 config 변경은 기존 flood filter 끝 쉼표와 auth filter2개다. 작업 전3975B/SHA `fe462391…`는 [EV-SNORT-009 source](../../evidence/EV-SNORT-009/source/snort.lua)와 정확히 같은, 이미 검증된 승인 canonical 기준선이다. Git HEAD에는 중복 ips include·실제 default 변수 연결 누락이 있는 예전 구성이 남아 있었으므로, 이 두 filter만 예전 HEAD에 붙이면 검증한 구성을 전달할 수 없다. 전달에는 기존 승인 기준선과 새 filter를 포함한 **현재4156B 전체 Lua**를 사용한다. 이는 무관한 새 설정을 묶는 변경이나 버전/토폴로지 변경이 아니다. 작업 전 사본과 EV-SNORT-009의 원 증거는 유지한다.

## 실제 실행

native03 UTC2026-11-29T03:59:37.654349+00:00–03:59:38.792035+00:00에 고정 prefix의 Snort를 실행했다. 기존 native job과 같은 child-local `LD_LIBRARY_PATH=/opt/soc-lab/snort-3.12.2.0/lib:/opt/soc-lab/snort-3.12.2.0/runtime-lib`를 사용했다. 전역 환경·설치본·동적 라이브러리를 변경하지 않았다.

순서는 버전 확인→인접 고정 defaults를 가진 private candidate 구성검사→canonical 두 파일 반영→canonical 구성검사→네 입력 readback이다. candidate `-T`에만 `ips.include`를 candidate rules로 바꾸는 `--lua`를 사용했다. canonical `-T`와 네 PCAP에는 경로 override를 사용하지 않았다. 모든 입력은 `--daq pcap --daq-dir` 고정 prefix·`-c /usr/local/etc/snort/snort.lua`·`-r`이고 live `-i`·checksum 해제/수정 옵션은 없다.

| 확인 | 실제 결과 |
|---|---|
|version|Snort3.12.2.0/libDAQ3.0.27, exit0|
|candidate/canonical `-T`|각 exit0·661=14text+647builtin|
|ssh4/ssh5|각36/44records received=analyzed, 대상9100040 0/1|
|post9/post10|각152/164records received=analyzed, 대상9100041 0/1|
|wire rule/기타|gid1·rev1, 새 두 counterpart SID 밖의 경보0|
|배포 읽기 결과|두 파일 root:root0644·single link·정확한 source bytes|

현재 rules는3828B/SHA `5de51d0b79f1c8ff9cada2bff4cd3a91d01ce8c663c496473c482d7622ce683b`, config는4156B/SHA `d7f848757950e9a2fa350c4c34d6e72fdf3bbc099aaeeff02a32f34ae8b18136`다. 기존 defaults와 실행 파일 전후는 같다. 두 대상은 동일 mode/UID/GID의 임시 파일을 fsync 후 원자 replace하고 parent directory 동기화·실제 읽기를 거쳤다. 추가 rule 배포 때문에12→14가 된 것이며 엔진 버전 변경이 아니다.

## 실패·보호·정리

- native01: 실측 binary SHA의 전사에0 하나가 들어간65자 pin으로 배포/명령 실행0에서 BLOCKED. 원 helper·영수증을 보존했다.
- native02: 정확한 binary pin 뒤 `-V`가 libdaq.so.3 검색 실패 exit127이었다. 필요한 기존 child-local library 경로를 빠뜨린 실행 준비 오류다. canonical 변경0·네 PCAP 실행0이며 원 출력은 그대로다.
- native03: 기존 native 실행의 같은 prefix library 경로만 보완해 실제 비교를 마쳤다. source/데이터/체크섬/기대값·원 실패를 결과에 맞춰 고치지 않았다.

전후 원 frozen fullguard6항목이 모두 PASS이며 Sensor는 ONLINE23/finalized/unarmed, STATE SHA `3dd3e24b5b7c59f24d30c761f564c31d56d13d9d57738425a0ce2247f333491d`가 같다. 기존 Suricata process identity도 유지했다. 초기 MemAvailable2,156,368KiB·disk3,202,756,608B를 읽었고 native 직전에도256MiB memory/2GiB+16MiB disk 하한을 확인했다. Snort/Suricata 서비스 stop/start·SIGUSR2·VM/NFT/주소 변경은0이다.

소유 Snort child들은 각 종료코드를 회수했고 transient service를 만들지 않았다. pinned host key의 Sensor SSH 세션을 닫았으며 close error는0이다. guest task 산출물·원본·실패 사본은 삭제하지 않았다. 같은 PCAP를 새 capture로 등록하거나 Wazuh 재조회/원문 저장 인수를 추가하지 않았다.

원복이 필요하면 먼저 현재 두 canonical SHA가 위 배포 SHA와 같은지 확인하고, 위 backup의 기존 config/rules bytes와 root:root0644를 각각 복원한 뒤 같은 prefix 환경의 `snort -T`를 수행한다. defaults·prefix·다른 규칙·Suricata·STATE는 원복 대상이 아니다. 이 원복은 **PREPARED / NOT EXECUTED**, 원복 결과는 NOT VERIFIED다. SHA가 달라졌다면 자동 덮어쓰기하지 않는다.

## Phase Result

Phase: Phase14 — auth r3 counterpart 구현·canonical 반영·같은 보존 PCAP 경계 비교.  
Status: **PASS — 두 규칙/고정 버전/네 prefix 입력의 유한 offline 결과만**.

Completed:9100040/41·both filter·원12규칙 보존·복구 사본·native `-T`·4/5와9/10 대상0/1·기존 원천/판정 분리.  
Runtime Values: 위 실제 UTC·14text/647builtin·원164records와 네 prefix·두 새 canonical SHA.  
Tests: 소스14tests/9subtests 통과. subtest를 별도 test로 합산하지 않는다. 실제 version/구성검사2/readback4 명령은 각각 exit0이다.  
Evidence: EV-SNORT-011, EV-SURI-017 원 실측과 private task 영수증·원PCAP·복구/실패 사본.  
Issues: SYN/POST 빈도와 실제 인증 실패·침해는 다름. 재전송·모든 시간 경계·TLS·전체 엔진 동등성·실제 rollback 미인수.  
Changes: Snort rules2개·event filter2개, 관련 source 계약/회귀·매핑·이 실행/증거 기록.  
Git: 전달 commit은 **이 증거와 검증된 source를 포함하는 commit**이며 실제 SHA는 Git 이력으로 확인한다. 기존 승인 canonical 기준선까지 포함한 전체 Lua를 전달하고 예전 HEAD의 불완전 구성에 filter2개만 적용하지 않는다. 이 문서 작성자는 별도 stage/commit/push를 수행하지 않았으며 native 실행 시각과 후행 전달 시각을 구분한다.  
Gate: 정식10 PASS/4 BLOCKED 불변. 전체 ANALYSIS/TUNE/E2E/PORTFOLIO/Release를 승격하지 않는다.  
Next Phase: 기존 두 조사에 SAME_RULE_REVISION_OFFLINE_REFERENCE로 읽기 주석을 연결한다. 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED·AI/운영 승인·조치0을 유지한다.
