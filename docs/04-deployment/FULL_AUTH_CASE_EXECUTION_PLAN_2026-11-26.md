# 전체 규칙을 사용하는 인증 후보 PCAP 검증 계획

Date: 2026-11-26, Asia/Seoul. Project: IMPLEMENTATION IN PROGRESS.  
Status: **PASS — run47–60의14개 native 작업·고정12조건에 한정; 미정2행동·전체gate BLOCKED**. [실행 결과](FULL_AUTH_CASE_EXECUTION_2026-11-26.md)·[SURI016](../../evidence/EV-SURI-016/metadata.md)에서2026-11-26 03:07:24–03:41:05KST 실행·원문·종료·guard/정리와14사례를 독립 대조했다. 외부 prepared SHA는 `53e7caafa8f75be0951a576f9a5ea996313ff84d205e79b37b79dd82040e3d15`, 고정28개 source/input 핀·14계획이며 private 위치는 `runtime/auth-full-bundle-2026-11-26-r04/`다. 운영 배포·실제 인증·Wazuh 연동이나 프로젝트 완료를 인수하지 않는다.

앞선 세 번째 시도는 run33 한 사례만 완료한 뒤 run34의 초기 메모리 기준 미달로 중단됐다. 첫 run05와 두 번째 run19–32의 실제 부분 결과·실패도 별도 증거로 유지한다. 같은14입력·기대값·조건·한도를 유지하며 서로 다른 실행 문맥의 성공을 합쳐 전체14사례 통과로 만들지 않는다. 아래33–46 고정 표는 세 번째 시도의 이력이며, 네 번째의 번호는47+index다.

[직전 기록](AUTH_SURICATA_NATIVE_VALIDATION_2026-11-26.md)의 전체 후보 구성 검사는5파일/52,602규칙을 실제 로드했다. 같은 unit에서14개의 PCAP을 각각 새 프로세스로 처리하려던 시도는 시간 한도로 중단됐다. 후보2규칙 전용 profile의12개 조건 PASS는 전체 규칙의 상호작용 검증을 대신하지 않는다. 이번에는 같은14개 입력을 사례별로 분리해 전체 규칙 구성으로 끝까지 검사한다.

## 실행 계약

- 모든 입력은 이전에 고정한 합성 PCAP이다. manifest SHA는 `dbe75eb0d5d7c46a8572c821c81efadb66b690f1e1a9a67fcf11f2bc805bf211`, 전체70,691B/643프레임이다. 실측 traffic이나 실제 로그인으로 표시하지 않는다.
- profile은 `FULL_RULE_BUNDLE_SINGLE_CASE`다. 매 unit에서 실제 `-V → -T → 선택 PCAP 1개 -r`를 실행한다. 전체5파일/52,602규칙과 실패0/생략0을 `-T`와 `-r` 원문에서 각각 확인한다.
- rule inventory SHA는 `48e48fae61093429bf0e95fb14625974ce7328a0d2d8b3e388e00f0629146dbe`다. auth 후보는9020001r3/9020010r3이고 다른4파일도 함께 로드한다. 원 운영 source를 덮어쓰지 않는다.
- master payload에14개 계획을 먼저 고정하고 한 번 전송한다. 원격 선택 입력은 정수 case index와 action, 실제 stage의 plan SHA/run identity로 제한한다. 임의 경로·규칙·기대값·plan 변경은 허용하지 않는다.
- selected index/ID/manifest·run/unit·plan/self SHA와 실제 READY/GO를 결속한다. 실제 출력·EVE·종료·운영 보존·소유 unit 제거 후에만 다음 사례를 시작한다.
- 매 사례 전에 호스트 RAM/디스크/UTC를 새로 관측하고300초 이내임을 확인한다. 게스트는 stage·launch·GO 직전 자원과 source/ONLINE15를 다시 확인한다. 이전 표본을 전체 실행에 재사용하지 않는다.
- 기존2GiB 여유·swap0·디스크1GiB+8MiB·PSI 기준, memory1GiB/swap0/tasks64·CPU quota1core·프로세스 CPU120초·unit180초/child170초·파일8MiB/출력32MiB/수집2MiB 한도는 유지한다. CPU120초는 상속된 프로세스 RLIMIT이며 전체 suite CPU 합계 한도가 아니다.
- 각 run에 source/지원 사본 약57.3MB가 추가된다. 14개에 약803MB와 로그가 필요하므로 매번 실제 디스크 여유를 확인한다. 원복/증거 사본을 삭제해 기준을 맞추지 않는다.
- 실패·불확실 dispatch는 같은 소유 handle을 관측·수집·정리하고 원래 결과를 보존한다. 자동 재launch/GO 재전송이나 실패 사례 건너뛰기는 하지 않는다.
- 세 번째 시도의 private child는 입력 body 해제 후 자기 프로세스에서 `gc.collect + malloc_trim(0)`을 한 번 수행하고 자기 RSS를 관측한다. source-pinned 함수·반환·관측이 확인되지 않으면 BLOCKED다. 시스템 캐시 drop·다른 프로세스·서비스 조작이 아니며, 해제 결과를2GiB admission 성공으로 간주하지 않는다. 실제 자원 표본은 동일한 기존 기준으로 다시 판정한다.
- 네 번째는 큰 입력6개의 본문을 보관하지 않고64KiB 단위 전체 byte·SHA·FD/path를 검사하며 작은 본문20개만 보관한다. 전체5파일 inventory는 동일 line 판정으로 다시 계산한다. [HOST025](../../evidence/EV-HOST-025/metadata.md)의 실제 저장 바이트 동등성 및 로컬366계약/3준비 회귀는 새 unit·native·전체14 인수와 구분한다. 입력·기대·원본 보호·자원 기준은 유지한다.

## 실제 시도 이력

| 시도 | 고정 namespace | 실제 완료 | 중단 | 전체14사례 |
|---|---|---|---|---|
| 첫 시도 | 05–18 | native0 | run05 INITIAL_MEMORY_RESERVE, MemAvailable2,133,594,112B | BLOCKED — [EV-SURI-013](../../evidence/EV-SURI-013/metadata.md) |
| 두 번째 | 19–32 | c00–02만9명령·18스트림·6로드 카운터·3EVE·14프레임 | c03/run22 READY 전 native0, MemAvailable2,128,408,576B; 나머지10개 미실행 | BLOCKED — [EV-SURI-014](../../evidence/EV-SURI-014/metadata.md) |
| 세 번째 | 33–46 | c00만3명령·6스트림·2로드 카운터·1EVE·4프레임 | c01/run34 READY 전 native0, MemAvailable2,139,557,888B; 나머지12개 미실행 | BLOCKED — [EV-SURI-015](../../evidence/EV-SURI-015/metadata.md) |
| 네 번째 | 47–60 |14개 native 작업/42명령·84스트림·28카운터·14EVE·643프레임, 고정12조건 | 실행 중단 없음; 미정2개 행동은BLOCKED 유지 | PASS — native/고정조건 범위 [EV-SURI-016](../../evidence/EV-SURI-016/metadata.md) |

모든 중단 표본은 요구2GiB(2,147,483,648B)보다 작았다. 각 시도의 실제 소유 unit 정리 후 not-found/MainPID0,최종 ONLINE15/finalized/unarmed full guard·SSH close는 확인했지만 이 결과는 native 완료나 전체 탐지 성공을 대체하지 않는다. 실패 단계의 명령 배열이 비어 있으면 경보0·미탐지로 환산하지 않는다.

두 번째 완료3사례는 각각 `syn-4-below`, `syn-5-threshold`, `syn-split-source-3-2`의 합성 offline 조건만 PASS다. 다른 SID 경보는9000005r1:3·2001219r20:1로 총4건이다. 세 번째 완료 c00도 target auth SID는0/0이지만9000005r1 경보1건이 있다. target0을 전체 IDS 경보0으로 바꾸지 않는다. 전체 rule-load 카운터는 완료된 각 `-T`와 `-r`의 원문에서5files/52,602loaded/failed0/skipped0를 확인한 범위다.

세 번째 실제 child의 자기 RSS는 c00에서78,188,544→30,765,056B,c01에서76,931,072→29,507,584B로 각각47,423,488B 감소했다. 그런데 c01의 실제 MemAvailable은 기준보다7,925,760B 부족했다. 따라서 자기 heap 해제는 관측됐지만 시스템 여유 보장·전체 실행 성공은 검증되지 않았다. 초기 메모리 조건을 낮추거나 실패를 건너뛰지 않는다. 추가 시도 전에는 현재 자원·부하를 읽기 전용으로 대조하고 자원 확보 방안을 정해야 하며, 이 문서는 새 retry 실행을 기록하지 않는다.

## 고정 사례 표

주소·MAC·2020년 packet 시각은 합성 fixture 값이다. 아래 숫자는 대상 auth SID만의 기대값이며, 전체 경보0을 뜻하지 않는다.

| index | run/unit 끝 번호(세 번째 시도) | 사례 | 9020001 / 9020010 기대 |
|---:|---:|---|---|
| 0 | 33 | syn-4-below | 0 / 0 |
| 1 | 34 | syn-5-threshold | 1 / 0 |
| 2 | 35 | syn-split-source-3-2 | 0 / 0 |
| 3 | 36 | synack-5 | 0 / 0 |
| 4 | 37 | syn-other-port-5 | 0 / 0 |
| 5 | 38 | syn-window-separated-4-1 | 0 / 0 |
| 6 | 39 | post-9-below | 0 / 0 |
| 7 | 40 | post-10-threshold | 0 / 1 |
| 8 | 41 | get-login-10 | 0 / 0 |
| 9 | 42 | post-other-uri-10 | 0 / 0 |
| 10 | 43 | post-window-separated-9-1 | 0 / 0 |
| 11 | 44 | post-split-source-5-5 | 0 / 0 |
| 12 | 45 | syn-retransmit-5-characterization | UNKNOWN / null |
| 13 | 46 | http-retransmit-10-characterization | UNKNOWN / null |

run은 `/var/lib/soc-lab-web-auth/20261126-auth-suri-NN`, unit은 `soc-auth-suri-20261126-NN.service`다. 세 번째 시도의 각 index와 번호는33+index로 고정했다. 이전 시도의5+index·19+index 매핑과 master·입력·결과는 보존한다. 마지막2개는 실제 관측을 기록해도 사후 기대값을 만들거나 행동 PASS로 바꾸지 않는다. SYN 수를 고유 연결·인증 실패 수로 해석하지 않는다.

## 최종 인수에 필요한 실제 증거

완료 시42개 native 명령·84개 stdout/stderr·28세트 전체 rule-load 카운터·14개 PCAP EOF/EVE·최종 decoder합643을 대조한다. 각 EVE의 대상 SID/rev/실제 수와 다른 SID를 별도로 세고, source7·지원2·캐시/소켓/PID·Snort·monitor 무L3·ONLINE15·소유 cgroup/unit 정리를 대조한다. progress 파일의 BLOCKED는 진행 관측용이며 최종 원문 인수를 대신하지 않는다.

개별 성공은 선택한 한 사례의 성공이다. 전체 집계도14개 native 작업 완료·고정12개 조건 인수·미정2개 BLOCKED를 구분한다. 후보 canonical 반영·운영 배포·실제 인증·Agent→Wazuh 연동·GUI·ATT&CK·튜닝·최종 E2E/Release를 자동 PASS로 바꾸지 않는다. 기존 VMware·고정 버전·원장9/5와 이전 실패 이력을 유지한다.

최신 세 번째 시도의 helper·입력·실제 결과는 `runtime/auth-full-bundle-2026-11-26-r03/`에 있다. 첫·두 번째 시도는 각각 `runtime/auth-full-bundle-2026-11-26/`, `runtime/auth-full-bundle-2026-11-26-r02/`에 보존했다. saved verifier02는 승인된 namespace별 acceptor pin과 외부 prepared SHA를 요구하며, 부분 suite를 BLOCKED로 유지한다. 실행 계약과 위 실제 이력을 구분하고 전체14개를 완료했다고 주장하지 않는다. helper의 fresh checkout 패키징/독립 재현성은 여전히 미인수다.
