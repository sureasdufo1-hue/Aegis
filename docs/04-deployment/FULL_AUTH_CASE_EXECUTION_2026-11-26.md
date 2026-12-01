# 전체 규칙의14개 합성 PCAP 실행 결과

Date: 2026-11-26 KST. Project: **IMPLEMENTATION IN PROGRESS**.

고정 Suricata8.0.6에서 전체5파일/52,602규칙을 사용하는14개 offline 작업을 끝냈다. **native 작업14건과 사전 고정12조건은 한정 PASS**, 기대 미정 재전송2개 행동 판정은 BLOCKED다. 입력은 전부 SYNTHETIC이며 실제 인증·후보 운영 배포·전체 SIEM/TUNE/E2E 인수는 아니다. [EV-SURI-016](../../evidence/EV-SURI-016/metadata.md)에 같은 실행의 원문을 독립 대조한 결과를 보존했다.

| 항목 | 실제 대조 결과 |
|---|---|
| 실행 | run47–60,14개 고유 Invocation, `-V/-T/선택PCAP -r`42명령 exit0/reap |
| 원문 |84개 stdout/stderr,28개 native 로드 카운터,14개 EVE |
| 로드 | 각 카운터5파일/52,602loaded/failed0/skipped0 |
| 입력 | 고정 합성 PCAP14개/70,691B,643프레임/60,067captured bytes; 전체 EOF·SHA·IP/TCP checksum |
| 고정 조건 | SYN4/5·분리 출발지·SYNACK/다른 포트·시간창·POST9/10·GET/다른 URI·분리 출발지/시간창12개 PASS |
| 미정 조건 | SYN 재전송의9020001=1, HTTP 재전송의 대상 SID=0을 관측. 기대값은 사후 수정하지 않아 행동 BLOCKED |
| 대상 SID 합계 |9020001=2,9020010=1. 고정 양성2개와 미정 관측1개이며 실제 인증 공격3건이 아님 |
| 다른 SID |2001219r20=3,9000005r1=12,총15. 대상0을 전체 경보0으로 쓰지 않음 |
| 보호/정리 | source7/support2·ancestors·cache/socket/PID·Snort·ens38 무L3·ONLINE15 보호,14개 unit 정리/각 최종 guard·SSH close |

실행 구간은2026-11-26 **03:07:24–03:41:05 KST**다. 준비·원격 실행·원문 수집·정리를 포함하며 순수 엔진 CPU 시간이나 live 탐지 지연이 아니다. fixture의2020년 packet/EVE 시각과2026년 실행 시각을 분리한다. 관리 SSH/SFTP로 작업했고 공격·인증용 시험 패킷은 송신하지 않았다.

외부 prepared SHA는 `53e7caafa8f75be0951a576f9a5ea996313ff84d205e79b37b79dd82040e3d15`다. 독립 saved verifier가 실제 업로드 source·고정 plan·원문 stream·PCAP/EVE의 event/frame/time/tuple·종료/정리를 대조했다. 매 사례의8개 **저장 guard 기록** 중 collection.before는 stage.after를 재사용한다. 이는 새 full-probe7회이며8개의 독립 조회로 보고하지 않는다. raw cgroup.procs는 별도 반출되지 않았으므로 실제 terminal unit 속성과 source-pinned 부모의 empty-cgroup 검사 범위를 명시했다. /run ancestor의 mtime/ctime 제외도 기존 계약대로 기록했다.

## HTTP 경보의 실제 패킷 문맥

POST10의 경보 packet 참조는97번 ACK(payload0B)다. 요청은 같은5-tuple의94번(payload199B)이며 native HTTP metadata가 POST `/login`·tx_id0임을 대조했다. ACK에 POST 본문이 있다고 해석하지 않는다. [보충 검토](../../evidence/EV-SURI-016/http-transaction-note.md)에서 현재 library의 양방향5-tuple 카빙이 원본91–100의10레코드를 그대로 추출했고, 파생1,119B의 record header/packet/시각이 원본과 byte 일치했다. 원본·파생은 SYNTHETIC이며 HTTP200을 인증 성공으로 쓰지 않는다. API/브라우저나 일반 TCP 재조립 인수로 확대하지 않는다.

## Phase Result

Phase: Phase10–12의 auth volume 후보 offline 검증. Status: **PASS — native14작업·고정12조건 및 명시한 원문 결속 범위**.

### Completed

- 한 실행 묶음의14개 작업을 끝내고 전체 원문·입력·종료/정리를 대조했다.
- 다른 SID·미정 재전송·경보 패킷과 HTTP 요청 문맥을 분리했다.
- [SURI013](../../evidence/EV-SURI-013/metadata.md)·[SURI014](../../evidence/EV-SURI-014/metadata.md)·[SURI015](../../evidence/EV-SURI-015/metadata.md)의 이전 중단·부분 결과를 보존했다.

### Runtime Values

- 검증 구간의 운영 primary PID48708/start_ticks5608092·UID110·ONLINE15 유지.
- input inventory SHA `48e48fae61093429bf0e95fb14625974ce7328a0d2d8b3e388e00f0629146dbe`, monitor ens38 무L3.
- 미배포 후보9020001r3/9020010r3. 실제 운영 auth는 여전히374B/r2 원문이며 YAML은 변경하지 않았다.

### Tests

- 실제 고정 엔진42명령·84스트림·28로드 counter·14EVE·643프레임 독립 대조 PASS.
- 고정12조건 PASS, 미정2개 행동 BLOCKED. 별도 보충 카빙1flow PASS.
- 로컬 계약·publisher·verifier 회귀는 실제 실행과 별도다. 이전 [492회귀](EVIDENCE_TRUTH_BOUNDARY_EXECUTION_2026-11-26.md)를 이 native 작업 수에 합산하지 않는다.

### Evidence

- [SURI016](../../evidence/EV-SURI-016/metadata.md), [결과](../../evidence/EV-SURI-016/native-outcomes.json), [manifest](../../evidence/EV-SURI-016/artifact-manifest.json), [HTTP 보충](../../evidence/EV-SURI-016/http-transaction-supplement-manifest-01.json).

### Issues

미정2행동·실제 인증 안전성/상관·후보 배포·native GUI·원문 저장/미선택 ADR018·C2/창/키/Redis·실제 AI·전체 SIEM/ANALYSIS/TUNE/E2E/Release는 BLOCKED다. helper의 fresh checkout 패키징도 NOT VERIFIED다.

### Changes

streaming private helper·고정 합성 입력·원문/증거·보충 카빙·문서만 추가했다. VMware/주소/버전·IDS/SIEM canonical·운영 서비스는 변경하지 않았다. 기존2GiB/swap0/PSI·unit/CPU/메모리/출력 제한을 유지했다.

### Git

Branch: main. Commit: 없음. HEAD:3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/push 없음.

### Gate

Gate: 이번 offline native 작업과 고정 조건. Result: PASS. 정식 원장9개 최소 PASS/5개 BLOCKED와 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`는 유지한다.

### Next Phase

[auth 한 파일의 승격·복구 준비](AUTH_RULE_PROMOTION_PREPARATION_2026-11-26.md)에 따라 최신 사본·자원/상태와 검증된 실제 I/O transaction을 확보한다. 현재 검토용 transaction은 fake adapter 초안이며 실제 FD/syscall/서비스 실행기는 미구현이어서 운영 배포는 아직 BLOCKED다. 실제 변경 후 같은 Lab 트래픽·원 EVE·Wazuh 사건을 별도로 검증한다.
