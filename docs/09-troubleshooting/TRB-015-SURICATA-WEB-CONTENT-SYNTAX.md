# TRB-015 — Suricata 웹 후보의 content modifier 문법 오류

Phase: 전체 후보 구성 native 검사. 기존 production 서비스의 변경·배포 단계는 아님.

Status: **FAIL — 첫 후보01의 native 구성 검사.** 수집·운영 원본 유지·소유 임시 unit 정리는 각각 한정 PASS다. 이 실패를 향후 수정 후보의 결과로 덮어쓰지 않는다.

## Symptom / Environment

2026-11-24 17:47:26.867166–17:48:05.372602 UTC에 Sensor의 고정 Suricata8.0.6으로 private whole YAML을 검사했다. managed+기존 canary/recon+새 custom2, 총5개 rule file을 포함했으며 명령은 `-T --init-errors-fatal -v`와 private config/log 경로만 사용했다. production PID1312/start1872와 기존 config5cad…는 유지했다.

Expected: 전체 후보 native exit0, 보고되는 경우5 files/52595 loaded/0 failed/0 skipped.

Actual: native **exit1**, 실제 stdout의 **5 files / 52594 loaded / 1 failed / 0 skipped**. stderr는 선택 SID9010001/rev2의 `content:"union",nocase`를 잘못된 option formatting으로 거부했다. [원본 stderr](../../evidence/EV-SURI-005/native-T.stderr), [stdout](../../evidence/EV-SURI-005/native-T.stdout), [suricata.log](../../evidence/EV-SURI-005/suricata.log)는 독립 수집한 한 개 EOF chunk와 전체 SHA를 대조한 원문이다.

## Root Cause

첫 후보의 content modifier를 `content:"union",nocase;` 및 `content:"select",nocase,distance:1;`처럼 content 값 뒤 쉼표로 연결했다. native parser가 첫 formatting 오류를 직접 출력했다. 이를 `content:"union"; nocase;` 및 `content:"select"; nocase; distance:1;`처럼 각각의 옵션으로 분리하는 수정이 필요하다.

실제 실패 증명은 이 run에 포함된 **9010001/rev2**뿐이다. repository SID9010040의 유사 문법 문제는 source 검토로 추론한 별도 항목이며 이 첫 run에는 포함되지 않았다. 첫 실패나 선택 룰 재시험으로 전체7개 웹룰의 문법·탐지 성공을 주장하지 않는다.

## Containment / Resolution / Re-test

후보01은 private stage에서만 검사했고 canonical 새 rule2개나 production YAML에 배포하지 않았다. 기존 primary PID1312, binary·config·managed/canary/recon SHA, finalized/unarmed ONLINE gen11 frozen guard를 native 검사 후와 임시 unit 정리 후에 다시 대조했다. 실제 package waiter에 대한 관측창의 write/lock/descendant 부재는 이후의 원자적 배제나 package 서비스 변경을 의미하지 않는다.

정확한 소유 unit `soc-suri-fullt-20261125-fullt-01.service`는 native 실패를 기록한 뒤 별도 명시 cleanup으로 정리했다. 17:52:16.283522 UTC에는 LoadState=not-found/MainPID0/inactive/dead가 관측됐고 파일 삭제0·production service action0이었다. absent unit의 기본 Result=success나 무제한 property는 종료한 검증 작업의 결과·한도를 바꾸지 않는다. 원래 native FAIL과 원본 로그를 보존했다.

17:55:50.761059 UTC의 별도 post-cleanup 관측도 production/source/full guard 동일성은 PASS이며 native_configuration_validation은 계속 FAIL이다. 실패 native result의 production_after는 null이고, 같은 job의 성공 경로용 after 검사를 수행했다고 채우지 않는다. 별도의 실제 terminal/post-cleanup proof를 사용한다.

수정은 새 revision·새 후보·새 run으로 분리하고 native 전체 검사를 다시 받아야 한다. 이후 native0도 private 구성 검사 범위이며 canonical 배포, live SID 로드, 정상/표식 트래픽, PCAP/EVE/Wazuh와 새 GUI 확인은 별도다. 이 문서는 후속 후보의 PASS를 기록하거나 전체 문제가 해결됐다고 선언하지 않는다.

## Phase Result

Phase: 첫 whole candidate01 native 실패 조사와 원본 보존

Status: FAIL

### Completed

- 실제 parser 오류·SID/rev·exit·로드 통계와 raw3개를 연결했다.
- 운영 원본 유지와 terminal/post-cleanup 가드, 소유 unit 정리를 별도 한정 PASS로 구분했다.

### Runtime Values

Sensor boot a736428e-4bc6-4b38-9529-8f357b86fb79. Production PID1312/start1872. 검증 job PID9263/native-T PID9281. unit MemoryMax1073741824B/Swap0, native command exit1. 가드 gen11/ONLINE/finalized/unarmed.

### Tests / Evidence

[EV-SURI-005](../../evidence/EV-SURI-005/metadata.md)의 실패 구성 검사·원본3진단·실제 단위 속성·preflight/postflight/cleanup과 source index를 따른다. 이 문서 작성은 로컬 읽기·증거 선별이며 새 guest/native/패킷 실행이 아니다.

### Issues / Changes

첫 후보 native FAIL 보존. 수정 후보와 전체 웹룰의 문법·탐지, 새 웹/인증 사례와 전체 인수는 별도 미완료다. 이 문서/증거 발행은 production 룰·YAML·서비스·네트워크를 변경하지 않는다.

### Git

새 stage/commit/push 없음. 동시 작업의 다른 source diff를 이 조사 결과로 주장하지 않는다.

### Gate / Next Phase

첫 후보 구성 검사: FAIL. 변경 후보의 다음 단계: BLOCKED — 새 native 인수 필요. 기존 [master 원장](../../evidence/runtime-gates.json)의9개 최소조건은 기록된 운영 구성·관측 범위의 역사 근거이며 이 private 후보에 자동 적용되지 않는다. 전체 E2E/Release는 계속 BLOCKED다.
