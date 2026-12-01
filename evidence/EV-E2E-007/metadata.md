# EV-E2E-007 — 새 웹1건의 reader→현재→보존 조사

Evidence ID: EV-E2E-007. Requirement: source/evidence 결속과 실측 전용 현재 경보·SOC 조사 연결.
Design: 승인 VMware/고정 IDS·Wazuh/기존 metadata reader, SourceAdmission과 분석 전용 경계.
Implementation Phase: 한정 source→reader→current→조사/보고서.
Test: 실제 normal/marker0/1·paired PCAP/EVE·최소권한 조회·HTTP·Chrome·TTL.
Scenario: `web-sql-20261126-01`, 사용자 승인 무해 HEAD 표식 한 흐름.
Timestamp: source `2026-11-26T10:53:43.474708Z`, Root수신 `10:53:51.570526Z`. 보고/조회 시각으로 다시 쓰지 않음.
Component: soc-sensor Suricata→기존 Wazuh `.26`→명시 reader→127.0.0.1:8874→같은 조사.
Expected: 원문/PCAP/동일 문서에 결속된 ONLINE1건만 current로 표시·같은 보존 조사로 연결, 만료 시 current 비움.
Actual: exact1건·14단계 조사·동일 보고서, 실제 행 클릭·다운로드 완료·60초 TTL 후 보존을 확인.
Result: **PASS — 이 새1건과 오늘 reader/화면의 기록된 범위만**.
PCAP: 원4파일은 private. SHA/record/일치 packet/가시성은 [선택 관측](selected-observations.json)의 source.captures/visibility에 결속.
Rule: Suricata9010001/r3, 정상0/표식1. 같은 새 PCAP의 Snort는 NOT VERIFIED.
Incident: `web-sql-20261126-01`, 자체 무해 표식의 BENIGN. 검토는 사용자 위임 Codex의 로컬 표시이며 인증된 사람의 승인 증명 아님.
ATT&CK: 원천 분류 metadata를 공식 매핑·침해 성공으로 승격하지 않음.
Git Commit: main / 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 이번 commit 없음.

## 자료

[현재 실측 화면](current-connected.png), [같은 보존 조사](same-event-investigation.png), [검토된14단계](reviewed-case-facts.json), [같은 보고서](investigation-report.md), [실행 기록](../../docs/04-deployment/CURRENT_READER_AND_CASE_EXECUTION_2026-11-26.md), [artifact manifest](artifact-manifest.json).

현재 UI는 경보별 정확한 조사 연결과 전체 사건 집계 미검증을 구분한다. 서로 다른 조회창의 returned/withheld 수치를 합치지 않는다. 15분 이후 current에서 제외돼도 조사·보고서는 보존한다. 원문·payload·PCAP·인증 값은 공개하지 않았다.

## 범위와 보존

- 기존2index FLS24/mapping 보존, 실제 today UUID의 CORE23 permission만1회 추가. application은 오늘 index 하나/15분/100건/cache5초/fresh60초, 검토 종료 **2026-11-27 09:00 KST**. backend role의 자동 만료가 아님.
- 실제 forced raw source는200+빈 object, 관리/다음 날짜403, 실제 다른 source404. 새 user/own_index/암호/쓰기권한·data write probe 없음.
- 최종 r05 정상/표식2 HEAD는 PASS. 앞선 실패 중 정상2 HEAD까지 포함한 이번 전체 송출은 **4 HEAD**다. SSH·YAML4/5 가정·중첩 dependency 경로·directory time epoch 비교·UI field 조건 오류는 각각 보존했다. 실패를 삭제/성공으로 바꾸지 않았다.
- ONLINE23 복귀·네 role HTTPS200/TLS0·G/S guard를 확인했다. suricatasc 실행·IDS 서비스/룰·구조/버전·모델 변경0이다.
- sourceManager full_log UTF8·실제 ECS 저장·새 Snort 비교는 별도 미인수. 과거 FAIL·전체 SIEM/ANALYSIS/TUNE/E2E/AI/Release BLOCKED 유지.
- 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, 9 최소 PASS/5 BLOCKED 그대로다.
