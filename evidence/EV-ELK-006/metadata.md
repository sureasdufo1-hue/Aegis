# EV-ELK-006 — 선택 ELK 자료의 조사 접수·상태 이동·보고서

Evidence ID: EV-ELK-006  
Requirement: 실제 수신 메타데이터에서 명시적 조사 접수와 기존 업무·보고서 흐름 연결  
Design: [ADR-024](../../docs/02-architecture/ADR-024-ELK-SOC-ACTIVATION.md), [ADR-025](../../docs/02-architecture/ADR-025-ELK-HOST-PUBLISHING.md), 기존 조사 업무 계약  
Implementation Phase: 승인된 window03의 표준 SOC 콘솔 조사 연결  
Test: root의 실제 CUA 조작 보고, 작성자의 기존 원장 읽기·체인 검증 및 다운로드 바이트 대조  
Scenario: [EV-ELK-004](../EV-ELK-004/metadata.md)의 정상 인증 자료 중 Wazuh 5715 한 건; 새 공격·모델 요청 없음  
Timestamp: 업무 등록 UTC **2026-11-29T22:37:40.151431Z**; 선택 창 UTC 22:20:30.180819~22:50:30.180819  
Component: 표준 loopback 8878 콘솔, ELK hash-only reader, 기존 WorkStore·보고서  
Expected: 미검토 관측의 명시적 접수, 이전 원장 보존, 같은 업무의 상태·다운로드 연결  
Actual: 선택 5건 중 NEW 1건으로 이동·보고서 표시; 원장 기존 32개 기록 유지·신규 1개 추가; 다운로드 8,364바이트 대조  
Result: **PASS — 아래 한 건의 접수·상태 이동·보고서 및 보존 범위만**  
PCAP: NOT VERIFIED; 패킷 동일성 검증 아님  
Rule: Wazuh **5715**, 원 level **3**  
Incident: **UNRESOLVED**, 원천 검토 **NOT_VERIFIED**, accepted=false  
ATT&CK: NOT VERIFIED; 정상 인증 자료에 공격 기법을 강제 연결하지 않음  
Git Commit: 이 문서를 포함한 전달 commit의 SHA는 Git 이력 참조; 작성 시점 확정 SHA 주장 없음

## 실제 화면과 파일 대조

root가 실제 CUA에서 선택 5건을 조회하고 5715 자료를 명시적으로 접수했다. 생성된 업무는 `6a804ca6-498b-4cf0-9afc-25cba3f08063`, revision 1, **NEW**다. 원천은 `NOT_VERIFIED`이며 이 접수는 인증된 분석가 판정·침해 확인·AI 검토·조치 승인이 아니다. 수행 주체 표시는 `LOCAL_SELF_REPORTED`다.

새 선택 자료 조사 상태 UI의 최초 합성 검사 54개는 통과했지만, 실제 화면에서는 버튼이 비활성화되는 **FAIL**이 발견됐다. HTML의 `disabled='false'` 사용을 boolean property 대입으로 수정한 뒤 영향 합성 검사 21개가 통과했다. 두 검사 집합은 중복 가능성이 있으므로 합산하지 않는다. 최초 화면 FAIL과 검사 영수증을 보존한다.

수정 후 root가 새 화면에서 조회·상태 버튼 클릭·업무 이동을 직접 확인했다. 표시값은 **선택 5 / 전체 5 / 정확 근거 5 / 미확보 0**, **미접수 4 / NEW 1 / IN_PROGRESS 0 / WAITING 0 / CLOSED 0 / 결속 미확인 0**이다. NEW 업무 버튼에서 위 업무 revision 1로 이동했고 보고서 버튼도 표시됐다. 이 값은 선택된 보존 자료의 등록 상태다. 현재 수집 정상·전체 위협 건수·원천 검토 완료를 뜻하지 않는다. 화면은 root의 CUA 관측 보고이며 이 기록의 작성자가 화면을 재조작하지 않았다. 새 screenshot 파일은 **미보존**이다.

독립 파일 대조에서 기존 원장 **32개 기록의 모든 필드와 순서가 의미상 동일**하고 위 업무 기록 **1개만 추가되어 33개**임을 확인했다. 기존 `WorkStore._read()`의 전체 체인·개정 검증도 통과했다. 원장은 JSON atomic replace 형식이므로 파일의 byte prefix를 보존 기준으로 사용하지 않았다. 원본·보고서 바이트는 수정하지 않았다.

| 대조 항목 | 확인값 |
|---|---|
| 이전 원장 사본 | 131,172바이트 · SHA-256 `9b44c19f0ab2c0c938082c878501b39de8f08a43d1a90bfa811de2fedab2e406` |
| 조사 source context | `acc54ed6d9aa10d8b793d0da1d389a91762958a59d639614679d6bafa217ac6f` |
| ES 문서 ID | `3df274a403b600a2283ff1eee2bba606bd514a4b531d7151f1e4f0fbb99d573e` |
| source record SHA-256 | `8bd3de91f1c03ba53afb626854ffe6c8ebaaf09468de37f3de247d17bd874872` |
| 실제 브라우저 다운로드·복구 사본 | 8,364바이트 · SHA-256 `e7f6f7dd89ef9c9a11e475595d833869a540abf12c030da58da4de3ce82d6fe4` |
| 독립 대조 영수증 | `work-registration-report-verification.private.json` · SHA-256 `9d8a0f341b3ede9f0a586d14ecf8c461828055ba48c606fc8898310ec8475609` |

다운로드의 업무·관측 ID는 Markdown escape를 읽기용 문자열에서 해석해 대조했다. source context·문서 ID·원천 해시와 `NOT_VERIFIED`·`UNRESOLVED`·`LOCAL_SELF_REPORTED`도 일치했다. 보호된 별도 복구 사본은 다운로드와 바이트가 같다. 공개 자료에는 보고서 원문·계정·raw/full_log/payload·자격 증명·개인신원을 복사하지 않는다.

## 범위와 남은 확인

- 접수 자료의 Manager 기록 시각은 **15:12:27.509Z**, ELK 수신 시각은 **15:12:28.270642792Z**다. 업무의 `observed_at`은 null 그대로다. 이를 22:37 업무 등록 시각이나 현재 실시간 관측으로 치환하지 않는다.
- 표준 콘솔은 별도 승인된 종료·기동 후 PID **25724**, `127.0.0.1:8878`, model option 없음으로 확인된 별도 영수증을 참조한다. 이전 묶음 호출의 자동 승인 거부와 [EV-ELK-005](../EV-ELK-005/metadata.md)의 당시 BLOCKED를 소급 변경하지 않는다.
- 운영자 한정 오류 집계 13건은 모두 `ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS`다. 온라인 허용 시각 밖의 보존 backlog 분리 결과이며, 현재 경보 13건·ES 문서 저장 실패 13건·계속 수집 정상으로 해석하지 않는다. 기존 실패 영수증을 보존한다.
- 수집 지속성·최종 정지와 복귀·새 수집 상태 패널의 실제 인수는 이 근거에서 **NOT VERIFIED**다. 이 기록만으로 전체 ELK 목표나 공식 게이트를 완료하지 않는다.

## Phase Result

Phase: 선택 ELK 수신 자료의 기존 조사 업무 연결  
Status: **PASS** — 한 건의 접수·상태 이동·보고서·원장 보존 범위

### Completed
- 실제 CUA의 명시 접수와 NEW 업무 이동·보고서 버튼 확인을 기록했다.
- 이전 32개 기록 보존, 신규 한 기록 및 보고서 복구 사본의 동일 바이트를 확인했다.

### Runtime Values
- 업무 revision 1 / NEW; source NOT_VERIFIED / incident UNRESOLVED / accepted=false.
- 원천 규칙 5715 / level 3; actions_created=0 / approval_requests=[] / knowledge_promoted=false.

### Tests
- 합성 UI 계약 54개 및 수정 후 영향 검사 21개 통과. 최초 실제 버튼 FAIL 보존.
- 작성자의 추가 시험·HTTP·브라우저·서비스·원장 쓰기·모델 호출은 모두 0.

### Evidence
- 보호된 최초 원장 사본·브라우저 다운로드 복구 사본·독립 대조 영수증.
- root의 실제 CUA 보고, 수정 전후 합성 검사 XML과 별도 콘솔 재기동 영수증.

### Issues
- 원천 검토·침해·수집 지속성·최종 정지/복귀는 이 한정 PASS로 승인되지 않는다.
- EV-ELK-004/005와 기존 FAIL은 변경하지 않는다.

### Changes
- 이 신규 메타데이터와 보호된 보고서 사본·대조 영수증만 작성했다. 기존 원장·공개 원문 변경 없음.

### Git
Branch: 기존 작업 브랜치 유지  
Commit: 이 문서를 포함한 전달 commit은 Git 이력 참조  
SHA: 작성 시점 확정값 추정 없음

### Gate
Gate: 공식 전체 게이트  
Result: **10 PASS / 4 BLOCKED 유지**; 전체 **IMPLEMENTATION IN PROGRESS**

### Next Phase
선택 수집 상태·중단/복귀의 실제 확인을 별도 범위로 연결한다. 원문 저장 인수나 신규 모델 실행으로 되돌아가지 않는다.
