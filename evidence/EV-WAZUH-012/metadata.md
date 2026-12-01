# EV-WAZUH-012 — 중립 인증 빈도 규칙의 정식 운영 반영

Evidence ID: EV-WAZUH-012  
Requirement: AGENTS§14/17/19/24/28, DESIGN-ISSUE-009의 근거 없는 인증 확정 제거  
Design: docs/02-architecture/DESIGN-ISSUE-009-AUTH-VOLUME-CORRELATION.md  
Implementation Phase: 기존 canonical source와 기존 Manager의 auth volume 분류 정합화  
Test: 영향80개, native 구성 전후, 소유 재시작1회/보존, 합성 sandbox7입력  
Scenario: EV-WAZUH-009의 정확한 후보 운영 반영; 새 공격/실제 인증 요청0  
Timestamp:2026-11-28T22:46:50Z source write;22:49:31Z 후행 관측. fixture timestamp와 다름  
Component: 기존 Wazuh4.14.7 Manager, Agent001/002 연결 상태  
Expected: SYN/POST 빈도를 인증 실패·탈취로 확정하지 않음  
Actual:100103 중립 설명/no MITRE,100110/100111 비활성, vendor5715/5760 및 진단/정찰 분류 유지  
Result: PASS — 소스/기존 Manager 적용·보존·합성 native 분류 범위만  
PCAP: 신규 없음; packet/IDS/E2E gate 아님  
Rule:100103/100110/100111;100104는 변경하지 않았으며 여전히 근거 없는 침해 확정 미해결  
Incident: 새 사건/침해 판정/운영 조치0  
ATT&CK: 빈도100103의 잘못된 T1110 제거. vendor metadata는 행위 검증 아님  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 stage/commit/push 없음

[실행 기록](../../docs/04-deployment/WAZUH_AUTH_SOURCE_DEPLOYMENT_2026-11-29.md)의 범위를 따른다. [배포 요약](deployment-and-native-summary.json)은 실제 명령·파일 대조 결과이며 합성 logtest는 실측된 binary 동작이다. 입력 자료는 **모두 SYNTHETIC**이며 실제 네트워크/host 인증 이벤트가 아니다. transcript는 stdout 뒤에 stderr를 연결한 원 bytes다.

[변경 전 출력](before-volume.semantic-fail.synthetic.txt)의 Unit test OK는 rule ID/level 일치만 뜻한다. Brute Force/T1110 단정은 의미 FAIL로 보존했다. [사전 중단](preserved-preflight-stop.json)은 선택 daemon 비활성의 exit1 처리 오류로 뒤 명령 실행 전에 멈춘 별도 기록이다.

[소프트웨어80개](software-checks.json)의 PASS를 실제 전송이나 AI 품질로 해석하지 않는다. [당시 배포 XML](deployed-local-rules.snapshot.xml)은 전체 snapshot이며100104의 미수정 문구도 역사 그대로 포함한다. 정확한3312B/b911 후보에 대한 EV-WAZUH-009의11사례20입력은 재생성하지 않고 별도 선행 근거로 유지한다.

설정/등록 key의 내용·mode·owner/device/link는 유지했다. 소유 재시작 후 client.keys inode 교체는 별도 기록했다. private env·key bytes·실제 원문은 공개하지 않았다. 원복 실행/장기 부하·새 Agent→Indexer→화면·전체 인증 상관·Release는 미인수이며 기존10 PASS/4 BLOCKED와 이전 FAIL을 유지한다. 전체 IMPLEMENTATION IN PROGRESS.
