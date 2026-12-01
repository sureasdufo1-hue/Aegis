# EV-HOST-032 — suricatasc 현재 파일 확인과 보호된 복구 사본

## Phase Result

Phase: Suricata 운영 stop helper 무결성 조사·복구 사본·소유권 정합화 선행 조건. Status: **BLOCKED — 정확한 원본 패키지/member 대조 미완료**.

### Completed

- 실제 Sensor의 UID110 소유 일반 CLI 파일을 실행하지 않고 FD·이름·상위 경로·메타데이터·SHA를 확인했다.
- root 소유 패키지 MD5 DB의 해당 한 줄 일치와 capability/access ACL의 Linux ENODATA61·전체 xattr 이름 목록 부재를 확인했다.
- 현재 원문1,546,880B와 원래 메타데이터를 보호된 private 호스트 사본으로 확보하고 fsync·readback·SHA를 대조했다. 사본 확보만 PASS이며 신뢰된 실행 파일이나 복원시험 PASS가 아니다.
- 공식 빌드 메타데이터와 제한한 다운로드/캐시 경로를 조회하고, 원본 패키지를 확보하지 못한 상태를 보존했다.

### Runtime Values

설치 정보는 `suricata 1:8.0.6-0ubuntu0`, `hi `다. CLI는 dev64512/inode12742/UID110/GID0/0755/nlink1/1,546,880B다. SHA는 `a81b561d192123cb317c4e0898d3da877895bfc3553886dccbda9e7051df26f4`이며 보호된 사본도 같다. root MD5 DB는6,605B/SHA `a67a0121c799c8188a928c8d08a2abef5f575b04c3212ca234ea90187e093851`다. 해당 MD5 `b2a60b947cf831184ff4b0a9be395ad6`의 일치는 상관값이며 패키지 진위 증명이 아니다.

실제 복구 수집은2026-11-25T23:42:25–23:42:27Z(2026-11-26 08:42 KST)다. 전후 ONLINE15/finalized/unarmed 전체6가드가 PASS이며 STATE SHA는 `d7badcbdae3bc5f4d60339e2436696fcfa6f3b35e89ea706f482330c430892d9`로 같다. 이는 새 서비스 lifecycle 시험이 아니다. 호스트 사본 직후 여유 RAM10,667,573,248B·C:52,278,808,576B를 관측했다.

### Tests

패키지 수집02의 로컬56개, 후속 수집03의 로컬26개와 수리 primitive의 로컬33개 합성 회귀를 각각 구분한다. Root는03의26개와 primitive33개를 직접 재실행했다. 실제03 수집은 raw99,928B·FD 관측·독립 저장 원문 감사 범위 PASS다. 후속04의29개 로컬 회귀는 파일 소멸의 실패 분류 보완이며 실제 실행하지 않았다.03에서는 해당 missing 분기에 진입하지 않았다.

실제 Sensor APT 캐시188개·source directory4개·lists118개 항목과 source 파일4개를 수집했다. 별도 캐시 조회도188개 이름이 같았다. 일반 보관 위치의 제한 조회 및 한글 경로 보충 조회를 보존했으며 전역 검색 PASS를 주장하지 않는다. 추가로 기존 고정 host key·승인 SSH 경로를 통해 Gateway64·Attacker4·Victim67개 캐시 항목을 읽었고 정확한8.0.6 후보는 모두0개였다. 추가 실행 요약의 scope 문자열은 Sensor 사본에서 승계했으므로 실제 범위는 각 role별 SSH 영수증으로 한정한다.

복구 사본은 실제 원문 전송·호스트 배타 생성·fsync·전체 readback·SHA와 권한을 확인했다. 별도 저장 원문 감사 `sc-recovery-independent-review-01.private.json`(7,069B/SHA `4e1b72fc21d01ddbf9114997aa2acda2524d04700e5af4917bdae19501c102ef`)에서 사본·manifest·strict base64 원문·3개 SSH 요청의6스트림·전후 동일 가드·종료를 대조했다.43B의 각 stderr를 보존했고 빈 스트림으로 주장하지 않는다.

### Evidence

[선택 관측](selected-observations.json), [artifact 핀](artifact-manifest.json), [실행 기록](../../docs/04-deployment/SURICATASC_OWNER_REPAIR_EXECUTION_2026-11-26.md)을 따른다. 원문·실행 파일 사본·HTTPS 응답은 `runtime/auth-rule-promotion-2026-11-26/`와 `runtime/suricatasc-owner-repair-2026-11-26/`의 보호된 private 자료이며 Git에 추가하지 않는다.

Evidence ID: EV-HOST-032. Requirement: AGENTS.md §§6/9/16–18/27. Design: 승인 ADR-013·고정 기술 기준선·별도 owner repair 계획02/보충03. Implementation Phase: Phase10 운영 보정의 선행 조사. Test: TC-HOST-SC-OWNER-01. Scenario: SC-OWNER-RECOVERY-01. Timestamp: 위 실제 UTC/KST 및 선택 관측의 각 요청 시각. Component: Sensor suricatasc·dpkg DB·APT cache·host recovery copy. Expected: 인증된 동일 패키지 바이트 확인 후 root0:0/0755 소유권 정합화. Actual: 현재 사본 확보, UID110 유지, 원본/member 미확인. Result: BLOCKED. PCAP: 해당 없음. Rule: 변경 없음. Incident: 해당 없음. ATT&CK: 해당 없음. Git Commit: 아래 기존 HEAD이며 이번 변경의 commit이 아니다.

### Issues

첫 APT 수집은 cache out of sync로 BLOCKED였다. 업데이트·재설치로 우회하지 않았다. 공식 unsigned HTTPS `.changes`/`.buildinfo`는 동일한4,475,282B 패키지 SHA `f3d49eda68367acb168fdbbb2f3f993aa08f5f5010db4aac73aa7310ea749e91`를 가리키지만 실제 `.deb`와 내부 CLI를 대조하지 못했다. 확인한17개 다운로드 경로404·네 file-URL 응답`[]`를 전역 부재나 GPG 검증으로 확대하지 않는다. 소유권 변경 원인·statoverride/postinst는 NOT VERIFIED다.

### Changes

private 수집기·복구 사본·원문·로컬 회귀·공식 메타데이터·문서만 추가했다. 게스트 파일 쓰기·owner/mode 변경·client 실행·서비스 제어·Ref·패키지 설치/업데이트·규칙/YAML/STATE·VMware/주소/방화벽·고정 버전·원장 변경은0건이다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty worktree를 보존했다.

### Gate

Gate: 현재 파일 읽기·보호된 현재 원문 사본 확보 **PASS**. 정확한 패키지/member 무결성·root 소유권 정합화·stop-helper 실행 적격성 **BLOCKED**. 전체 SIEM/TUNE/E2E/Release와 정식 원장9개 최소 PASS/5개 BLOCKED는 변경하지 않았다.

### Next Phase

정확한8.0.6 archive 확보→전체 SHA/크기→유일한 일반 CLI member와 현재 바이트 대조→fresh 사본/락/전체 가드→동일 바이트 root 소유 새 inode 한 번 교체→실제 readback/보존 검증. 미검증 사본을 실행하거나 UID110을 자동 복원하지 않는다.
