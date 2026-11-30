# EV-AUTH-004

Requirement: SSH 중복 원천 정리와 실제 인증·웹 관측의 ELK 관제·조사 연결.

Design: [실행 기록](../../docs/04-deployment/VICTIM_AUTH_SOURCE_AND_ELK_2026-12-01.md). VMware·모델·고정 버전·ES heap2GiB 유지.

Phase: Victim Agent canonical SSH collection, ELK exact metadata filters, Kibana application state, investigation/report.

Timestamp: 2026-12-01 KST. 새 입력 UTC 2026-11-30T15:41:01.484895+00:00~15:41:01.585833+00:00. 후속 관측 시각은 private 영수증 참조.

Expected: auth.log를 SSH 정식 경로로 유지하고 journal SSH 사본만 제외. 다른 웹 journal의 실제 전달, 동일 Manager record hash의 Wazuh Indexer·ELK·화면·업무 연결.

Actual: 후보·설치 후 native Wazuh4.14.7 설정 검사 exit0. Agent만 재시작, SSH/웹 PID 유지. auth_none1·password0·자동 재시도0, HEAD1/200. 고정 append 창의 SSH auth.log1/journal0, 웹 journal1. 로컬 SSH journal1은 여전히 존재. Manager 두 record hash와 ELK 두 source_record_sha256 동일. Discover 두 문서·6패널 DOM/목록 확인. 새 업무 revision2 WAITING·실제 보고서10162 bytes.

Result: **PASS — 위 단일 SSH/웹 입력의 원천 정리·연결과 영향 범위 검사만**. ELK 실행 창 종료·default-off 상태는 summary와 실행 기록의 별도 결과를 따른다. 전체 무손실·반복 실패 튜닝·Core/E2E/릴리스 인수 아님.

Tests: 최종 bundle-tests02.xml/log 133 PASS, 0 FAIL, 0 SKIP. 앞선 fragment10/UI72는 포함 관계이며 합산하지 않는다. 실제 native/서비스/로그/화면 관측은 합성 시험 수와 구분한다.

Component: Victim Agent002/Wazuh4.14.7, existing Logstash/Elasticsearch/Kibana8.19.20, loopback console8878.

Rule: SSH5710/5, 웹100130/3. native 심각도는 침해 확정이 아니다.

Incident: `75fce098-5f43-42fd-8797-c27da3d623d4`, revision2 WAITING·LOCAL_SELF_REPORTED. 기존61 records prefix 유지, 2개 추가63. NOT_VERIFIED·UNRESOLVED·모델 생성0·조치0·승인0.

PCAP: 이번 수집 없음. 패킷/Suricata/Snort 새 PASS 없음.

ATT&CK: 이번 관측에서 새 확정 매핑 없음.

Evidence: [summary.json](summary.json), [artifact-manifest.json](artifact-manifest.json), [배포 fragment](../../wazuh/agents/victim-auth-source.localfile.xml). 원문·복구 설정·자격 증명·업무 journal·보고서는 private 로컬 자료다.

Issues: 최초 receipt 디렉터리 누락 BLOCKED, 미래 종료 시각 조회503, 잔류 KQL의 Discover0건을 보존한다. 명시적 application state 수정 후 다른 KQL0→새 링크2건을 실측했다. backlog124개는 ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS로 분리됐으며 오류0으로 보고하지 않는다. 다른 서비스 전체·무손실·시계 정밀도·복구 사본 실제 복원은 미검증.

Gate: runtime-gates.json SHA a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7 불변, 제한 PASS10/BLOCKED4. 이전 FAIL 유지. IMPLEMENTATION IN PROGRESS.

Git: main, 기반 fd2a228, 이 파일의 추가 커밋 이력 참조. manifest의 source hash는 작업 트리 bytes이며 깨끗한 commit 전체라는 주장이 아니다.
