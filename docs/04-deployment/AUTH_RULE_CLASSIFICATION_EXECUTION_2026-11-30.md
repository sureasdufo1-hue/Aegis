# 인증 규칙 기대값과 관측 경로 정합화

Status: **PASS — 5710 metadata 구현·합성 회귀·실제 엔진의 합성 분류 범위**. 실제 SSH 수집·반복 실패 양성·전체 Core 인수는 NOT VERIFIED/BLOCKED다. 승인 VMware·모델·고정 버전과 이전 FAIL을 유지했다.

## 구현

설치된4.14.7 규칙을 직접 읽어 TC-CORE-002의 ‘5회 잘못된 비밀번호 →5710 brute force’ 기대값을 정정했다. 정상·단일 실패·반복 실패 범위를 유지하고 상관5712/5720을 별도로 남겼다. [규칙 기대값](../05-testing/SSH_AUTH_RULE_EXPECTATIONS_2026-11-30.md).

기존 Manager 고정 reader·인증 snapshot·보존 인텔리전스·프런트엔드 허용 목록에5710/level5/FAILURE를 연결했다. 계정·원문 비공개·동일 원천/TTL·원천 NOT_VERIFIED·침해 UNRESOLVED·조치0을 유지한다. 새 API·모델·rule·서비스·외부 feed를 추가하지 않았다.

## 구현 후 확인

최종 영향 시험137 PASS·0 FAIL·0 SKIP(1 warning), Ruff·Node 구문 검사 통과. 5710의 메시지/분류 일치·원문/계정 비노출·단일 로그와 무차별 대입 판정 구분·기존 intake/인텔리전스/요약 선택을 확인했다. 중간135/136개와 합산하지 않는다.

실제 Manager의 공식 `wazuh-logtest -U`에 사전 고정한 합성 정상1행과 비존재 사용자5행을 각각 별도 세션으로 보냈다. 정상5715/3/sshd 1건, 비존재 사용자5710/5/sshd 5건과 Unit test OK6회를 원래 stderr에서 확인했다. 실제 인증 시도·Agent 수집·Indexer 적재·실시간 경보는 아니다.

최초 판독이 stdout만 읽어 두 사례를 FAIL로 기록했다. 프로세스는 모두 exit0였고 실제 진단은 stderr에 있었다. 첫 결과와 양쪽 원본을 그대로 보존하고 같은 출력의 재대조 기록을 별도로 추가했다. native 재실행0이며 실패 기록을 성공으로 덮어쓰지 않았다.

기존 소유 model-off 콘솔을 정상 종료 후 표준 경로로 재기동해 변경을 적용했다. 실제 collection API는200·인증 원천 CONNECTED·현재 선택 행0이었다. 이0은 제한된 최근 tail의 선택 결과이며 실제 인증 시도나 전체 경보0이 아니다. 새 실제5710 이벤트의 화면 인수는 수행하지 않았다.

## Core 커밋 범위와 남은 일

SYN volume 수정은 목적 커밋 `a1f3ba0`과 EV-TUNE-004가 있다. 이 커밋은 과거 EV-TUNE-002의 ICMP 진단 튜닝과 별도다. 현재 source8개 중7개의 전체 SHA가 EV-TUNE-004와 같고 `wazuh/rules/local_rules.xml` 전체 SHA는 후속 변경으로 다르다. 이를 새 엔진 재시험이나 전체 튜닝 인수로 간주하지 않았다.

따라서 원장의 과거 목적 커밋 요구를 SYN 커밋으로 대신 충족했다고 선언하지 않고, runtime-gates.json의10개 제한 PASS/4 BLOCKED와 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`를 유지했다. 전체 조사·튜닝·E2E·포트폴리오는 계속 미완성이다.

56건 journal은 바이트 불변이다. 모델 미활성·ELK 중지·기존 Wazuh3종을 유지하며 VM·방화벽·IDS·Wazuh 서비스 변경이나 새 실제 공격은 없다. 다음은 기존 실제 인증 사례의 필요한 운영 범위를 마감하는 작업이며, 반복 실패 양성 시험을 단일 로그 분류로 대체하지 않는다.

Evidence: [EV-AUTH-001](../../evidence/EV-AUTH-001/metadata.md). 전체 IMPLEMENTATION IN PROGRESS.
