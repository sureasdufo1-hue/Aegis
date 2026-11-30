# 실제 비존재 사용자 관측의 조사 연결

Phase: 기존5710 경로의 실제 단일 관측 확인

Status: **PASS — 단일 auth_none 관측의 연결 범위**. IMPLEMENTATION IN PROGRESS.

## 변경과 결과

기반 구현 커밋 `1eb734b`의 기존 수집 reader·조사 업무·인텔리전스·보고서 경로를 사용했다. 새 API·검증 도구·상시 collector·모델을 추가하지 않았다. VMware·모델·고정 버전·VM 설정·서비스·방화벽·규칙·권한은 변경하지 않았다. ELK3종 중지·Wazuh3종 실행을 마지막 관측에서 확인했다. 이번 작업의 임시 실행·조회 코드는 private runtime에만 보존한다.

실행 전 Victim의 sshd 실제 설정, 존재하지 않는 대상 계정, PAM/NSS·로컬 차단 서비스 상태를 읽었다. Manager 설정 파일의 active_response 목록은 비어 있었으나 이는 **파일 확인이며 loaded runtime attestation이 아니다**. 기존 pin된 SSH known_hosts와 sudo 전달 경로를 사용했고 자격 증명을 공개 결과에 저장하지 않았다.

실제 auth_none1회·비밀번호0회·재시도0회로 인증거부를 관측했다. 같은 경보를 Victim auth.log·Manager·Wazuh Indexer에서 대조했다. Indexer 조회는 기존 CA·hostname·leaf pin을 검증한 loopback9200에서 정확한 ID·Agent·UTC2초 범위의 허용 metadata만 읽었다. 표준 앱 reader의 만료·범위나 역할은 확장하지 않았다. 로그 사본2개를 인증 시도2회로 계산하지 않았다.

실제 UI에서 새 업무1개를 접수하고 조사 결과·제한된 로컬 BENIGN을 기록한 뒤 보고서를 다운로드했다. 기존56 journal records가 동일 prefix로 유지되고 이 업무의 revision1~3만 추가돼59 records가 됐다. 소유 SSH 연결은 모두 닫혔고 종료 오류는 없었다. 생성 AI 초안·조치·승인0이다.

상세 사실과 판단은 [조사 기록](../07-investigation/AUTH_INVALID_USER_2026-12-01.md)에, private 산출물의 SHA·최종 대조는 [EV-AUTH-002](../../evidence/EV-AUTH-002/metadata.md)에 연결했다. 소스 수정이 없어 이전137 회귀 시험을 재실행하거나 새 실측 시험 수와 합산하지 않았다.

## 보존·한계·다음 작업

최초 공개 요약 검사의 `actions_created` 기대 자료형을 list로 잘못 설정해 assertion이 실패했다. 실제 schema의 integer0을 확인하고 검사만 정정했으며 실제 SSH를 재실행하거나 journal을 수정하지 않았다. 최초 실패와 정정 이유를 summary에 별도로 보존했다. Manager 수집·현지 출력 인코딩의 중간 명령 오류도 실제 인증 시도 추가 실행으로 처리하지 않았다.

이전 FAIL·EV-AUTH-001·기존 gate 원장은 그대로다. `runtime-gates.json` SHA는 `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`이며 **제한 PASS10 / BLOCKED4**를 유지했다. 전체 GATE-ANALYSIS/TUNE/E2E/PORTFOLIO를 승격하지 않았다.

다음은 기존 운영 계획의 실제 비밀번호 실패·반복 상관 양성의 필요한 범위를 구분해 마감하는 일이다. 단일5710을 반복5712/5720 검증으로 대체하지 않는다. 기만 Track A는 이번 변경에 포함하지 않았다.

Git Branch: main. Git Commit: 이 문서의 추가 커밋 이력 참조. 기반 SHA `1eb734bdb7fa39d0c001935aad46dc6e14623f5e`.
