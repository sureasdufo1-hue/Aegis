# 인증 반복 실패의 실제 조사 연결

Phase: 기존 인증 경로의 정상·단일 실패·반복 상관 구현과 실측

Status: **PASS — 아래 명시한 구현·합성 시험·실제 세 분류의 원천/Manager/Indexer 대조·상관 경보 UI/보고서 범위**. 전체 인증 회귀·E2E·릴리스는 미완성이다.

## 구현

기존 고정 Agent002/auth.log/sshd 경로에 native 반복 상관5712/5720/5763 level10을 추가했다. 업무 제목·화면·인텔리전스·AI 입력용 source-derived 요약에서 단일 실패와 반복 상관을 구분한다. 원문/계정 비공개·Manager 시각/실제 발생 시각 구분·NOT_VERIFIED·UNRESOLVED·조치/승인0을 유지한다. 모델 호출은 하지 않았다.

후속 로그가 상관 경보를 최근20행 밖으로 밀어내는 문제를 고쳤다. 마지막64KiB의 최대20행 안에 최근 고정 인증 상관 최대3행을 우선 보존한다. 바이트/행 한도·Agent·경로·권한은 늘리지 않았다. 선택 방식과 누락 가능성을 limitations에 명시했다. [후속 설계](../03-design/AUTH_CORRELATION_INTAKE_2026-12-01.md).

VMware·VM·망·방화벽·IDS·Wazuh/sshd 규칙·서비스 설정·고정 버전은 변경하지 않았다. 소유 model-off 콘솔만 정상 종료/표준 실행기로 재기동했다. 첫 시도는 상대 stop-file 경로를 거부해 서버 시작 전에 종료됐다. 원 로그를 보존하고 후속 실행은 서로 다른 절대 stop-file 경로를 사용했다. 최종 실행은8878 loopback, 모델 미활성이다. ELK3종 중지·Wazuh3종 실행을 유지했다.

## 구현 후 확인

최종 영향 시험 **195 PASS / 0 FAIL / 0 SKIP / 1 warning**, Ruff·Node 구문 확인 통과. 중간182/186/193/195개 결과와 합산하지 않는다. 합성 시험은 분류·privacy·잘못된 level/메시지·journald 중복 배제·burst 이후 상관 보존·조사/API/UI/AI 입력 계약을 확인한 것이며 실제 SSH 시도 수가 아니다.

실제 Manager 공식 logtest의 별도 합성12행 세션2개에서 비존재 사용자5710→5712를 확인했다. `Failed password` 반복에5720을 기대한 세션은 **FAIL로 보존**했다. 설치된 동일 SHA의 XML과 원 stderr를 대조하니 최종 단일5760→상관5763/10이었다. 이 동일 출력 정합화의 성공은 원5720 FAIL을 없애거나 실제5720 시험을 대체하지 않는다. native 재실행0이다.

실측 전 sshd/PAM/NSS·자동 ban 서비스와 Manager 현재 설정 파일을 읽었다. active_response 파일 항목은 없었지만 loaded runtime attestation이라고 주장하지 않았다. pin된 기존 SSH 연결로 정상1회·유효계정 실패1회·비존재 사용자 실패8회를 고정했다. 매 연결 auth_password1회·auth_none0·자동 재시도0·keyboard fallback0·명령/쉘 실행0이며 실패9회 거부·정상1회 허용을 확인했다. 모든 소유 연결을 닫았고 종료 오류0이다.

Manager에서 정상5715·단일5760·반복5712가 발생했다. 각 대표 경보의 Victim auth.log 원천 동일 행은1개이며, CA·hostname·leaf pin을 검증한 Wazuh Indexer 조회에서 같은 ID·시각·Agent002·규칙/level·경로·출발 IP/port의 문서를 각각1건 확인했다.

실제 UI에서5712를 접수하고 인텔리전스·자산 후보·조사 메모·보고서까지 연결했다. 별도 앱 reader 권한/만료는 확장하지 않았다. API로 얻은 해당 보존 인텔리전스의 실제 AI 입력 준비도 확인했으나 모델 생성은0이다. 이전59 journal records가 그대로이고 새 업무 revision1~2만 추가돼61 records가 됐다. 실제 다운로드 보고서는10293 bytes다.

## 판단·남은 작업

실제 password 호출10회와 Manager 경보36행은 다른 수치다. 36행은 auth.log18·journald18이며 정규화한 sshd PID/message18개가 각 경로에 한 번씩 있다. 서로 다른 Manager ID·원천 경로와 상관 분류가 같은 메시지에 생길 수 있다. 따라서5712의 양성 발생만 확인했고 실제 요청 임계값·중복 제거 뒤 튜닝 성공·실제 침해는 미확인이다.

정밀 시계 동기화와 `<2초` 인덱싱 지연·전체 로그 누락0은 입증하지 않았다. TC-CORE-002 전체를 PASS로 바꾸지 않았다. 실제5720/5763 양성, 이번 PCAP/Suricata/Snort 경로, ELK/Kibana 전달, 실제 모델 생성도 이번 인수에 포함하지 않는다.

이전 FAIL·기존 증거와 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`는 유지했다. 제한 PASS10 / BLOCKED4이며 IMPLEMENTATION IN PROGRESS다. 다음은 인증 중복 수집의 원인을 기존 설정과 대조해 단일 원천 수집을 정리하고, 기존 ELK 표준 경로에 실측 인증 관측을 연결하는 작업이다. 동일 SSH 시험을 임의 반복하지 않는다.

Evidence: [EV-AUTH-003](../../evidence/EV-AUTH-003/metadata.md). Branch: main. Commit: 이 문서의 추가 커밋 이력 참조. 기반 `a2ded27`.
