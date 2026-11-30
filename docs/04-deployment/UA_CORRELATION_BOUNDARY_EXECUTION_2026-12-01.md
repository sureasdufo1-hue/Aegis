# UA 표식의 정찰 오승격 수정과 동일 PCAP 확인

> 운영 후속: [UA 규칙 실제 배포와 신규5요청 조사 연결](UA_LIVE_DEPLOYMENT_2026-12-01.md)에서9000010/11r3 운영 추가·6경보 보존/상관 후보0·Manager/ELK·실제 Discover/대표 업무 결과를 기록했다. 아래 운영 미배포 문장은 당시 오프라인 실행 범위로 보존한다.

> 후속: [웹 버퍼 경고 정리](WEB_URI_BUFFER_EXECUTION_2026-12-01.md)에서9010001r4의 선택3PCAP 전후 결과와 경고0을 확인했다. 아래r3 경고는 당시 이력이며 운영 규칙 배포는 여전히 별도다.

Status: PASS — 애플리케이션 분류 수정·선택3규칙의 native 구성 검사/선택 PCAP 재생 범위. 운영 IDS 규칙 배포·전체 튜닝/E2E는 미인수다.

## 원인과 구현

기존 엔진은 소유 SID9000010/11을 넓은 정찰 대역으로 분류했다. User-Agent 자기신고 문자열만으로 도구 실행·정찰을 인정하면 한 HTTP 요청의 UA+SQL 표식을 서로 다른 단계로 승격할 수 있었다. 해당 규칙을 중립 관측으로 처리해 원 경보는 보존하면서 상관 단계/CRITICAL 승격에서는 제외했다. [설계](../03-design/USER_AGENT_OBSERVATION_BOUNDARY_2026-12-01.md).

선택 규칙의 실제 Suricata8.0.6 -T에서 9000010r2의 content:"Nikto",nocase가 문법 오류임을 발견했다. repository 문법·설명을 정정해9000010/11r3으로 갱신하고 UA만으로 정찰 기법을 확정하던 T1595 metadata를 제거했다. 운영 Sensor의 기존 규칙·서비스는 변경하지 않았다.

추가 정적 시험1FAIL은 해시 불일치가 아니라 기존 Wazuh XML 검사기의 단일 root 가정이었다. 기존 검사기의 연속 group fragment 입력을 수정했다. 현재12규칙을 파싱하며 중복 ID·잘못 닫힌 뒤쪽 그룹은 오류로 유지한다. 새 검증 도구는 없다.

## 실제 native 범위

EV-INTEL-044/EV-SNORT-013의 원 Sensor PCAP SHA5a7ff98399e0f62cd481182d5faff7d75611806f5c46b1f3644b771d3385e0d9,1234B/10패킷을 그대로 사용했다. 새로운 트래픽·현재 공격을 만든 것이 아니다. 원래 요청은 인공 Nikto UA와 UNION SELECT 표식을 넣은 허가된 HEAD 시험이었다.

첫 선택 입력은9000010r2 문법 오류로 -T exit1에서 중단됐으며 첫 입력/로그/BLOCKED 영수증은 보존했다. 두 번째 선택 입력은9000010r3·9000011r3·9010001r3의3규칙이다. 승인 Suricata8.0.6에서 -T/-r 각각exit0, 9010001r3와9000010r3 각1건을 확인했다. 9000011의 양성 탐지는 이 PCAP에서 인수하지 않는다.

기존9010001r3의 중복 http_uri sticky buffer 경고는 두 명령에서 남았다. 이를 경고0·전체 canonical rule set native PASS로 표시하지 않는다. 이번 범위에서 해당 웹 규칙을 다시 바꾸지 않았다.

두 경보의 flow_id·timestamp·주소/포트가 동일했다. 이 새 재생 EVE를 수정 전 HEAD 엔진 코드와 수정 후 코드에 각각 넣으면, 이전 분류는 정찰+초기접근 후보를 만들고 수정 후는 UA=Generic Security Activity/SQL=기존 단계로 남아 후보를 만들지 않는다. 양쪽 경보2개는 창에 남는다. 이는 같은 선택 재생 결과에 대한 코드 전후 비교이며, 과거 운영 환경에서 해당 오탐 후보가 실제 발생했다는 주장이 아니다.

cap0/root·NoNewPrivileges·PrivateNetwork·ProtectSystem=strict·임시 작업 디렉터리만 쓰기·CPU45초/메모리1GiB의 소유 임시 단위2개로 실행했다. 종료 후 두 단위는 LoadState=not-found/MainPID0이다. Sensor 운영 Suricata는 MainPID1605/active 그대로다. SSH 소유 연결 종료 오류0, 새 서비스/VM/망/모델/권한 변경0이다.

## 검사와 배포

최종 영향 묶음126 PASS/1 deprecation warning이다. 첫 상관106PASS와 중간123PASS/1FAIL을 최종126에 더하지 않는다. 기존 C408/S110/BLE001/SIM102 lint는 남겨 명시적으로 제외했고 나머지 소유 파일 검사는 통과했다. 기존 test import2개만 정리했다. 정적 regex 검사를 Suricata native 검사로 세지 않는다.

표준 console8878만 동일 private 구성으로 정상 재배포했다. 기존73행 원장과 보고서를 유지하고 보존 교대 GET200/미종결21개를 확인했다. reader/model은 비활성이다. 새 규칙은 운영 IDS에 배포하지 않았고 ELK/Wazuh/Snort·모델 버전·VMware 토폴로지는 변경하지 않았다.

## Phase Result

Phase: 낮은 신뢰 UA 지표의 상관 오승격 수정
Status: PASS — 위 범위
Completed: 분류 수정·규칙 문법/설명 정정·기존 XML 검사 입력 수정
Runtime Values:Suricata8.0.6/원 PCAP·운영PID1605 유지
Tests:126PASS·선택 native -T/-r·동일 재생 EVE의 전후 엔진 비교
Evidence:EV-CORR-002
Issues:웹 sticky-buffer 경고·운영 규칙 미배포·전체 튜닝/E2E 미인수
Changes:기존5파일과 문서·증거, 새 검증 프레임워크 없음
Git:기반d32ff17; 최종 실제 커밋 참조
Gate:전체 승격0·이전 FAIL 유지
Next Phase: 기존 웹 규칙의 경고를 정리하고 필요한 정상/대상 대조로 운영 배포 묶음을 준비한다. 후보를 얻기 위해 UA를 정찰로 되돌리지 않는다.
