# UTC 운영일 전환: 현재 관제 reader 검토

2026-11-29 KST. 사용자의 표준 운영·실제 관제 진행 지시에 따른 수동 운영 검토다. VMware 구조·제품/모델 버전·원천 승인 계약은 변경하지 않는다. 이 문서 자체는 권한 적용이나 runtime PASS가 아니다.

## 관측과 선택

- 2026-11-28T23:56:53Z의 TLS 검증 GET에서 기존 sole reader role·빈 backend roles·기존 `.24/.25`, `.26`, `.28` permission과 mapping을 확인했다. `.29`는 404였다. 기존 application 검토 종료는 2026-11-29T00:00:00Z다.
- 새 UTC 날짜에 승인 Lab의 `10.77.20.20 → 10.77.30.20:80` 정상 HEAD를 한 번 실행했다. 2026-11-29T00:02:22Z에 HTTP200/body0B와 같은 Sensor HTTP/alert 각1개를 확보했다. 공격·SQL 실행·침해·실측 원천 승인으로 해석하지 않는다.
- 이후 실제 `.2026.11.29` index의 UUID와 CORE23개 필드의 단일 scalar mapping을 확인했다. 존재하지 않는 날짜를 미리 등록하지 않는다.

## 적용할 정확한 범위

1. 같은 기존 reader 계정·비밀번호·mapping을 유지한다. 실제 role의 기존 `.28` entry와 같은 **CORE23 leaf·동일6조건 DLS·GET/Search**를 `.29` 한 index permission으로만 추가한다. cluster·tenant·쓰기·다른 원천·parent/raw/full_log/packet·marker/UA 권한은 추가하지 않는다. `build_role()`의 더 넓은 FLS 제안을 그대로 사용하지 않는다.
2. 표준 앱은 UTC 자정 직후15분 조회창에 필요한 정확한 `.28`과 `.29` 두 인덱스만 선택한다. 최대100행·5초 간격·60초 freshness를 유지한다. 검토 종료는 기존 일일 경계의 다음 회차인 **2026-11-30T00:00:00Z**로 명시한다. `.30`·wildcard·자동 연장을 허용하지 않는다.
3. 새 private reader/host 구성을 create-only로 준비한다. 기존 구성과 자료는 보존한다. 기본 실행은 모델 비활성이며 source/AI/업무/조치 승인 경계를 유지한다.

## 적용과 확인

적용 직전에 기존 role·mapping 전체, 새 index UUID·CORE23 scalar mapping을 다시 읽고 사전 관측과 대조한다. intent·예상 role을 보존하고 entry 하나만 PATCH한다. 충돌·불확실 결과에 자동 재시도하지 않는다. 사후 전체 role이 그 entry 추가 외에 같고 mapping이 동일해야 한다.

기존 reader로 TLS·sole identity·실제 새 metadata·private projection 비노출·다른 원천/다음 날짜/관리 API 거부를 읽기만 확인한다. 기존 문서에 쓰기 probe를 하지 않는다. 별도 loopback 미리보기에서 현재 목록/그래프·조사 연결·보존 업무를 확인한 뒤 정확한 소유 PID만 표준8878로 전환한다. 실제 원문 저장·재조회 인수를 새 선행조건으로 추가하지 않는다.

## 원복과 남는 한계

먼저 앱의 새 optional reader 연결을 해제하거나 기존 private 설정으로 되돌린다. 기존 설정의 검토기한이 지났다면 현재 조회는 불가용으로 남으며 과거 자료를 현재값으로 표시하지 않는다. 기존 업무·AI/검토·보고서·FAIL은 보존한다.

권한 원복이 필요하면 현재 role hash가 적용 후 기록과 같은 경우에만 새 `.29` entry를 제거한다. 과거 role 전체를 덮어쓰거나 계정·mapping·데이터를 삭제하지 않는다. 앱 기한은 backend 계정의 자동 만료가 아니다. 이번 범위는 선택 metadata 읽기이며 모든 원천·날짜·전체 SIEM 건강·침해·Release 인수가 아니다.
