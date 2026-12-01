# 현재 Wazuh metadata reader 적용 검토

Date: 2026-11-25, Asia/Seoul. 사용자의 다음 작업 진행 지시에 따라 기존 승인 Wazuh에서 독립 가능한 읽기 연동을 진행한다. ADR 후보018의 A/B 선택을 추정하거나 ES/Trial을 활성화하지 않는다. 이 작업은 Wazuh 대체·데이터 스트림 변경·VM/망 변경이 아니다.

> **후속 실행:** 검토된4개 보안 요청·기존7계정 불변·실제 FLS/DLS와 거부 시험·현재 조회 API/화면의 한정 결과는 [실행 기록](WAZUH_LIVE_METADATA_EXECUTION_2026-11-25.md)에 있다. 아래 BLOCKED는 적용 전 검토 시점의 상태로 보존하며 전체 SIEM/E2E/Release 미인수는 계속 유지한다.

## 관측과 좁은 변경

새 reader/role/mapping 이름은 각각 부재404다. 실제 open index는 `wazuh-alerts-4.x-2026.11.24`와 `wazuh-alerts-4.x-2026.11.25`로 제한한다. 기존7개 계정의 authinfo를 private 사본에 보존했다. 기존 실측 정찰 문서의 metadata를 실제 재조회하여 Sensor001/soc-sensor·soc-wazuh-manager·JSON decoder·Suricata eve 경로·alert source 조건을 확인했다. 원문을 metadata 응답에 추가하지 않는다.

새 식별자:

- user: `aegis_console_reader_20261125_01`
- role: `aegis_console_metadata_20261125_01`
- role scope: 실제 index2개, GET/Search, FLS24개 관측된 scalar 필드, DLS6개 source 조건, cluster/tenant 권한 없음.
- 검토 유효기간:2026-11-26T00:00:00Z. 이는 application 조회 설정의 기간이며 backend password/role의 자동 만료를 주장하지 않는다. 새 날짜 index를 자동 허용하지 않는다.

FLS는 요청 projection41개 중 실제 관측된 scalar24개만 grant한다. 미매핑/비leaf marker17개는 제외한다. 넓은 provenance/source/scenario/generator 부모와 full_log·packet·payload·message는 허용하지 않는다. marker 부재를 RUNTIME 근거로 사용하지 않는다.

기본 `own_index.users=['*']`가 새 user에게도 자기 이름 index의 쓰기를 부여하므로, 새 reader 한 개만 이 상속에서 제외한다. 비예약 mapping의 `/users`만 단일 PATCH로 바꾸고 role 자체와 다른 mapping 필드는 유지한다.

```text
/\A(?!\Qaegis_console_reader_20261125_01\E\z)[\s\S]*\z/
```

[고정 Security2.19.5 소스](https://raw.githubusercontent.com/opensearch-project/security/2.19.5.0/src/main/java/org/opensearch/security/support/WildcardMatcher.java)의 `/.../` Java regex 평가를 확인했다. 별도 network-none Java helper에서 정확한 새 이름의 제외와 기존7개 계정/경계 문자열 등12개의 유지도 검증했다. ES server·license를 실행한 검사가 아니다.

[동일 버전 PATCH 구현](https://raw.githubusercontent.com/opensearch-project/security/2.19.5.0/src/main/java/org/opensearch/security/dlic/rest/api/AbstractApiAction.java)은 JSON Patch test를 지원하지 않는다. 따라서 test-op 우회나 직접 security-index 쓰기는 하지 않는다. 직전 전체 hash·단일 실행 주체·1회 replace·server409 무재시도·전체 mapping/기존7계정 전후 비교를 사용하며 이를 완전한 client CAS라고 표현하지 않는다.

## 준비 증거와 적용 순서

private `runtime/wazuh-live-readonly-2026-11-25/`:

- `preflight-01.private.json` SHA `a9cd8a399660472dd8ba9b85d30a8200d5628c8ca4a599bb96086f3cc03a8e71`.
- 독립 정적 검토한 `change-plan-01.private.json` SHA `b72dea6105ae46bba4f3f33a6b5dc98fab91689c3ee3dacf0ad3f4b9165cbed3`.
- 정규식 native 결과, 원래 app/JS/HTML/문서 preimage와 해시.
- 구현 묶음 최종 로컬214 passed·warning1. 최초32 failed/182 passed 기록과 fixture ID·Windows UTF-8 수정 이력을 보존한다. 검증 조건을 완화하지 않았다.

적용은 source에 명시한 한 실행 주체만 수행한다.

1. exact 이름 부재·기존 mapping hash·index UUID·기존7계정 authinfo를 다시 확인한다.
2. ignored private credential 파일을 새로 만들고 실제 owner/ACL을 확인한다. password/Authorization/body를 명령줄·출력·공개 receipt에 넣지 않는다.
3. intent를 먼저 기록하고 own_index users만1회 PATCH한다. 전체 다른 필드와 기존7계정의 user/backend roles/roles/tenants 동일성을 확인한다.
4. 정확한 새 role/user/mapping만 만든다. 기존 object가 나타나거나 UPDATED/409/불확실 응답이면 중단하며 overwrite/retry하지 않는다.
5. 새 계정의 실제 sole role/빈 backend roles를 확인한다. identity 확인만으로 최소권한/FLS PASS를 부여하지 않는다.
6. metadata 양성, full_log/packet/payload 비노출, DLS 외 source 부재, 다른 index/보안 관리/쓰기 거부를 실제 확인한다.

쓰기 거부 검사는 기존 원문 ID를 수정하지 않는다. 새 고유 synthetic denial ID의 create, 사전 부재를 확인한 ID의 delete 등으로 제한한다. 예상403 대신 생성/변경이 관측되면 FAIL로 보존하고 후속 작업을 중단한다. 실패 자료를 지워 PASS로 바꾸지 않는다.

## 화면의 인수 경계

읽기 조회가 성공했다는 사실은 원천 실측·패킷 가시성·센서 건강·EPS·SIEM/E2E 인수가 아니다. 새 current 문서는 독립 source commitment가 없으면 UNKNOWN으로 숨긴다. 완결된 제한 query의0만 그 범위의0으로 표시할 수 있으며 unknown/withheld가 있으면 위협 지표는null이다. 과거5경보/3사례를 현재로 이동하지 않는다.

현재 값은 응답 시각과 query end에 결속된 명시 expiry 이후 서버와 브라우저에서 STALE로 비우고, 실패 시 이전 성공 값을 대체하지 않는다. 현재 metadata 행을 역사 case/PCAP으로 연결하지 않는다. app은 trusted local launcher로만 reader를 주입하며 공개 설정 endpoint·admin fallback·자동 자격 로드는 없다.

## 중단과 복구

기존 object·index UUID·mapping·계정 역할이 달라지면 중단한다. 새 연동은 구성 주입 해제/전용 launcher 정지로 중단할 수 있다. 새 security object·intent·실패 receipt는 조사 전 삭제하지 않는다. own_index 역변경은 정확한 현 상태와 새 계정의 사용 중단·권한 영향을 검토한 뒤에만 수행한다. 신원/권한 시험 전에는 실제 UI 설정에 reader를 주입하지 않는다.

Status: **BLOCKED — 실제 적용·권한 검증 전의 검토서**. 실제 결과는 후속 실행 기록과 연결한다. 기존 VMware·고정 버전·Wazuh 수집 경로·원장9/5와 전체 SIEM/E2E/Release BLOCKED는 유지한다.
