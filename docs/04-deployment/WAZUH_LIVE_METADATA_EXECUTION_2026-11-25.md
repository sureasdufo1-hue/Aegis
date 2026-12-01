# 현재 Wazuh metadata 읽기 연동 실행 기록

Date: 2026-11-25, Asia/Seoul. 기존 Wazuh의 metadata만 읽는 현재 조회를 실측 전용 콘솔에 연결했다. [변경 검토서](WAZUH_METADATA_READER_CHANGE_REVIEW_2026-11-25.md)의 대상·복구 경계와 [콘솔 설계](../03-design/EVIDENCE_CONSOLE_DESIGN_2026-11-25.md)를 따른다. 일반적인 진행 지시를 ADR 후보018의 A/B 선택으로 해석하지 않았으며 새 ES server·Trial·writer는 활성화하지 않았다.

## 적용과 실제 권한 확인

적용 전 원래 app/JS/HTML/README/실행계획의 현재 dirty 사본과 해시, 기존 mapping 전체, 실제 index UUID, 기존7개 계정의 authinfo를 ACL 제한 private runtime에 보존했다. 기존 자격 파일과 원문은 공개 evidence에 복사하지 않았다.

| 항목 | 실제 수행·관측 | 인수 범위 |
|---|---|---|
| 대상 | `wazuh-alerts-4.x-2026.11.24`, `wazuh-alerts-4.x-2026.11.25` | 관측한 concrete index2개만; 자동 날짜 확장 없음 |
| 새 계정 | `aegis_console_reader_20261125_01` | 실제 sole role `aegis_console_metadata_20261125_01`, backend roles 비어 있음 |
| FLS/DLS | 실제 scalar24필드, GET/Search, Sensor001/soc-sensor·Manager·JSON decoder·EVE 경로·alert의6개 조건 | 원문/packet/payload 제외; cluster/tenant 권한 없음 |
| 보안 변경 | own_index의 `/users` 단일 PATCH1회 + 새 role/user/mapping 각1회 | 총4요청; 다른 mapping 필드와 기존7개 계정의 roles/backend roles/tenants 동일 |
| own_index 상속 | 정확한 새 계정 하나만 wildcard 상속에서 제외 | 기존 계정과 다른 문자열의 접근을 보존; Java regex12개 경계 표본 확인 |
| 양성 metadata | 기존 실측 정찰 문서 직접 GET200 및 제한 역사 검색 | 현재 사건이나 원천 실측 인수로 승격하지 않음 |
| 원문 차단 | full_log·packet·payload·event.original·message 강제 projection GET200, `_source={}` | 실제 FLS 비노출 |
| source 차단 | 관리 조회로 존재를 확인한 다른 source 문서는 reader GET404 | 실제 DLS 적용 |
| 권한 거부 | cluster health·security roles·미허용 index 검색403 | 관리/다른 index 접근 차단 |
| 쓰기 거부 | 사전 부재인 고유 시험 ID create/delete 및 자기 이름 index create의3요청 모두403 | 기존 실제 문서 ID 미변경, 시험 ID 전후404, 예상 밖 데이터 쓰기0 |
| TLS | CA·hostname·고정 leaf 확인 뒤에만 서비스 계정 인증 | localhost9200, proxy/redirect/admin fallback 없음 |

구성 적용은18:52:24 KST, 실제 권한 검증은18:55:02–18:55:03 KST에 기록했다. 구성 적용 단계의 데이터 쓰기 요청은0이며 이후3개 거부 시험을 별도 집계한다. 전체 구성 적용과 실제 최소권한 검증의 PASS는 [EV-WAZUH-007](../../evidence/EV-WAZUH-007/metadata.md)에 한정한다.

## 현재 화면과 출처 경계

새 preview는 `http://127.0.0.1:8865/`에서 loopback으로만 제공하며, 기존8864 preview는 그대로 보존했다. 명시적인 private launcher가 새 서비스 계정만 주입한다. 일반 app 실행은 reader 미구성 상태이며 공개 구성 endpoint·자동 자격 로드·admin fallback은 없다. AI는 mock 설정이고 실제 모델 호출은 수행하지 않았다.

요청 시 최근15분/최대100건을 조회하고5초 이내 연속 요청은 같은 cache를 사용한다. 자동 polling은 없다. query end와 응답 관측에 결속한60초 유효시간이 지나면 서버와 브라우저가 현재 경보·집계를 비우고 STALE로 표시한다. cache 읽기나 범위 전환으로 기한을 갱신하지 않는다. 검토 기한은 **2026-11-26 09:00 KST(00:00 UTC)**이며 application 조회를 차단하는 기한이다. backend 계정/역할의 자동 폐기·비밀번호 만료를 뜻하지 않는다.

실제 API HTTP200과 브라우저에서 현재 읽기 조회 연결을 확인했다. 브라우저의18:44:46–18:59:46 KST 제한 조회는 완결된0건이었다. 이는 두 index와 명시 source 조건에 한정하며 전체 SIEM 무경보·정상·센서 가동 판정이 아니다. EPS·현재 센서 수·차단 수·현재 조사 서비스는 미확인으로 남긴다.

브라우저에서 기존 성공 조회가18:58:25 KST에 만료된 뒤 현재 집계가 `—`, 현재 경보가 빈 상태로 바뀐 것을 직접 확인했다. 새로고침 후18:59:46 KST의 새 조회와19:00:46 KST 유효기한을 표시했다. 보존 범위로 전환하면 선택 경보5건/사례3개가 표시되고 현재 범위로 돌아오면 그 수치를 가져오지 않았다. 화면과 접근성 트리는 실제 도구 응답으로 확인했으며 별도 screenshot 파일을 만들었다고 주장하지 않는다.

현재 launcher의 독립 source admissions는 빈 목록이다. metadata의 RUNTIME 문자열이나 합성 표식의 부재만으로 원천 실측을 인정하지 않는다. 독립적인 exact source commitment가 없는 문서는 UNKNOWN으로 표시에서 제외하며, 명시적 합성·offline replay도 현재 실측 경보로 승격하지 않는다. 따라서 **현재 실제 경보의 원천→PCAP→EVE→Wazuh→조사 인수는 BLOCKED**다. 현재 metadata 행을 과거 사례의 PCAP/조사로 연결하지 않는다.

## 시험과 실패 보존

구현 묶음 완료 후 최종 로컬 회귀는 **224 passed /0 failures/0 errors/0 skipped**, console7.07초·JUnit6.838초다. 서로 다른 측정 형식을 합산하지 않는다. 기존 Starlette/httpx deprecation warning1건을 보존했고 의존성이나 고정 버전을 바꾸지 않았다. JS 구문 검사도 exit0이다.

최초214개 실행의32 failed/182 passed/18 warnings를 보존했다. 엄격한 Manager ID 형식을 위반한 합성 fixture를 native 형식으로 교정하고 Windows Node 출력의 UTF-8 해독을 명시했다. 다음214개 통과 뒤 독립 검토에서 두 계약 차이를 발견해 수정했다. 비어 있지 않은 조회의 집계는 보수적으로null로 유지하고, 명시적 application 검토기간 만료 응답만 STALE의 expiry-null 예외로 받아 비운다. 정상 연결·변조된 만료 응답의 조건은 유지한다. 이 경계의10개 회귀를 추가했다.

수정 전용72개 첫 실행은 새 양성 fixture의 중복 Manager ID 때문에1 failed/71 passed였고 서로 다른 ID로 교정한 재실행은72 passed였다. 두 기록을 보존했다. 제품의 출처·권한·완결성 조건을 완화하지 않았다. 중간39개·23개·214개·72개 결과는 최종224개와 중복이므로 합산하지 않는다. 이 합성 회귀를 실제 backend/탐지 실측으로 표현하지 않는다. 실제 권한/API/브라우저 결과는 별도 evidence다.

최종 코드로 preview를 재시작하고19:05:12 KST 현재 연결·18:50:12–19:05:12 KST 제한0·19:06:12 KST 기한과 과거5/3 분리를 브라우저에서 다시 확인했다. 다음날 application 검토기한까지 실제 대기한 시험은 아니며 해당 만료 계약은 로컬 회귀 범위다.

이어 최종 코드에서도19:06:12 KST 기한 경과 후 현재 경보 비움·집계 `—`·조회 기록 보존을 관측했고, 수동 새로고침으로19:06:54 KST 새 조회/19:07:54 KST 기한의 연결 복귀를 확인했다. [최종 브라우저 보충 기록](../../evidence/EV-UI-002/browser-final.json)은 최초 선별 receipt와 별도로 보존했다.

## 복구·남은 작업

연동 중단은 전용 preview/reader 주입을 중단하는 방식으로 좁게 수행한다. 현재 reader가 활성화된 채 own_index를 단순 `*`로 원복하면 자기 이름 index 쓰기를 되살릴 수 있으므로, preimage를 무조건 덮어쓰지 않는다. 계정 사용 중단·현재 mapping/권한 영향 확인 후 별도 좁은 역변경을 검토한다. 새 보안 object·intent·실패 기록은 자동 삭제하지 않는다. 이 작업은 전체 Wazuh/VM 복구나 독립 물리DR 시험이 아니다.

다음 P0/P1은 현재 승인 source의 exact 원문 보존·시각·PCAP commitment 인수와 새 실제 문서의 조사 연결이다. 원 EVE→Manager UTF-8 FAIL을 유지하며 이것을 metadata 조회 성공으로 해소하지 않는다. ES 활성화가 필요한 별도 저장 작업은 후보018의 결정 전까지 보류한다. 새 AI/허니팟 확장은 필수 core 인수 이후다.

## Phase Result

Phase: 기존 Wazuh metadata reader와 현재 조회 화면의 한정 인수

Status: PASS — 실제 최소권한 읽기·제한 API·현재/과거/만료 표시 범위. IMPLEMENTATION IN PROGRESS.

### Completed

- 복구 사본·정확한 대상/신원 확인 후 보안4요청을 적용하고 기존7계정 불변을 확인했다.
- 실제 FLS/DLS·관리/쓰기403과 예상 밖 데이터 쓰기0을 확인했다.
- 새 현재 조회 API/화면과 유효시간·과거5경보/3사례 분리를 확인했다.

### Runtime Values

- 기존 Wazuh4.14.7 경로, concrete index2개, localhost9200 TLS, preview127.0.0.1:8865.
- VMware4VM/3zone·무L3 passive 센서와 승인 고정 버전의 변경0. 이번 단계에서 엔진 버전을 새로 측정했다는 주장은 하지 않는다.

### Tests

- 최종 로컬224개·JS 구문, 실제 metadata 권한/거부·API HTTP200, 실제 브라우저 범위/만료/새로고침.

### Evidence

- [EV-WAZUH-007](../../evidence/EV-WAZUH-007/metadata.md), [EV-UI-002](../../evidence/EV-UI-002/metadata.md), private 원본과 공개 선별 receipt·소스 해시.

### Issues

- 현재 원천 실측 경보·원문 UTF-8·새 문서 조사/GUI·전체 SIEM/E2E/Release는 BLOCKED.
- 새 날짜 index와 검토 기한 이후는 재검토 필요. ES/Trial 미기동, 후보018 미승인.

### Changes

- reader profile/TLS adapter·명시 구성 주입·현재 조회 receipt/만료 UI·회귀·문서. 탐지 룰·수집 경로·VM·망·원장 변경 없음.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: metadata reader / console current-query 한정 확인  
Result: PASS. 정식 원장9개 최소조건 PASS/5개 BLOCKED는 그대로이며 전체 SIEM/E2E/Release는 BLOCKED.

### Next Phase

현재 source 원문·시각·PCAP과 exact 문서 commitment를 인수하고, 해당 문서만 조사 흐름에 연결한다. 실패/선행 gate를 생략하거나 새 수집을 추정하지 않는다.
