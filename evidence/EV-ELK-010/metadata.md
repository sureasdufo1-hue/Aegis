# EV-ELK-010 — 선택 ES ID의 create 중복 경계

**DRAFT / 실행 전 BLOCKED.** 이번 시도에서는 guard source pin이 맞지 않아 ES 요청 전에 중단했다. 중복 거부·문서 불변의 실제 결과는 아직 없다.

Evidence ID: EV-ELK-010  
Requirement: 기존 한 문서 ID에 대한 create-only 중복 거부와 선택 metadata 불변 확인  
Design: 승인 ADR024의 명시 writer/reader 분리·동일 ID create-only 경계; 새 원문 저장 인수 아님  
Implementation Phase: operation01의 별도 한정 중복 관측 사전 점검  
Test: 유한 reader 선택·기한/guard source pin 확인; 실제 HTTP 호출0  
Scenario: 기존 문서 한 ID의 허용23필드 projection만 create 시도할 계획; 실행 전 중단  
Timestamp: 정확한 시도 시작·종료 UTC는 보호된 실행 영수증 참조  
Component: 기존 strict TLS helper·고정 loopback ES8.19.20·제한 reader·별도 writer  
Expected: reader GET→같은 ID create 1회 HTTP409/version_conflict_engine_exception→reader GET의 version/metadata 불변  
Actual: guard 파일과 launch 영수증의 source SHA 불일치, reader GET0·writer create0·자동 재시도0  
Result: **BLOCKED — 사전 pin 불일치; 중복 경계는 NOT VERIFIED**  
PCAP: 해당 없음; 패킷 시험 아님  
Rule: 기존 선택 Wazuh5715; 새 탐지 규칙 없음  
Incident: 원천 NOT_VERIFIED·accepted=false·UNRESOLVED 유지  
ATT&CK: NOT VERIFIED; 정상 자료의 중복 관측에 공격 기법을 부여하지 않음  
Git Commit: 이 문서를 포함한 전달 commit의 Git 이력 참조; 확정 SHA 추정 없음

대상은 EV006에 연결된 기존 문서 ID `3df274a403b600a2283ff1eee2bba606bd514a4b531d7151f1e4f0fbb99d573e`, 원 레코드 SHA `8bd3de91f1c03ba53afb626854ffe6c8ebaaf09468de37f3de247d17bd874872` 한 건뿐이다. writer 자격을 명시적으로 공급하고 admin fallback·shared console cache·role/자격 변경·삭제를 하지 않는 계획이었다.

사전 확인에서 실제 guard source SHA는 `48efc28fe777d30e48cd811d831c4e0799c58ab3b4dc2ec5454cb6dd43db3669`, launch 영수증의 selected SHA는 `2dfacd858bdde9e65e32a19986594c0b2d75f53f939dc427f764a6d0f1aa28ba`였다. 둘의 불일치를 확인하고 중단했다. 파일이 변한 원인·정당성을 이 관측만으로 추정하지 않는다.

보호된 `duplicate-create-boundary-01.private.json`은1,031B·SHA `0a38e0d493667c2d179cf56e6ac65a235856191c6b1f71cf83260cb9f3e9e4b6`다. 내부 결과의 FAIL은 `PREFLIGHT / GUARD_SOURCE_CHANGED`이며 ES create가 거부에 실패했다는 뜻이 아니다. 최초 기록을 덮어쓰거나 다른 pin으로 자동 재시도하지 않았다.

새 SSH·서비스·모델·업무 쓰기·ES HTTP·문서 삭제·권한/자격 변경은 모두0이다. 원문·계정·자격 값·native response 본문은 공개하지 않는다. Logstash의 동일 raw 재수집·실제 bulk409·PQ·전체 중복0·전체 목표 완료는 여전히 미검증이다. 정식10 PASS/4 BLOCKED와 기존 FAIL을 유지한다.

## 후속 정정과 별도02 — 선택 ID 중복 거부 PASS

**현재 한정 결과: PASS — 아래02 시도의 선택 existing ID create 거부와 전후 metadata projection 불변만.** 앞의 DRAFT/BLOCKED·HTTP0은 최초01의 당시 사실로 보존한다. 그 초안3,051B/SHA `4608a435e9bc41adbca9dc6a1575a64cc95a2087f29419991c21223c7223c533`를 변경 전에 보호된 create-only 사본으로 확보했다. 최초 FAIL 영수증도 수정하지 않았다.

root의 별도 정정 영수증은1,000B/SHA `62ed0351b0eff47dda285a25d8c530935816d06c88f2c105ff85295013d98eca`다. 실제 guard 파일은3,960B·CRLF88개·바이트 SHA `48efc28f…`, 기존 launch pin은 그 파일의 **LF 정규화 텍스트** SHA `2dfacd85…`였다. LF 정규화와 Python AST 일치, 파일 mtime이 PID14172 생성보다 앞섬, 정확한 프로세스 경로·현재 표본·실효 한계 불변을 확인했다. root는 source 파일을 변경하지 않았고 원 launch의 잘못된 hash 표기를 보존했다. 이것은 프로세스 메모리 attestation이 아니다.

이 정정 영수증의 정확한 SHA와 **실제 파일 바이트 pin**을 확인한 뒤, root의 별도 실행 지시로02를 한 번 수행했다. 원본 guard를 정규화해 덮어쓰거나 최초01을 자동 재실행하지 않았다. 기한·review expiry·guard PID/생성 시각/경로·최근 자원 표본·ES 총1GiB 한계를 전후 확인했다. reader 구성/CA와 기존 strict TLS helper source pin을 확인하고, reader와 별도 writer의 username/password를 각각 명시적으로 공급했다. 기본 관리자 자격으로 fallback하지 않았다.

| 실제02 관측 | 결과 |
|---|---|
| 실행 UTC | 2026-11-29T23:39:55.745136~23:39:55.815482 |
| 앞 reader GET | 정확 backing의 선택 ID / HTTP200·found=true·event.id·원 레코드 hash 일치 |
| writer create | `logs-wazuh.alert-default/_create/<같은 ID>` POST **1회**, HTTP**409** / `version_conflict_engine_exception` |
| 뒤 reader GET | 같은 backing/ID HTTP200, 앞 조회와 비교 |
| 전후 ES metadata | `_seq_no=5`, `_primary_term=3`, `_version=1` 모두 동일 |
| 전후 FLS projection | 허용23 leaf 중 실제18개, 객체 및 canonical SHA 동일 |
| canonical projection SHA | `709dbc843ac70c03b59effd9f5fee748cd0497205eb5f08f368f5e6846f8e005` |
| 호출·변경 범위 | HTTP3(GET2/POST1), 자동 재시도·삭제·권한/자격 변경·공유 콘솔 API·원장 쓰기·SSH·서비스·모델0 |

create body는 앞 reader가 반환한 **허용 metadata projection**뿐이었다. 전체 indexed source나 원 JSON/LF bytes의 완전한 replay가 아니다. 원문/full_log/payload·자격 값·오류 reason 본문을 저장하거나 공개하지 않았다. HTTP201 또는 다른 결과였으면 추가 조회·재시도·삭제 없이 중단하도록 했고 실제 결과는409였다.

별도 `duplicate-create-boundary-02.private.json`은3,991B/SHA `0b40e1f8c69f76997b8a02704367d840760bb065d7e92c6cb3dfbc8ebc017d07`다. source `NOT_VERIFIED` 선택과 원 사건/승인 상태는 변경하지 않았다. 이번 한정 PASS는 **Logstash가 같은 raw를 다시 읽는 경우, 실제 bulk409 처리, PQ/offset 보존, 다른 backing에서의 전역 고유성, 전체 중복0·E2E·8시간 운영 완료를 입증하지 않는다.**

## Phase Result

Phase: 선택 ES existing ID의 create-only 중복 거부 경계  
Status: **PASS** — 별도02의 위 단일 ID·projection 불변 범위

### Completed
- 초기01 HTTP0 차단과 guard 바이트 pin 정정을 별도 보존했다.
- 명시 writer create1회409와 reader 전후 version/선택 metadata 불변을 확인했다.

### Runtime Values
- 고정 ES8.19.20·기존 loopback TLS·별도 reader/writer·유한 operation01 기한 유지.
- source NOT_VERIFIED; 새 사건/판정·AI 검토·조치 승인 변화 없음.

### Tests
- 실제02 HTTP3(GET2/POST1), 자동 재시도0. 추가 시험 suite·SSH·서비스·모델 실행0.

### Evidence
- 최초01·정정 영수증·별도02·변경 전 문서 사본의 bytes/SHA와 선택 artifact manifest.

### Issues
- Logstash raw 재수집·bulk409·PQ/offset·전체 backing 중복/무손실은 NOT VERIFIED.

### Changes
- 신규 create 시도는 기존 ID409로 거부됐으며 선택 문서의 전후 metadata가 동일했다. 삭제·권한/자격·기존 원장/증거 변경 없음.

### Git
Branch: 기존 작업 브랜치 유지  
Commit: 이 근거를 포함한 전달 commit의 Git 이력 참조  
SHA: 작성 시점 확정값 추정 없음

### Gate
Gate: 공식 전체 게이트  
Result: **10 PASS / 4 BLOCKED 유지**, 전체 **IMPLEMENTATION IN PROGRESS**

### Next Phase
확인한 ES 단일 ID 경계와 미확인 Logstash 재수집/운영 범위를 구분해 기존 관제 완성 작업을 이어간다. 동일 POST를 반복하지 않는다.
