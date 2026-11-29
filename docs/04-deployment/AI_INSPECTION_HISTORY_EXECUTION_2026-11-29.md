# AI 차단 이력의 로컬 보존과 표준 콘솔 반영

2026-11-29 KST. [ADR-020](../02-architecture/ADR-020-AI-INSPECTION-POLICY.md)의 기존 입력/출력 검사 경로를 유지하며, 재시작 때 사라지던 차단 주석을 선택 private 이력으로 연결했다. VMware·모델·제품 pin·원 FAIL·원천/판정/AI 검토/운영 승인 경계는 유지한다. [설계](../03-design/AI_INSPECTION_HISTORY_2026-11-29.md)·[EV-INTEL-037](../../evidence/EV-INTEL-037/metadata.md)을 따른다.

## 구현과 운영 반영

사건·자산·관측 AI 서비스에서 기존 안전 주석14필드만 기존7필드 AuditLogRecord 형식으로 보존한다. 정확한 대상 종류·ID와 관측 업무 UUID에 결속하며 최근10건을 제공한다. 입력 fingerprint를 확보하지 못한 거부는 null 그대로이고, 출력 거부의 실제 dispatch/응답/완료 미확인 상태를 유지한다. 옛 초안의 해시나 ACCEPT로 대체하지 않는다.

이력은 과거 요청의 로컬 기록이며 현재 초안 검사와 분리한다. 저장 경로가 명시됐는데 읽기/쓰기·한도·chain이 실패하면 새 생성만 막고, 기존 관제·업무·보고서는 유지한다. 403에는 작은 보존 상태만 추가하며 보존 불가를 숨기지 않는다. 원문·비밀 값·token map·민감 예외·과거 일반 감사 seed는 저장/이관하지 않는다. 저장 상한·OS 잠금·단회 append·file fsync·재조회는 로컬 일관성 범위이며 관리자 변조 저항·WORM/SIEM·전원 장애 내구성 인수가 아니다.

기존 설정을 private 사본으로 보존하고 `inspection_audit_log` 한 항목만 추가했다. 부모 디렉터리는 실제 현재 사용자·SYSTEM·Administrators의 보호 ACL로 한정했다. 모델 없는 소유 콘솔 PID19708의 생성 시각·명령·listener를 대조해 종료하고 같은 표준 실행기/기존 자료로 PID24468을 시작했다. 시작은 `2026-11-29T07:54:04.300614Z`, listener는127.0.0.1:8878이다. bootstrap의 이력 CONFIGURED는 구성 상태이며 차단 처리 실측 성공이 아니다. 모델은 NOT_REQUESTED/started=false, 11434 listener는0이다.

07:54:41Z의 후속 실제 HTTP 확인에서 bootstrap·자산 두 출처 범위의 보고서·기존 auth 브리핑/업무·새 정찰/웹 보고서가 모두200이었다. 새 이력 envelope만 제외한 auth 응답 전체, 업무 응답 전체와 보호11파일은 이전 bytes와 같았다. 자산 all 보고서82539B/SHA `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`, 정찰13995B/SHA `5a948b3b8f3b52adc941b81b5a4a641fb31859d5fc96c8763e5d00103bc1d29e`, 웹8494B/SHA `eae792aefc4cb2013e50c2e8104052567eeb963bfffabd9abb8cdf1fb96b124e`의 Markdown도 그대로였다. 업무는28개 revision/10개 업무다.

운영 이력은 AVAILABLE/빈 배열이며 파일과 lock은 생성0이다. 실제 모델/새 차단 요청을 보내지 않았으므로 운영 차단 양성·새 native 출력 검증을 주장하지 않는다. 독립 합성 시험에서 실제 preflight/출력 검사·별도 프로세스 재조회·OS 잠금 해제·서비스/API/화면/보고서 경로를 확인했다. 합성 이력을 운영 사건에 적재하지 않았다.

실제 브라우저에서 기존 auth의 로컬 채택·원천 NOT_VERIFIED·생성 비활성, 빈 이력의 ‘안전 판정 아님’을 확인했다. 첫 화면에서 정적 설명이 로딩용 flex/spinner 스타일을 물려받아 문장이 좁은 열로 찌그러지는 오류를 발견했다. 검사/마스킹/이력에 별도 block 문단 스타일을 적용하고 재열어 확인했다. 수정 전후 화면은 보존하고 수정 후만 공개한다. 콘솔 오류는 관측 시0이었다.

## 지식 기간 응답

사용자의 ‘등록 시점부터30일’ 결정은 이미 등록된 단일 auth publication에 반영돼 있다. 시작 `2026-11-29T02:39:33.839903+00:00`, 종료 `2026-12-29T02:39:33.839903+00:00`이며 자동 연장하지 않는다. 문서4071B/SHA `c191e069a198acc491811bebc5e653317eb441e673a33c1c79de6eb0017c6864`, publication1992B/SHA `f85090cd812ef8946ffb51b0c7a82d35cfdccbd0b3e8d43fe8f0a1b8896e2311`를 유지했다. 현재 auth 업무의 선택 revision2/publication_id=null도 유지했다. 등록 유효·업무별 명시 선택·LOCAL_SELF_REPORTED 문안 검토·원천/조치 승인은 서로 다른 상태다.

## 확인 결과와 한계

- 서로 다른 영향 시험296 passed/1 skipped: 저장소24/1skip, 보안·화면105, 기존 기능131, 신규 서비스/API/bootstrap35, 마스킹 화면1이다. 후속 서비스13·화면47 재확인은 중복이며 합산하지 않았다.
- skip은 현재 Windows 사용자의 symlink 생성 불가다. 이 환경에서 실제 symlink 거부 시험을 통과했다고 표시하지 않는다. 기존 hardlink·경로 교체·OS 잠금·별도 프로세스 시험은 실행됐다.
- 최초 신규 통합 시험32 passed/3 FAIL을 보존했다. 두 관측 생성 fixture가 정상 정책 준비의 원천 loader를 금지한 오류와 bootstrap 예상 capability 누락을 수정했다. 이력만 읽는 시험의 원천 호출 금지 검사는 유지한다.
- 변경/신규 Python lint·JS 구문·CRLF를 고려한 diff 검사를 수행했다. app.py는 기존 lint 지적과 분리해 검토한다. 테스트와 실제 운영 확인 범위는 혼합하지 않는다.
- 신규 모델/SSH/트래픽/VM·IDS·SIEM 재시작은0이다. 루프백 host 콘솔 재기동만 수행했다. [동일 회차 상관 조사](CURRENT_CORRELATION_POSITIVE_EXECUTION_2026-11-29.md)의 Victim paired 캡처 FAIL은 그대로다.

## Phase Result

Phase: AI 차단 이력의 선택 로컬 보존·기존 화면/보고서 연결  
Status: PASS — 실행된 합성 구성요소와 실제 모델 없는 표준 기동·보존 읽기 범위만.

### Completed

- 프로세스 재시작 후 읽는 제한된 차단 이력·대상 결속·보존 불가 고지·생성 중단과 Core 유지 경로를 구현했다.
- 기존 초안/검토/업무·보고서를 유지하고 정적 설명의 실제 배치 오류를 수정했다.

### Runtime Values

- 127.0.0.1:8878/PID24468, 모델 NOT_REQUESTED, started=false. Reader의 기존 .28/.29·11월30일00Z 검토 종료 유지.
- 운영 이력은0건/미생성, auth 지식은30일 유효·현재 선택 해제다.

### Tests

- 위296 passed/1 skipped와 원3 FAIL·중복 재확인 XML/해시를 구분 보존했다.

### Evidence

- EV-INTEL-037의 선택 요약·artifact manifest·수정 후 실제 화면. 원 private 영수증/합성 XML은 비공개로 보존한다.

### Issues

- 운영 차단 양성·native 모델 재생성·WORM/SIEM·전체 E2E 인수는 NOT VERIFIED다.
- Victim paired 캡처 FAIL·미승인 ADR021/022·기존 모델 성능 FAIL을 해결로 표시하지 않는다.

### Changes

- opt-in host 설정·세 AI 서비스·기존 API/보고서·화면의 이력 표시만 변경했다. 망·모델·제품 버전·원 판정·승인 정책은 유지한다.

### Git

Branch: main — 기존 단순 전략 유지.  
Commit / SHA: 이 문서를 포함한 전달 commit의 Git 이력 참조; private 설정/이력/사본은 stage하지 않는다.

### Gate

Gate: 정식 원장10 PASS/4 BLOCKED 유지.  
Result: BLOCKED — 전체 ANALYSIS/TUNE/E2E/PORTFOLIO 조건은 남아 있다. 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`.

### Next Phase

기존 조사·인텔리전스 흐름을 진행하며 Victim 캡처 종료/입력 버퍼 근거를 좁혀 확인한다. 미승인 수락 기준·GPU 안은 적용하지 않고, 동일 CPU 실패를 반복하거나 새 검증 인프라를 추가하지 않는다.
