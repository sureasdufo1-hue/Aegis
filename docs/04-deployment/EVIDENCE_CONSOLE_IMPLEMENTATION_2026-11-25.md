# 실측 전용 관제 콘솔 구현 기록

Date: 2026-11-25, Asia/Seoul. 사용자 요청에 따라 관제 화면을 새로 만들고, 구현 묶음이 완성된 뒤 로컬 시험과 실제 브라우저 확인을 수행했다. [설계](../03-design/EVIDENCE_CONSOLE_DESIGN_2026-11-25.md)와 [EV-UI-001](../../evidence/EV-UI-001/metadata.md)이 적용 범위다.

## 변경 결과

기존 FastAPI에서 새 `console.html`과 vanilla CSS/JS를 제공한다. 메뉴는 운영 현황, 경보·사건, 조사 작업대, 실증 기록이다. 합성 경보·시연 차트·고정 CTI·지도·가상 AI 점수는 새 화면에 연결하지 않는다. 기존 정적 자료와 evidence는 삭제하지 않고 보존했으며, 새 `/static`에서는 콘솔의 CSS/JS 두 파일만 제공한다. 이전 `/threat-matrix`는 HTTP410을 반환한다. 기존 backend API의 존재는 새 화면의 운영 인수를 의미하지 않는다.

기본 관측 범위인 **현재 수집**은 collector 미연결 상태다. 지표는 `null`과 미확인 이유를 표시한다. 사용자가 **실측 기록 보기 / 보존된 실측**을 선택하면 검토된 역사 자료의 경보5건·사례3개를 표시한다. 이 숫자는 해당 기간 전체 경보의 총량이나 현재 경보 수가 아니다. 현재 범위로 돌아오면 과거 사건 선택을 해제한다.

사건에서 규칙 SID/rev, 원천 시각, EVE digest, Manager/검색 문서 ID, 원본 PCAP과 SHA-256, 기존 조사·판정 사유를 추적한다. SQL의 EVE→Manager 원문 UTF-8 동일성 **FAIL**과 진단 사건의 오탐 분류를 보존한다. 과거 BENIGN 판정을 현재 서비스 상태나 새로운 AI 판정으로 해석하지 않는다.

## 소스와 안전 경계

| 파일 | 역할 |
|---|---|
| `dashboard/console_data.py` | 검토된 manifest pin·길이·SHA 및 사건 연결 확인, 공개 필드 선별 |
| `dashboard/app.py` | 새 root와 read-only console API, 정적 파일 allowlist, CSP·캐시·PCAP 응답 경계 |
| `dashboard/templates/console.html` | 네 메뉴의 화면 구조와 상태 영역 |
| `dashboard/static/console.css` | 밝은 중립색·청색 강조, 표·조사 작업대의 시각 체계 |
| `dashboard/static/console.js` | 범위·사건 선택과 API 상태, 안전한 DOM 렌더링 |
| `tests/test_console_data.py`, `test_console_api.py`, `test_console_shell.py` | 출처·무결성·실패 거부·응답 및 화면 계약 회귀 |

새 UI는 `/api/console/overview`, `/api/console/cases/{case_id}`, `/api/console/assets/{asset_id}`만 사용한다. raw EVE·Manager full_log·payload·로컬 source 경로를 기본 JSON에서 제외한다. PCAP은 승인8개만 stable-FD 읽기·해시 확인한 동일 bytes로 반환하며, 이후 경로를 다시 열지 않는다. 모르는 ID는404, 증거 검증 실패는503으로 처리하고 예시 데이터로 대체하지 않는다. 같은 origin의 외부 CSS/JS와 제한된 CSP를 사용한다. 완전한 서버 인증·RBAC·DLP 인수는 이번 범위가 아니다.

VMware 네 역할·세 zone·무L3 passive sensor, Suricata8.0.6·Snort3.12.2.0·libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2는 변경하지 않았다. 이 작업에서 VM·IDS·Wazuh runtime을 조작하거나 새 패킷을 송출하지 않았다.

## 구현 후 확인

소스 묶음을 고정한 뒤 한 차례 실행한 pytest 결과는 **55 passed, 1 warning in 12.14s**다. 실패·오류·생략은0이며 기존 Starlette TestClient의 httpx deprecation 경고1건이다. 의존성 설치·버전 변경은 없다.

```powershell
$env:LLM_PROVIDER = 'mock'
.venv/Scripts/python.exe -m pytest tests/test_console_data.py tests/test_console_api.py tests/test_console_shell.py tests/test_dashboard_api.py::test_dashboard_index_html -q --basetemp runtime/console-redesign-2026-11-25/pytest-temp-01 --junitxml=runtime/console-redesign-2026-11-25/pytest-01.xml
node --check dashboard/static/console.js
```

JavaScript 구문 검사는 exit0이다. PCAP8개 응답과 SHA header는 로컬 API 시험으로 확인했다. 실제 브라우저에서는 현재 미확인 상태, 보존된 경보5건·사례3개, SQL/진단 조사와 기존 FAIL, 현재 범위 복귀 시 과거 선택 해제를 확인했다. 브라우저 console error/warning은0이었다. label locator가 한 번 일치하지 않아 실제 관측한 select ID로 재시도한 이력을 보존한다. 스크린샷은 도구 응답으로 확인했으며 파일 사본은 만들지 않았다. 모바일·전체 접근성·실제 Wazuh Dashboard의 새 문서 화면은 미인수다.

| 원본 | SHA-256 |
|---|---|
| `runtime/console-redesign-2026-11-25/pytest-01.xml` | `e875bb45ae2342ce7c32a0b05336f23cf16283688d51c616e735e9e57b20fe14` |
| `runtime/console-redesign-2026-11-25/pytest-01.log` | `f35f32581d63c3a96a4929ef3d72eba12399a1d4e173bda99d53af127f18cbc2` |

시험 소스별 해시는 [verification.json](../../evidence/EV-UI-001/verification.json)에 기록했다. 원본 로그는 private runtime에 보존한다. 전체 저장소 회귀나 최종 secret review를 실행했다고 주장하지 않는다.

## 미리보기와 복구

검토용 주소는 [http://127.0.0.1:8864/](http://127.0.0.1:8864/)다. loopback에만 바인딩한 소유 foreground preview이며 자동 시작은 없다. `LLM_PROVIDER=mock`, lifespan 비활성으로 실제 모델 요청·startup 작업을 실행하지 않는다. 이는 임시 로컬 검토 화면이며 운영 배포가 아니다. 관측한 PID22876/exec session94376과 launcher는 private `runtime/console-redesign-2026-11-25/preview-process-01.json`에 기록했다. 종료할 때는 해당 session을 중단하거나 정확한 PID/launcher identity를 재확인한다.

변경 전 기존 app·README·계획·root 시험의 사본과 해시는 `runtime/console-redesign-2026-11-25/preimages-01/`에 보존했다. 원복이 필요하면 이후 변경 여부를 대조하고 이번 root/static/API 변경만 되돌린다. 오래된 전체 preimage로 새 작업을 무조건 덮어쓰지 않는다. 기존 index.html·정적 자료·원본 evidence는 그대로다.

자동 승인 검토가 detached `Start-Process` 실행과 큰 metadata 작성용 shell 명령을 실행 전에 거절했다. 상세 이유는 `blocked by policy` 외에 제공되지 않았다. 각각 소유 foreground 실행과 검토 가능한 `apply_patch` metadata 작성으로 완료했다. 거절된 명령이 실행됐다고 기록하지 않는다.

## Phase Result

Phase: 실측 전용 콘솔 구현과 로컬 인수; 전체 Phase20 인수 아님  
Status: **PASS — LOCAL READ-ONLY CONSOLE SCOPE ONLY**

### Completed

- 새 네 메뉴 화면과 실측 전용 read-only API, 과거/현재 구분을 구현했다.
- 합성 UI 연결을 제거하고 기존 증거와 실패 이력을 보존했다.

### Runtime Values

- 검토용 origin: `http://127.0.0.1:8864/`, loopback only.
- 선택한 역사 자료: 경보5건·사례3개·PCAP8개. 현재 collector와 서비스 건강 상태: **NOT VERIFIED**.

### Tests

- 전용 데이터/API/shell 및 root 문서 회귀55개 PASS; JS 구문 exit0.
- 실제 desktop browser에서 범위 전환·조사·실패 표시 확인. 전체 runtime 인수로 확대하지 않는다.

### Evidence

- [EV-UI-001](../../evidence/EV-UI-001/metadata.md), [결과·소스 해시](../../evidence/EV-UI-001/verification.json).
- 역사 원본: EV-ANALYSIS-003, EV-E2E-005, EV-PCAP-003.

### Issues

- live collector, 전체 schema/권한/저장 매핑, 원문 UTF-8 보존과 실제 저장·재조회 인수는 남아 있다.
- 모바일·전체 접근성·운영 배포·전체 SIEM/E2E/Release는 이 시험의 범위가 아니다.

### Changes

- 새 콘솔 소스·시험·설계/구현/evidence 문서, root 제공 경로와 제한된 정적 공개 경계를 변경했다.
- 승인 아키텍처·고정 버전·정식 gate 원장은 유지했다.

### Git

Branch: `main`  
Commit: 새 commit 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 이번 로컬 UI 범위만 PASS. 정식 원장9개 최소조건 PASS/5개 BLOCKED는 그대로다.  
Result: 전체 SIEM/E2E/Release **BLOCKED**; 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25` 유지.

### Next Phase

현재 UI를 기준으로 남은 schema·최소권한·저장 매핑 구현을 정합화한 뒤 실제 수집 영수증과 원문 저장/재조회 연결을 인수한다. 그 뒤에만 현재 경보·수집 지표를 활성화한다. Wazuh 새 문서의 실제 화면 확인과 나머지 조사·튜닝·E2E는 별도 순서로 유지한다.
