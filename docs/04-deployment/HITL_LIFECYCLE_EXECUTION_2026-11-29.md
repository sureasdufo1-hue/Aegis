# 로컬 승인 티켓의 수명·저장·모의 실행 경계 수정

2026-11-29 KST. 승인 구현계획 §76/79와 TC-HITL-005의 **900초**를 기존 승인 코드에 반영했다. 이는 기존 DRY_RUN·로컬 티켓 미리보기의 수정이며 JWT 승인·Redis Nonce·실제 방화벽 집행·외부 티켓 발급을 활성화하지 않는다. 근거는 [EV-AI-007](../../evidence/EV-AI-007/metadata.md)이다.

## 원인과 변경

변경 전 합성 로컬 재현은 FAIL이다. 기본 수명은3600초였고, 이미 APPROVED인 만료 티켓이 성공을 반환했다. 이중 승인 경로는 전달한 executor를 호출하지 않은 채 EXECUTED·“Zero-trust verified”를 출력했다. 원 재현 영수증과 이전 FAIL은 보존했다.

- 신규 티켓은 UUIDv4·최대900초다. `created_at <= now < expires_at`을 적용하고 정확한 만료 시각부터 거부한다. 승인 후에도 만료를 검사하며 누락·naive·미래·변조된 수명은 실행 권한이 아니다. 방화벽 격리 제안의60분과 승인 티켓15분은 별개다.
- 조회 모델은 분리된 사본이다. 기존60분·잘못된 기간의 기록은 새 승인 권한으로 갱신하지 않는다. 읽기에서 원 bytes를 보존하고, 다른 새 요청을 저장할 때도 변경하지 않은 과거 JSON 행의 원 값을 보존한다.
- 단일·이중 승인 모두 저장된 현재 상태와 고정 입력을 확인한다. OS 협조 잠금·정확한 preimage·생성 전용 임시 파일·fsync·atomic replace·readback을 사용한다. 실패나 불확실한 기록을 성공으로 반환하거나 임의 복구하지 않는다.
- 실행은 유효한 검토 시각·정책 ALLOWED·동일 사건/대상·기존 보호자산 검사·일치하는 DRY_RUN/TICKET_ONLY 모드만 받는다. LIVE/MOCK 집행은 거부한다. 소비는 저장소 상태와 프로세스 내 중복 방지로 처리하며 두 경로 모두 실제 저장 콜백·종결 상태를 확인한 뒤 성공을 반환한다.
- 이중 승인도 제공한 실제 DRY_RUN executor를 호출한다. 결과는 SIMULATED_ONLY 또는 LOCAL TICKET PREVIEW이며 실제 사람 신원·Zero Trust·방화벽 변경·외부 티켓 발급을 주장하지 않는다. 리뷰어 라벨과 SHA checksum은 인증된 사람의 암호 서명이 아니다.
- 기록 실패는 해당 승인 기능을 불가용으로 둔다. 승인 조회는 고정503이며, AI 상태 조회는 모델 설정을 계속 보여주고 승인 통계만 null/UNAVAILABLE로 분리한다. 누락된 통계를0으로 채우지 않는다. 기존 HTTP 승인·실행·provider 전환 쓰기는403으로 차단한다.

저장 콜백의 성공을 로컬 모의 결과의 commit 지점으로 삼는다. 이후 응답 시각을 실제 집행 시각으로 만들지 않는다. post-replace 확인 실패는 저장 효과가 불확실할 수 있어 성공 반환 없이 기능을 닫으며, 과거 bytes로 맹목적으로 덮어쓰지 않는다. 이 경계가 분산 exactly-once나 서명된 Nonce를 대신하지 않는다.

## 확인과 보존

최종 고유 승인 영향 시험은 **121 PASS**다. 899/900초·승인 후 만료·시간 변조·모드/정책/보호자산·스레드/프로세스 중복·재시작·저장 실패·거짓 executor 성공·과거 행 보존·선택 기능 실패와 기존 HTTP 차단을 확인했다. 입력·리뷰어는 합성이고 실제 모델·호스트 집행은0이다. Windows의 실제 파일 잠금 경로를 사용했지만 실제 사람 승인 시험은 아니다.

중간 영향 시험의 **26 FAIL/13 PASS** XML도 보존했다. 새 승인 불가용 처리가 AI health 전체를 가리던 회귀를 분리했고, 이미 폐기된 provider 선택 HTTP의 옛 성공 기대를403·provider/캐시4종 보존·활성화0으로 정합화했다. 새 보안 경계를 해제해 시험을 통과시키지 않았다. Starlette TestClient deprecation 경고를 보존했고 패키지를 올리지 않았다.

표준8878의 같은 private 구성·모델 비활성 경로로 반영했다. 첫 SIGINT 후 실행 핸들은 종료1이었으나 소유 자식이 남아, 정지 확인 실패 뒤 조기 기동이 WinError10048로 중단됐다. 이 실패를 보존했다. 이후 PID·기동 시각·명령행을 확인한 소유 프로세스만 종료하고 빈 포트를 확인한 뒤 기동했다. 후행 영수증의 실제 PID·시각·요청/해시를 따른다. VM·Wazuh·네트워크·Gateway8080/미승인8880은 변경하지 않았다.

구성 SHA `b9efe261d3194b978c98980539b9e878b00f6a4153e5fbf8b5f20eea8c77e41b`, 업무 journal131172B/SHA `9b44c19f0ab2c0c938082c878501b39de8f08a43d1a90bfa811de2fedab2e406`, 실제 기존 승인 JSON2개와 공식 gate 원장을 보존했다. 지식30일·reader `.28/.29`/종료시각·이전 FAIL·AI 검토·원천/침해 판정·조치 승인은 유지한다.

## Phase Result

Phase: 기존 로컬 승인 수명·지속성·모의 결과의 정확성 수정  
Status: PASS — 구현·합성 영향 시험·표준 콘솔의 제한된 적용 확인 범위.

### Completed
- 900초·종료 상태 재사용 거부·기록 실패 거부·실제 모의 실행기 연결·원 JSON 값 보존·승인 오류 격리.

### Runtime Values
- 표준127.0.0.1:8878·동일 구성·모델 NOT_REQUESTED. 실제 PID/시각은 EV-AI-007의 후행 기동 영수증 참조.

### Tests
- 최신 고유121 PASS, 영향 Ruff 통과. 중간26 FAIL/13 PASS·기동 충돌·deprecation 경고 보존.

### Evidence
- EV-AI-007·보호된 `runtime/hitl-lifecycle-2026-11-29/`의 사본·XML·기동·원본 불변 영수증.

### Issues
- 인증된 JWT 사람 승인·분산 Nonce/Redis·WORM/SIEM·실제 운영 집행·TC-HITL 전체는 미인수다.

### Changes
- 기존 승인 컴포넌트와 실패 표시만 변경. VMware·모델·고정 버전·실제 조치 변경0.

### Git
Branch: main. Commit / SHA: 이 문서를 포함한 실제 전달 commit 이력 참조.

### Gate
Gate: 공식 원장10 PASS/4 BLOCKED 유지. Result: 전체 ANALYSIS/TUNE/E2E/PORTFOLIO·Release는 BLOCKED.

### Next Phase
독립된 관제/인텔리전스 기능을 계속 완성한다. 이 로컬 모의를 실제 승인·조치 인수로 승격하지 않는다.
