# 상관 후보에서 단일 관측 조사 접수 연결

Status: PASS — 변경 소프트웨어와 실제 정적 소스 제공 범위. 실제 새 수신 경보의 조사 접수는 NOT VERIFIED, 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

## 구현

‘함께 살펴볼 관측’에서 선택 구성원 한 건을 접수할 때 기존 등록 폼의 reason/next_action에 후보 ID·원천 시각 범위·UNKNOWN/SYNTHETIC 선언·구성원 참조를 준비한다. 다른 관측을 자동 접수하지 않고 같은 공격·침해·원천 실측 승인으로 해석하지 않는다. 작성자/사유를 검토해 기존 저장 버튼을 눌러야 journal에 기록된다.

새 subject type·서버 API·저장소·AI·자동 조치를 추가하지 않았다. UI 메모는 LOCAL_SELF_REPORTED 접수 사유이며 서버가 후보 전체를 인증·보존한 원천 자료가 아니다. 원 observation context/hash는 바꾸지 않고 기존 등록·보고서 흐름을 사용한다. 구성원 참조는 선택 관측을 포함한 최대8개와 전체/표시 수를 적어 next_action1000자 안에 둔다. 전체 원문이나 무제한 목록을 복사하지 않는다.

기존 업무가 있으면 메모를 넣거나 갱신하지 않는다. 미저장 업무/질문/비교·저장 중 상태에서는 접수를 시작하지 않는다. GET 대기 중 snapshot 개정·만료·오류·선택 변경·원천 불일치가 생기면 후보 메모를 입력하지 않는다. 기존 만료 후 저장 차단과 자료 출처·판정·승인 경계를 유지한다.

## 구현 묶음 후 확인

Node DOM/transport와 기존 FastAPI/임시 WorkStore를 연결한 시험에서 후보 선택→context GET→폼 준비→명시 POST 저장→보고서를 확인했다. 원 context 동일·관측 업무1건만 생성·원천 참조/로컬 메모 보존·조치/승인0을 확인했다. 잘못된 후보/구성원·미저장 질문·GET 중 만료·기존 업무의 비덮어쓰기와 기존 상관 UI 회귀를 포함해 최종29 PASS/0 FAIL/0 SKIP/기존 deprecation warning1이다. 최초28개와 합산하지 않는다.

누적 작업 트리의 무관한 console.js 변경은 stage하지 않았다. 변경 전 private 사본과의 소유3개 hunk만 HEAD index에 적용해 JS25줄 diff로 전달했다. 소유 함수가 작업 트리와 일치함을 확인했다. 최초 문자 비교는 줄끝 CRLF/LF 차이로 실패해 정규화 후 동일함을 확인했고 이 이력을 native summary에 보존했다. 별도 git archive HEAD에 index의console.js와 새 시험 파일만 넣어 같은29개를 다시 실행해 통과했다. 현재 host Python/Node 의존성을 사용했으며 빈 OS 설치 재현이 아니다. Node 구문 검사와 신규 Python 시험 Ruff도 통과했다.

실제8878의 static/console.js GET200/658033bytes가 현재 작업 트리 bytes와 같고 새 함수가 제공됨을 확인했다. 전체 현재 파일에는 이전 누적 변경도 있으므로 그 전체 SHA를 이번 커밋만의 소스라고 주장하지 않는다. 후보 양성 화면·실제 신규 경보 접수는 이번에 확인하지 않았다. 서비스 재시작·reader 권한/기간 변경·원문 재조회·새 트래픽·모델·운영 업무/후보 생성은0이다.

기존 VMware·모델·고정 버전·이전 FAIL·정식 게이트를 유지한다. 후속 실측에서는 유효한 실제 reader의 후보가 있을 때 이 단일 접수 흐름을 확인한다. 서로 다른 날짜의 관측을 같은 공격으로 합치거나 기존 성공을 같은-run E2E의 증거로 사용하지 않는다.

Evidence: [EV-INTEL-042](../../evidence/EV-INTEL-042/metadata.md). Git main / 기반5d847f4 / 추가 커밋 이력 참조.
