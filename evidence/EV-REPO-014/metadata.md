# EV-REPO-014 — 보존된 실제 PCAP의 in-process ASGI 요청·다운로드 검증

Evidence ID: EV-REPO-014
Requirement: AGENTS17·18·24·28; PCAP query 입력 거부·출처·원본 bytes와 HTTP route 결과의 객관적 검증.
Design: 승인 VMware/passive IDS/고정 버전 유지. 기존 PCAP API 계약; time-window 기능 추가 없음.
Implementation Phase: EV-REPO-013 입력 수정 후 로컬 actual ASGI/HTTP route 인수 범위.
Test: Root가 source-pinned R04 runner를1회 실행, exit0; 단일 TestClient의 원본6download/23carve/14derived download/boundary9/alias download1.
Scenario: 실제 보존된 EV-PCAP-0046원본2990B/32record의 오프라인 API 처리. Lab packet capture·송출·재생 없음.
Timestamp: Root process 2026-11-24T20:19:21.346499+00:00–2026-11-24T20:19:22.671795+00:00; actual API 2026-11-24T20:19:21.593046+00:00–2026-11-24T20:19:22.574012+00:00; 발행 2026-11-24T20:25:56.243542+00:00. 원래 capture 시각은 각 PCAP·기존 증거 참조.
Component: Windows Python3.13.14, actual app SHAda1fe56e…/engine93aa68d9…, forced Mock, model/health 호출 trap.
Expected: 같은23query와 원본 header/record/timestamp/출처 유지; unsupported/time/strict 입력422, alias conflict400, aliases 명시 유지.
Actual: 6원본 download,23query 중14exact derived/9no-match, boundary9 모두 기대와 일치; model0; source2/원본6postSHA동일. 단일 self-pipe peer 검증·종료 후 owned handle closedtrue.
Result: **PASS — actual in-process PCAP ASGI 요청·다운로드만.** 전체 Dashboard/UI/TLS/auth/liveSIEM/모델/VM/IDS/전체 release 인수 아님.
PCAP: [기존 실제6원본](../EV-PCAP-004/metadata.md), exact SHA/원래 capture provenance 유지; 이 폴더에 중복 PCAP 복사 없음.
Rule / Incident / ATT&CK: 해당 없음. 새 탐지·침해·기법 판정 없음.
Git Commit: 없음; 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/commit/push0.

## Phase Result

Phase: Actual local PCAP ASGI/HTTP request and download validation

Status: PASS

### Completed / Runtime Values / Tests

[정확 actual result](actual-http-result.json)는 Root가 실행한 실제 TestClient 요청23개·boundary9·원본 download6과 반환값 비교를 보존한다. 14 derived의 bytes는 원본 global header + 선택된 원래 record header/packet bytes로 이루어지며 timestamp bytes도 바꾸지 않았다.9 no-match는 무관한 전체파일 fallback이 없다. 출처 RUNTIME은 **과거 실측 capture 원본**에서 유지된 값이고, 이번에는 해당 원본을 오프라인 API로 처리했다. 이번 API 실행 시각을 capture 시각으로 바꾸지 않았다.

[선택 byte 재대조](download-byte-proof-selected.json)는 같은 기존 EV01323case와 원본6개를 stdlib로 나누어 reported actual download SHA와 exact header/record 조합을 독립 재확인한 공개 projection이다. 원본32record를 수정하지 않았다. 시간창 carve 기능은 구현·인수하지 않았으며 미지원 start_time/end_time는422다. 별칭 port/proto는 양성1·음성1에서 유지된다.422다섯·400둘은 실제 원본 읽기0이며 bool/float coercion·unknown 입력을 묵살하지 않는다.

요청53회는6original +23carve +14derived +9boundary +1alias download라는 **검토된 runner 분기에서 계산한 값**이다. 별도 서버 access-log counter나 외부 HTTP서버 측정으로 부르지 않는다. TestClient는 ASGI in-process 호출이며 실제 browser/TLS/auth/서비스배포 검증과 구분한다. 하나의 Client/portal을 사용하고 강제Mock·model trap에서 실제 model_calls0이었다.

### Evidence / Changes

[Root 실행 원문](exact-root-execution.json), [stdout](root-stdout.txt), [stderr](root-stderr.txt)와 [Root 읽기 재대조](exact-root-readback-review.json)는 exact source SHA와 bytes를 보존한다. stderr345B의 Starlette/httpx deprecation warning은 그대로 남겼다. 이를 숨기거나 dependency를 설치·업그레이드하지 않았다.

원래 R03은 accepted-new event가 관측되지 않아 RETURNED_PAIR_IDENTITY_DIFFERS/HTTP0/BLOCKED였고 [선택 실패 기록](historical-R03-blocked-selected.json)에 그대로 남긴다. [EV013](../EV-REPO-013/metadata.md)의 이전 ASGI BLOCKED와 모델/handler 직접검증 기록도 수정하지 않았다. R04의 source-pinned accept wrapper는 exact codeobject/callframe/동일 fresh listener·반환객체·FD와 양 peer tuple만 검증하여 소유 등록한다. 일반 localhost/server/기존 포트·외부 연결 허용으로 넓히지 않았다.

이번 actual result의1pair는127.0.0.1의 observed ephemeral54108↔54109로 인증했다. 기록6개 중4개는 Python socket audit(new/bind/new/connect),2개는 명시적인 selfpipe accept-return/pair-return **wrapper 관측**이다. Accepted socket의 별도 __new__ event는 실제 관측되지 않았으며 이유를 C 구현의 확정 사실로 쓰지 않았다. DENY0, 한정 owned 소켓이 Client 종료 후 closedtrue였다. Python sys.audit는 OS/ctypes/native syscall sandbox가 아니고 모든 임의 코드를 안전하게 격리한다는 증명이 아니다.

R04 pure fake56검사는 SYNTHETIC 준비 증거이고 이번 실제 HTTP PASS의 대체 근거가 아니다. Actual route 실행 결과는 별도 원문이다. [Source index](source-index.json)는 exact 출력, guard/runner source, 실제 보존 capture, 합성 protocol fixture와 선택 JSON projection을 구분한다. 이 발행은 로컬 읽기·byte 대조만 수행했으며 추가 hook/socket/앱/HTTP/native/모델/VM 실행0이다. 기존 제품 소스·원본PCAP·EV013·상위 원장은 불변이다.

### Issues / Git / Gate / Next Phase

Branch: 기존 main. Commit/SHA: 새 commit 없음.

Gate: actual in-process PCAP HTTP route 범위 PASS. 전체 UI·인증·권한·외부 TLS·실환경SIEM·live RAG/모델·실시간 IDS·end-to-end/최종 release는 이 증거로 인수하지 않는다. Collector의 global_gates BLOCKED 표시는 이 범위 한계이며 기존 정식 최소 Core 원장을 수정하지 않았다. 전체 Dashboard 인수가 필요하면 별도 승인 경로·실측 증거가 필요하다.

Child는 발행 전 실제 Wazuh8값과 encoded 변형/private-key/JWT를 검사한다. 부모 Lab 포함9값 최종 검토는 별도다.
