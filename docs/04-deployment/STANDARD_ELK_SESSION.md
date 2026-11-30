# 기존 ELK의 표준 유한 세션 실행

**현재 표준 경로는 `scripts/run_elk_session.py check/run`이며, native03은 같은3종의 기동·준비 관측·명시 기한 종료 후 정지까지 한정 PASS다.** native04는 immutable snapshot에서3종 READY·collector 관측 및 제한 조회의 선택16문서 identity 보존만 PASS이며, 기존 최종 기한07:03:12.265344Z를 유지한다. 아래 최초01/02 FAIL과 당시 미검증 초안은 이력으로 보존하며, 남은 장기 운영·최종 정지·전체 E2E는 인수하지 않았다.

**소스 구현·mock 검사 완료, 첫 native 기동 FAIL·안전 정지 확인.** 신규 [실행 진입점](../../scripts/run_elk_session.py)은 **이미 준비·검토된 동일3컨테이너**의 기동·기한/자원 관측·정지만 담당한다. 기존 [retired bootstrap](../../infrastructure/elk/scripts/start_elk.ps1)은 그대로다. 새 이미지·컨테이너·PKI·keystore·계정·role·네트워크를 만들거나 복구하지 않는다. operation01 기존 guard의 명시 handoff 뒤 별도 약4분 세션으로 실행한 사실은 아래 후행부에 기록한다. 현재/후행 운영 상태는 [유한 운영 기록](ELK_SOC_BOUNDED_OPERATION_2026-11-30.md)을 참조한다.

## 입력 준비

[세션 예시](../../config/elk-session.example.json)와 [준비 manifest 예시](../../config/elk-session-preparation.example.json)를 운영자 제한 private 경로에 복사해 실제 절대경로·SHA·UTC 기한을 채운다. 예시의 placeholder 상태에서 `check`가 BLOCKED인 것은 정상이다. private 폴더의 실제 Windows ACL과 uid1000 파일 읽기 권한은 운영자가 먼저 확인한다. 파일 pin·local 선언을 인증된 승인이나 실효 권한 증명으로 표시하지 않는다.

- canonical Compose·승인 localhost override를 포함한8개 실행 소스, 실제 private 설정/CA/leaf/keystore/profile·배포 readiness 자격을 hash로 결속한다. 파일은 일반 파일·단일 링크·안정된 named/FD·SHA 조건을 만족해야 한다. 비밀 값은 출력/argv/영수증에 넣지 않는다.
- manifest의 `containers`는 기존 exact3 ID와 `contract(native, name, id)`의 canonical SHA다. 이 공개 함수의 입력은 `FIELDS`/`INSPECT`가 선택하는 inspect projection이며 환경변수 원문은 포함하지 않는다. 검토된 ID/name/image digest/user·memory/restart·loopback port·mount/읽기 전용·전용 network 계약이 맞아야 한다. 초기 provisioning이나 이 baseline의 승인·수집은 본 실행기가 대신하지 않는다.
- 동일 준비물에 대한 실제 Logstash `native_logstash_config_test` exit0·`configuration_ok=true` 영수증을 pin한다. source/private manifest는 그 시험 입력에 대응함을 운영자가 검토해야 한다. 단순 JSON true 선언만으로 새 native 검사를 했다고 주장하지 않는다. 준비물/검사 대응을 확정할 수 없으면 run을 보류한다.
- `es_readiness_credentials`는 명시한 배포 상태 관측용 `{username,password}` private JSON이며 앱 reader와 구분한다. `kibana_readiness_credentials`도 기존 전용 UI 계정의 같은 형식 JSON을 별도 pin으로 선택한다. 두 관측은 각자 명시한 Basic 인증만 사용하며, 만료 API key 재사용·anonymous/admin fallback·새 key/role 생성은 없다. 실제 ES version8.19.20/green·active trial의 남은 기한, Kibana8.19.20/available을 strict CA/hostname TLS로 확인한다. 401/403·인증서 검증·일반 SSLError·버전/license 불일치는 즉시 중단한다. 연결 종료형 **SSLEOFError/SSLZeroReturnError만**120초 안에서 재관측하며 고정 코드/클래스를 기록한다. TLS 검증을 끄거나 예외 메시지로 오류를 재분류하지 않는다.
- deadline은 명시 UTC, 시작 시점에서 최대8시간 이내·준비 검토기한 이하여야 한다. 8시간을 사용자 직접 선택이나 영구 운영 허가로 해석하지 않는다. 만료값을 자동 연장하지 않는다. 새 보호 영수증 디렉터리를 미리 만들며 이전 파일은 덮어쓰지 않는다.

```powershell
python scripts/run_elk_session.py check --config C:/operator-selected-private/elk/session.private.json --expected-sha256 ACTUAL_SESSION_FILE_SHA256
python scripts/run_elk_session.py run --config C:/operator-selected-private/elk/session.private.json --expected-sha256 ACTUAL_SESSION_FILE_SHA256
```

`check`는 로컬 파일/schema/hash만 읽고 Docker·HTTP·서비스 호출0이다. `LOCAL_INPUTS_PINNED_ONLY`는 실행/실효 권한/수집 PASS가 아니다. `run`은 Windows foreground에서 실행하며 동일 ID의 중복 세션을 named mutex로 거부한다. **기존3종이 모두 정지하지 않았으면 인수/정지하지 않는다.** Compose `config --quiet` 후 ES→Kibana→Logstash를 각1회 start하며 recreate/up/pull/install은 없다. stdout은 안전한 결과 코드만, native stdout/stderr와 자격 원문은 저장하지 않는다.

ES의 첫 인증 준비 조회는 `docker start` 반환 뒤 **host monotonic 최소60초**, 동일 ID의 **StartedAt 불변**, canonical Docker health **healthy**를 모두 만족한 뒤에만 한다. 그동안2초마다 기존 자원/기한/pin guard를 수행하고, 이 장벽도 기존 **전체120초 startup 상한 안**에 포함한다. Start/health는 별도 고정 inspect로 읽으며 immutable contract SHA에는 넣지 않는다. canonical health는 TLS401 응답 검사일 뿐 authenticated readiness가 아니므로 이후 ES version/green/license와 Kibana readiness를 그대로 확인한다. 401/403은 재시도하거나 완화하지 않는다.

정상 기한 종료 또는 명시 파일 종료 요청과3종의 실제 정지 관측이 모두 있는 `run`만 exit0이다. 조기 거부·자원/관측 실패·정지 미확인은 cleanup 관측과 별개로 exit2다. `STOPPED` 표시는 정지 결과이며 기동/TLS/수집 성공을 뜻하지 않는다. 원장 기록에는 원문 없이 고정 관측/정지 실패 코드만 남긴다.

## 기한·중단·정지

초기 RAM≥16GiB/C≥30GiB/I≥15GiB를 요구한다. 이후 RAM<5GiB·C<30GiB·I<15GiB·ES 데이터 **절대1GiB 초과**, UTC/monotonic 기한·시계 역행·입력/identity 변경에서 종료한다. 관측 실패는0으로 바꾸지 않으며 연속3회면 정지한다. 시작 대기 중에도 같은 자원/기한 관측을 수행한다. 평상시 표본은10초 간격에 명령 비용이 더해지며 엄격한 실시간 상한이나 volume quota가 아니다.

선택적인 `--stop-file ABSOLUTE_ABSENT_PATH`는 기존 디렉터리의 아직 없는 절대경로를 받는다. 파일 내용은 읽지 않으며, 실행 후 해당 파일이 생기면 다음 관측에서 `STOP_REQUESTED`로 동일 정지 절차를 수행한다. 시작 대기 중에도 확인한다. 종료 시 파일을 생성하고 최종 `ENDED` 및3종 `observed_stopped=true`를 확인한다. 새 서비스·자동 연장·기한 변경은 없다. Windows 파이프 실행에서 Ctrl+C가 Python의 finally를 보장하지 않으므로 파일 종료를 권장한다. 옵션의 로컬 검사는 native 운용 인수를 대신하지 않는다.

Ctrl+C·기동 실패·관측 중단에서 exact ID/계약을 재확인한 **Logstash→Kibana→ES**에 stop을 각 최대1회 요청한다. 확인할 수 없는 replacement는 정지하지 않고 `observed_stopped=false`로 남긴다. stop 명령과 후행 실제 정지 관측을 구분한다. 볼륨·PQ·sincedb·로그/FAIL·기존 Wazuh·VM·콘솔 구성을 삭제/변경하지 않는다. 콘솔의 reader/runtime 만료·기본 off 복귀는 별도 운영 절차다.

`session-events.private.jsonl`은 create-only·8MiB 상한·flush/fsync의 로컬 운영 기록이며 WORM/무손실이 아니다. `COMPLETED`나 전체 SOC PASS 대신 한정 stop 결과를 표시한다. **강제 process kill·호스트 종료·Python 손상 시 finally 실행은 보장되지 않는다.** 독립 OS 서비스나 기존 private guard보다 강한 보장을 제공하지 않으며 운영자가 실행 프로세스와 종료 결과를 확인해야 한다. 재기동/자동 연장/숨은 복구는 없다.

## Phase Result

Phase: 공개 source 기반 기존 ELK 유한 세션 진입점  
Status: **BLOCKED** — 실제 운영 적용·인수 전

### Completed
- 기존 canonical profile과 private 준비 pin을 이용하는 source·예시·좁은 mock 회귀를 작성했다.

### Runtime Values
- 승인 ELK8.19.20·기존 exact3만 허용. 이번 신규 소스로 실제 서비스 호출/OP guard 교체0.

### Tests
- 최초 동결 묶음은 **38 passed / 21.27초**, Ruff2파일 exit0이었다. 첫 native의 TLS_REJECTED 뒤 연결 종료형 분류를 좁힌 후행 묶음은 **46 passed / 30.64초**, Ruff2파일 exit0이다. 인증서/일반 TLS 즉시 거부와 typed EOF/ZeroReturn 제한 재관측·고정 diagnostic 반사 금지까지 mock으로 확인했다.
- 최초30 PASS 뒤 Ruff S1102건과 후행37/38 PASS 등 이전 결과는 그대로 보존하며 서로 합산하지 않는다. 합성 검사로 첫 native FAIL을 성공으로 바꾸지 않는다.

### Evidence
- 새 소스/시험 diff와 제외된 `runtime/elk-followup-2026-11-29/window03/standard-session-source-checks/results-03.private.json` 및 후행 `results-04.private.json`·시험 XML/로그·Ruff 로그. 기존 EV-ELK/FAIL은 수정하지 않는다.

### Issues
- 실제 Windows named mutex·TLS cold start·기한/자원 정지·복구·강제 종료는 미인수. 최초 준비/자격/권한을 이 진입점이 생성하지 않는다.

### Changes
- 명시 로컬 CLI·비밀 없는 예시·운영 설명만 추가. 구조/버전/포트/role/원문/판정 변경 없음.

### Git
Branch: 기존 브랜치 유지  
Commit: root 검토 전 미커밋  
SHA: 확정값 추정 없음

### Gate
Gate: 전체 ELK/SOC 인수  
Result: 공식10 PASS / 4 BLOCKED 유지

### Next Phase
소스 검토 후 별도 명시한 유한 세션에서만 실제 적용을 판단한다. 현재 operation01을 이 구현의 native 성공으로 재사용하지 않는다.

## 후행: 표준 진입점 native 실행 준비 — 2026-11-30

위 Phase Result는 소스 검사 완료 시점의 기록이다. 이 후행부는 root가 실제 수행한 handoff/사본/입력 점검·첫 세션 종료 영수증을 작성자가 읽은 범위를 구분한다. 기존 operation01의 전체8시간 완료나 당시 정지 상태를 영구적인 현재 상태로 표현하지 않는다. 첫 native의 **3종 READY·파이프라인 수신·정상 기한 종료는 미달**이며, 실패 후 소유3종의 안전 정지만 확인했다.

기존 guard PID14172의 `stop_guard` 종료가 관측된 뒤 UTC **00:01:22.237983~00:01:49.808726**에 exact Logstash→Kibana→ES stop이 각각 exit0이었다. 당시 Running은 모두false, 컨테이너 종료 코드는0/0/143이었다. 볼륨 삭제·다른 stack 조작·기한 연장은false다. 원 상태와 guard/source 사본을 보존한 **소유권 handoff**이며 8시간 운영 인수가 아니다.

다음 readonly cold 사본은 ES **5,498,880B** / Kibana **10,240B** / Logstash **67,123,200B**, helper3개 exit0·source readonly였다. 복원 실행은false다. SHA와 원 영수증은 [EV-ELK-014](../../evidence/EV-ELK-014/metadata.md)에서 결속한다. tar의 내용을 공개하지 않는다.

입력 검토는 동일8개 source pin·15개 private pin·exact3 ID/contract SHA와 기존 계정2개의 분리된 private 자격 사본을 기록한다. 계정·role·key·볼륨·원 source 변경은 없고 기존 native config 시험의 입력 대응만 검토했다. native `-t`를 새로 했다는 뜻이 아니다. handoff 전 기존 명시 계정의 strictTLS readiness는 ES/Kibana READY로 확인됐으나, 이 **기동 전 관측을 새 세션 READY로 재사용하지 않는다.**

최초 상대경로 `--config` 호출은 BLOCKED·Docker0이었다. 이는 절대경로 계약을 어긴 호출로 보존한다. 정식 절대경로 `check`는 `LOCAL_INPUTS_PINNED_ONLY`·Docker0이었다. root는 source SHA `71d99b2bdcfcac1cf4591200725e13bb88c3f24ca4edaa11f7648b04a829d3d1`의 `run`을 시작했다고 보고했다. 새 명시 deadline은 **2026-11-30T00:06:41.374159Z**, 약4분의 한정 실행이며 기존 최종 상한07:03:12.265344Z를 연장하지 않는다. 시작 명령이나 준비 PASS를 실제 종료 성공으로 확대하지 않는다.

첫 실행의 source 이벤트는 ES STARTED **00:03:16.107660Z**, ENDED **00:03:22.765335Z**, `STARTUP_TLS_REJECTED`와 owned=true·세 컴포넌트 `observed_stopped=true`를 기록했다. 기동은 **FAIL**, 실패 뒤 안전 정지는 한정 **PASS**다. 원 로그에는 정확한 TLS 예외 클래스가 없으므로 EOF/인증서 문제로 단정하지 않는다. 이 source/38회귀 원bytes와 첫 실패 이벤트2621B/SHA `231f524f39ac54dfb419d5438162eabb771fe0521de59bb0405e253a89588423`를 보존했다.

후행 source는 typed SSLEOFError/SSLZeroReturnError만 제한 재관측하고 인증서 검증·일반 TLS 오류 거부를 유지한다. 다음 실행에서 고정 diagnostic code/class를 기록하도록 했으며, 수정 source의 native 결과는 이 초안에서 **NOT VERIFIED**다. 이를 최초 실패의 정확한 원인 확인으로 대체하지 않는다.

두 번째 native는 SSLEOFError의 실제 STARTUP_PENDING을 기록한 뒤 **00:09:27.638579Z** HTTPError/STARTUP_AUTHORIZATION_REJECTED로 중단했고 **00:09:37.311742Z** 소유3종을 안전 정지했다는 root 보고가 있다. 동일 계정의 기동 전 성공과 이후 거부가 공존하며 잘못된 암호로 단정하지 않는다. 별도 선별120줄 분석 영수증 SHA `3494447111b2728cce64684599c5d39297d3d167e1c95a74aa769342ba393f97`는 node start→cluster metadata 복구→security credential lookup 실패→인증 거부의 순서를 기록했다. 정확 shard 상태/최종 원인은 미확정이다. 위60초/health/lifetime 장벽은 이 기동 경계의 최소 수정이며 새로운 native 성공 증거가 아니다. 첫 두 FAIL·안전 정지·원 source를 보존한다.

### Phase Result — native 후행 초안

Phase: 동일 exact3의 표준 source 진입점 한정 실행  
Status: **FAIL** — 첫 native의 준비 TLS 거부; 안전 정지 한정 PASS·수정 후 native 미검증

- Completed: 이전 세션 handoff·readonly cold3 사본·고정 입력 점검·절대경로 local check·첫 run 실패/소유3종 안전 정지 확인.
- Runtime Values: 승인 ELK8.19.20·동일3 ID/볼륨/계정·UTC00:06:41.374159 deadline; 모델0.
- Tests: source mock38 및 후행46 PASS를 별도 기록하고 native FAIL과 분리. 작성자의 native/API/서비스 호출0.
- Evidence: EV-ELK-014·private 영수증 hash; source 검사와 이전 FAIL 불변.
- Issues: 첫 TLS 정확 클래스 미확정·3종 READY 미달·후행 수정의 native 미검증. pipeline·장기 운영 인수 아님.
- Changes: 신규 공개 후행 기록만; 실행/서비스 관측은 root 소유.
- Git: 미커밋; 전달 SHA를 추정하지 않는다.
- Gate: 전체10 PASS/4 BLOCKED 유지; 전체 SOC·장기 운영 인수 아님.
- Next Phase: root가 별도 한정 실행한 후행 결과에서 typed diagnostic·3종 READY·정지/보존을 확인한다. 첫 실패는 유지한다.

### 후행 소스 검사 — ES 기동 준비 장벽

첫 두 native FAIL을 보존한 뒤 최소60초·동일 StartedAt·healthy 장벽을 추가했다. immutable `FIELDS`/`contract()`는 변경하지 않아 기존 준비 contract SHA를 유지한다. 최신 source SHA는 `38e68f94d7a1ba3a0ca8817ce63aca9cc06a51fb6403724b06de653db62b0dda`, 한정 mock **52 passed / 60.68초**, Ruff2파일 exit0이다. `results-05.private.json`·XML/로그를 별도 보존하며 이전38/46개 검사와 합산하지 않는다. 장벽 중 인증 호출0·자원/기한 중단·health 미확보·StartedAt 변경 거부를 확인한 mock 결과이며 수정 후 native 성공·기한 종료 증거는 아직 **NOT VERIFIED**다. 작성자의 추가 Docker/API/자격 파일 읽기·변경은0이다.

### 후행 native03 — 준비 경로 관측, 최종 정지 대기

root가 같은 source `38e68f94…`로 새 약4분 실행을 수행했다. 명시 deadline은 **2026-11-30T00:25:30.153308Z**이며 이전 운영 최종 한도를 연장하지 않는다. root의 실행 보고는 ES STARTED00:21:49.011476Z→READY00:22:56.814250Z(약67.8초), 뒤이어 Kibana STARTED00:22:58Z→READY00:23:40Z, 그 다음 Logstash 시작/준비를 기록한다. 이 장벽의 Docker healthy 자체를 인증 PASS로 해석하지 않고, 뒤의 strictTLS version/green/license와 Kibana readiness를 구분한다.

작성자가 읽은 `standard-session03/collector-runtime.private.json`은 **00:25:07.839889Z HTTP200/AVAILABLE**, same3 Running·pipeline2개 각각in/out1·전체 오류 NOT_COLLECTED다. 이는 선택 시점의 프로세스/누계 관측이며 개별문서·전체 오류0·지속 무손실 인수가 아니다. source01/02의 FAIL·안전 정지·원 로그는 보존한다. **native03의 deadline 종료·후행 실제 정지는 이 초안에서 NOT VERIFIED**다.

### 보안 후속 — 도구 출력 노출과 동일 권한 암호 교체

문서 작성자의 영수증 선별 오류로 기존 상태조회/UI 계정2개의 암호가 도구 출력에 노출되는 사건이 있었다. 이 사실을 runner가 암호를 출력한 오류로 바꾸거나 숨기지 않는다. 공개 문서·EV에는 자격값을 복사하지 않는다. root가 별도로 같은 기존 계정·같은 권한에서 두 암호를 교체했으며, 작성자는 그 디렉터리의 **rotation-result.private.json metadata만** 읽었다. 실제 새 암호/자격 파일은 읽지 않았다.

해당 metadata는 UTC **00:24:21.660854~00:24:22.867214**, 기존 인증·암호 변경·새 인증의HTTP200 여섯 응답과 이전 암호HTTP401 두 응답, roles-before==after·새 계정/key0·role 변경false·원 입력 보존true를 기록한다. 새 운영 입력은 root가 새 private 경로/pin으로 따로 결속하며 과거 입력/FAIL을 덮지 않는다. 이는 노출 후속의 한정 확인이며 전체 비밀 검토·프로젝트 보안 PASS를 의미하지 않는다.

### 후행 native03 확정 — 기동·명시 기한 종료 한정 PASS

닫힌 source 이벤트11,756B/SHA `f3ce8bf8b6876a1050f6fb1ca54a8fc733a864ad71049408365b2032f3c87d02`를 읽었다. ES의 동일 StartedAt은00:21:48.380729808Z였고 **00:22:50.373389Z**, host monotonic **61.362초**에서 healthy 장벽을 통과했다. 이벤트는 이 health 범위를 `CANONICAL_TLS_401_CHECK_NOT_AUTHENTICATED_READINESS`로 명시한다. 후행 strictTLS ES READY는00:22:56.814250Z, Kibana는00:23:40.063628Z, Logstash의 시작 순서/프로세스 준비는00:23:43.775331Z/00:23:44.896195Z였다. Kibana의 typed EOF/연결/HTTP 준비중 기록도 보존하며 인증 거부를 재시도로 넘긴 결과가 아니다.

명시 deadline **00:25:30.153308Z** 후 ENDED는 **00:25:49.048240Z**, reason=DEADLINE_REACHED·owned=true·LS→Kibana→ES 세 `observed_stopped=true`였다. root는 foreground 실행 exit0/STOPPED를 확인했다. 기한과 실제 최종 정지 완료 시각을 구분하며 즉시 정지나 실시간 상한을 주장하지 않는다. 이 **한정 세션의 시작·준비 관측·기한에 따른 소유3종 정지**만 PASS이고 첫01/02FAIL·전체 오류/무손실/IDS·8시간 전체 운영은 별개다.

이후 root는 암호 교체에 대응하는 새 private 입력 경로/pin으로 같은 source·exact3·보존 볼륨의 standard-session04를 시작했다. 기존 grand deadline **07:03:12.265344Z는 그대로**다. 작성자는 새 자격/준비 입력을 열지 않았다. 허용된 cold-backup metadata는 정지된 ES의 readonly5,683,200B 사본·복원 실행false를 기록한다. snapshot tar SHA는 `15fbb88047a9d6371c1eaa60815575071618e9543eb542ac0500eb3d10bb1b90`다. std04의 동적 이벤트 로그를 manifest에 pin하지 않으며, 장기 구간/최종 정지는 **NOT VERIFIED**다. 이후 시작/보존 확인은 다음 별도 snapshot 범위를 따른다.

### Phase Result — native03 종료 범위

Phase: 공개 source 진입점의 같은3종 기동·명시 기한 종료  
Status: **PASS** — native03 소유 lifecycle 한정

- Completed: source52 mock/Ruff와 별도의 실제 준비/strictTLS 관측·collector 선택 누계·DEADLINE_REACHED·3종 정지.
- Runtime Values: source38e68f94…·고정8.19.20·동일 exact3/볼륨·약4분 deadline. grand deadline 연장0.
- Tests: root의 native03 실제 실행/종료와 작성자의 닫힌 이벤트/허용된 안전 metadata 읽기. 새 API/native/시험 실행0.
- Evidence: EV-ELK-014; native03 이벤트/collector·동일 권한 암호 교체 결과·후행 cold 사본 metadata hash.
- Issues: 첫01/02FAIL·정확 원인 한계 유지. std04 전체 운영/종료·복원·무손실/전체 SOC 인수 미확인.
- Changes: 후행 기록만 추가. 기존 source/계정 권한/이미지/포트/판정/원문 변경 없음.
- Git: 전달 commit은 실제 Git 이력을 따름; 확정 SHA 추정 없음.
- Gate: 한정 lifecycle PASS / 공식10 PASS·4 BLOCKED 유지.
- Next Phase: root의 std04 immutable 운영 요약/후행 종료 기록을 별도 범위로 연결한다.

### 후행 native04 확정 snapshot — 운영 복귀 시작·선택16문서 보존

작성자가 읽은 immutable `current-startup-summary.private.json`은 **00:30:01.567577Z**에 ES/Kibana/Logstash3 READY, 독립 collector HTTP200/AVAILABLE·3 Running·2pipeline을 기록했다. 원 계정·동일 권한에서 교체한 암호를 새 private 입력으로 결속한 복귀 시작 관측이며 새 계정/role/key를 만든 결과가 아니다.

같은 요약의 제한 조회는 정확 backing의 선택ID16개(기존15+최신 웹1)에 대해 HTTP200·16행·admin fallback=false·보존 대조true를 기록했다. 반환16행의 event ID와 source SHA의64hex 형식을 작성자가 확인했다. 새 경보16개·고유 탐지16개·침해16건으로 해석하지 않고 선택한 보존 identity의 유지 확인으로만 인정한다. source NOT_VERIFIED/accepted=false/incident UNRESOLVED·모델0을 유지한다.

root의 Windows 프로세스 관측 보고는 이 표준 `run`의 PID **19924**, 시작 KST **09:27:10.032648**, 같은 source·std04 구성 선택을 확인했다. 고정된 영구 상태가 아니라 당시 소유 프로세스 관측이다. 최종 기한은 기존 **16:03:12.265344 KST(07:03:12.265344Z)**이며 자동 연장하지 않는다. 닫힌 startup snapshot9,928B/SHA `2744782625ed8d2a9170ce59e7e35951d7e8e271fee2c712829ce4727da87f07`와 current summary14,637B/SHA `95efb9f66b962af3f26084d76e3c0895caf8fbc26385c5d54f7eb2d550b0cf0f`만 pin하고 **append 중 events 파일은 읽거나 pin하지 않았다.**

이 후행은 **운영 복귀 시작·선택16 identity 보존 한정 PASS**다. 최초8시간의 전체 완료·남은 약6시간 운영·최종 종료/복귀·무손실/전체 E2E는 미검증이다. native03 완료 요약과 앞선01/02FAIL·노출 사건/동일권한 암호교체·원 입력/사본은 별도로 보존한다.
