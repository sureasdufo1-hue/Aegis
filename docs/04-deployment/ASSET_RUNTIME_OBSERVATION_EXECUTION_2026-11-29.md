# 수집 시점 Victim 실행 정보의 관제·조사 연결

2026-11-29 KST. [표준 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)의 host 콘솔8878에 등록 Victim의 읽기 전용 실행 정보 주석을 연결했다. [설계](../03-design/ASSET_RUNTIME_OBSERVATION_2026-11-29.md)·[EV-INTEL-022](../../evidence/EV-INTEL-022/metadata.md)를 함께 읽는다. 새 자료는 수집 시점만 설명하며 현재 신원·사건 시점 신원·CVE 영향·패치·침해 판정이 아니다.

## 실제 수집과 자산 연결

수집 UTC는 `2026-11-28T21:32:17.507020+00:00`이다. 기존 고정 SSH host key와 관리 경로를 재사용해 Victim의 SMBIOS·boot·`ssh.service`·dpkg·선택 PID maps/파일을 읽었다. 설치·서비스/VM 전원·VMware/NIC·방화벽·IDS 설정 변경은0이다. 연결/sudo에 따른 정상 인증 로그는 발생할 수 있으며 공격 시험을 수행하지 않았다.

- VMX 전후 bytes/SHA는 동일했다. VMX BIOS UUID의16bytes와 SMBIOS Type1 원 bytes가 같고, 실제 SMBIOS2.7 변환 결과가 guest product UUID와 같았다. 문자열의 표시 순서 차이를 다른 VM으로 처리하거나 IP만으로 신원을 확정하지 않았다.
- guest boot `509f1f72-75ea-43f4-8e06-f69afdb5e762`, SSH PID1509/start ticks21501/실행 파일 SHA의 전후가 같았다. 이는 읽기 구간의 선택 프로세스 결속이며 과거 인증 사건의 동일성·전체 메모리 무변경 증명이 아니다.
- `openssh-server` 전체 버전 `1:9.6p1-3ubuntu13.20`, `openssl` 전체 버전 `3.0.13-0ubuntu3.16`은 각각 정확한 `install ok installed` 상태와 함께 수집했다.
- PID1509에 매핑된 `libcrypto.so.3`의 파일 SHA는 `6866ed711dab8927e1bf82bf1cd30e828bdfc34f3cc1e83b1c9eb01ce6c37d9a`다. 별도 dpkg 소유 패키지 `libssl3t64:amd64`의 전체 버전 `3.0.13-0ubuntu3.16`과 설치 상태를 확인했다. 이를 `OpenSSL_version()` 호출 결과나 메모리 bytes 전체의 버전/해시로 표현하지 않는다.

등록 `soc-victim`의 all-context SHA는 `aee58893b374c55918c846c347d6d565a6048b5732c11b5b547c6e3a4438fadf`다. 원 자산/생산자/보존 사건의 context와 AI 입력은 변경하지 않았다. 주석 자체 SHA는 `af3773803935fc2679371701952db7b52554b90c902dff978ed06b817c16dc9c`, private 수집 영수증 SHA는 `e41adba623d9f3b557675e5cb6951968b47754cd69fb0214b6b37fb55c9a3cc8`다. 인증 업무 `2e236805-04ad-450c-94fb-2759323cb68b`만 별도로 선택했다. 다른 Debian·patch 자산을 병합하거나 Heartbleed의 현재 영향을 해소하지 않았다.

## 실제 사용과 보존

원 업무와 분리한 journal 사본으로8879 미리보기를 실행했다. 실제 브라우저에서 인증 업무→관측 인텔리전스→실행 정보→통합 자산의 기본 measured 화면을 열고 동일한 패키지/매핑/수집 시각·한계를 읽었다. 보고서를 실제 내려받아 API의9,893B와 SHA가 같은지 확인했다. 기존 인증 보고서8,350B는 새 보고서의 정확한 prefix이며 이전 bytes/SHA를 별도로 보존했다.

확인 후 정확한8878 소유 PID/명령을 대조해 표준 실행기와 새 private 구성으로 전환했다.8878의 measured/all 자산과 지정 업무에 같은 주석이 제공됨을 API와 실제 사용자 탭에서 확인했다. 원 journal15개 records는 bytes 그대로다. 이전 private 설정·AI 원문/상태/검토·후보5파일도 이전 SHA와 같았다. 기존 B/C 보고서14,933B/SHA `6be6554f5196ded53daa66e371f423f16a7b6f976ccd42819515cdba71269b45`, 웹 보고서8,105B/SHA `e05fb7a7515f29c063811fa638e3fbe357872b1293a0fbaee53e0b62edadbe43`는 정확히 유지했다.

새 H1을 포함한 실제 입력 준비 결과를 private에 보존했다. O1/A1/R1~R3는 그대로이며 H1만 수집 시점 참고로 추가한다. 기존 B/C 입력 SHA `db3cc6fd0a78f1c81054868c98b295b83f5665cd01fdb0ebbc95394e4671466e`도 그대로였다. H1 포함 생성 응답·검토·보고서 UI 연결은 합성 회귀 범위이며 이번 native 모델 생성은0이다. 기존 초안이 새 자료를 읽었다고 표시하지 않는다.

## 관측한 실패와 수정

1. 정식 gate 발행 후 보존 사건 코드가 가변 원장의 과거 SHA/길이를 계속 요구해 인텔리전스 API503과 짧아진 보고서를 관측했다. 실제 기존 업무·초안은 남아 있었다. `console_data.py`가 [동일 과거 원장 bytes](../../evidence/EV-REPO-031/runtime-gates-before.json)를 읽도록 분리해 기존 사건/AI 입력을 복원했다. 정식10/4를 과거9/5에 소급하거나 최신 원장을 되돌리지 않았다. 회귀 전 보고서와 해시를 보존했고 API/브라우저 재연결을 확인했다.
2. 최초 묶음 검사에서 새 라이브러리 UI의 닫는 괄호 누락으로35 FAIL/156 PASS/1 SKIP가 발생했다. 구문을 수정하고 FAIL XML을 보존했다. H1 UI의 기존 거부 조건도 실제 runtime 주석과 receipt SHA에 결속하도록 수정했다.
3. 최종 묶음은204 PASS/1 SKIP/0 FAIL,12.09초다.1개 제외는 현재 Windows 계정의 symlink 생성 불가에 따른 해당 거부 시험이며 통과로 집계하지 않았다. JS 구문·신규/변경 선택 코드 lint는 통과했다. 기존 `console_data` Ruff4개와 app9개는 전후 code/message 목록이 같아 신규 오류로 늘지 않았다. 이 합성·API/UI 회귀를 전체 native 탐지/AI 품질 PASS로 환산하지 않는다.

후행 좁은 변경에서 H1 kind도 `COLLECTION_TIME_HOST_OBSERVATION`으로 명시했고 관련29개가 통과했다. 등록 자산이 없는 선택 구성은 Core를 중단하는 HTTP 오류 대신 고정 구성 오류로 격리하며, UNAVAILABLE 주석에 추가 원천 읽기를 요구하지 않도록 정리했다. 해당 host/bootstrap23개가 통과했다. 두 재검사는 앞 묶음과 중복되므로 합산하지 않는다. 최종 소스 pin은 EV-INTEL-022의 `implementation-final-hashes.json`을 따르며 최초 구현 pin도 이력으로 보존한다.

## 표준 구성과 원복

현재 명시적 host 설정은 `runtime/asset-runtime-observation-2026-11-29/console-standard-runtime.private.json`이다. 신뢰된 manifest에는 위 영수증/expected subject와 지정 업무1개만 있다. 기본 모델은 NOT_REQUESTED이며 새 다운로드·모델 호출·운영 조치는0이다. 소유8879 미리보기와 SSH 세션을 종료했고8878만 남겼다. reader의 기존 정확한 `.2026.11.28` 범위와 `2026-11-29T00:00:00Z` 검토 종료는 연장하지 않았다.

원복은 새 `asset_runtime_observations`를 null로 두고 표준 실행기를 재실행한다. 기존 설정 사본도 private에 보존했다. gate 회귀 수정은 유지해야 과거 사건을 읽을 수 있다. 코드 전체를 과거 사본으로 되돌릴 경우 원장의 선택 경로도 함께 검토해야 하며 현재 정식 원장을 덮어쓰지 않는다. 영수증·15records·초안·검토·기존 FAIL을 삭제하지 않는다.

## Phase Result

Phase: 등록 Victim 수집 시점 실행 정보의 관제·조사·AI 입력 연결  
Status: PASS — 선택 수집/카드/보고서/표준 실행·204개 영향 검사 범위만.

Completed: 수집 시점 신원/서비스/패키지/매핑 구분·선택 주석·H1 준비와 UI 연결·보존 사건 gate 회귀 수정.  
Runtime Values: 위 수집 시각·boot/PID·전체 패키지 버전. 현재/사건 시점 동일성으로 전이하지 않는다.  
Tests:204 PASS/1 SKIP·고정 SSH native 읽기·API·실제 CUA 미리보기/표준 화면·동일 다운로드·전환 후 보존 SHA.  
Evidence: EV-INTEL-022, 접근 제한된 runtime/asset-runtime-observation-2026-11-29 원본·복구 사본·실패/시험 기록.  
Issues: 새 H1의 실제 모델 생성/의미 검토·현재 노출/CVE 영향·사건 시점 신원·전체 운영/Release는 미인수.  
Changes: optional host/source/app/UI/AI 입력 주석·회귀·표준 절차. VMware·승인 모델/고정 버전 변경0.  
Git: main, HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d; stage/commit/push 없음.  
Gate:10 PASS/4 BLOCKED 원장·EV-REPO-031 seal을 그대로 유지. IMPLEMENTATION IN PROGRESS.  
Next Phase: 같은 인증 관측·명시적 H1로 승인 모델의 실제 한국어 초안→근거 의미 검토→질문/보고서 흐름을 연결한다. 전체 보안 인텔리전스 상관/튜닝과 정식 남은 gate는 별도다.
