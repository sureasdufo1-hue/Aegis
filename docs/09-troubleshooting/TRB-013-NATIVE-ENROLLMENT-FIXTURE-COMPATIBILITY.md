# TRB-013 — 격리 native 등록 클라이언트의 권한·음성 시험 호환성

기준일: 2026-11-24. Phase: 운영 검증2의 **격리된 native Wazuh4.14.7 CA·DNS 검증 fixture**. 운영 Manager/Agent의 실제 등록과 구분한다. 승인 VMware 구성·주소·방화벽·pinned 버전은 이 수정으로 바꾸지 않았다.

## Symptom / Layer

고정 Agent DEB에서 추출한 실제 `agent-auth`를 network none의 일회용 container에서 실행했지만 CA 양성 시험이 요청 단계에 도달하기 전에 끝났다. 이후 최소 권한으로 기동한 시험은 양성·잘못된 CA를 통과했으나 잘못된 이름의 정상 거부를 stub 오류로 처리했다. 계층은 **시험 sandbox의 process group 권한과 TLS 음성 시험 harness**였다.

운영 1515 서버의 실제 CA/IP TLS 결과와 이 native fixture의 결과를 합쳐 하나의 시험으로 세지 않았다. [이전 EV-WAZUH-004](../../evidence/EV-WAZUH-004/metadata.md)는 당시 중간 결과와 미인수 상태로 보존한다.

## Environment / Expected / Actual

| 항목 | 기록 |
|---|---|
| image | 고정 Manager4.14.7 `sha256:8665c9807a5765253c79e4b072a1b7462c997bd69be949118a8d82ce44dd33e9` 안에서 승인 Agent DEB의 native binary 실행 |
| Agent DEB / binary | 승인 DEB SHA `5276281b62e887065ecc14d4463cea529cf418529538c8edd6769c9ec550213f`; actual4.14.7 binary SHA `365b98582fa0790ff6acdc82887d05aa70f741cf7c41da961155eab2351b8987` |
| 입력 | `native-fixture-only`라는 **고정 합성 identity**, 승인 CA/서버 leaf, public wrong-CA 대조군 |
| 예상 | 정상 CA+DNS는 native 검증 후 합성 요청만 보내고 stub가 ERROR로 거절; 잘못된 CA·이름은 application bytes0으로 거부 |
| 최초 실측 원인 | native exit1, group `root` 전환의 errno1/Operation not permitted. 인증서 오류로 판정하지 않음 |
| 이후 실측 원인 | 잘못된 이름에서 native certificate verification error와 bytes0을 관측했으나 server `BrokenPipeError`/errno32를 harness가 무조건 실패 처리 |

## Root Cause

실제 run03의 stderr는 group 전환 EPERM을 남겼다. Wazuh4.14.7의 native 클라이언트는 enrollment 전에 `Privsep_SetGroup`을 호출하며, 구현은 supplementary group 설정과 GID 변경을 수행한다. Linux는 이 작업을 CAP_SETGID의 범위로 정의한다. 이 소스·권한 요건은 실제 오류와 일치하지만, 어느 개별 syscall이 실패했는지 추적한 증거는 아니다. [Wazuh 구현](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.7/src/shared/privsep_op.c), [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)

run04에서는 두 trust case만 인수했다. 세 번째 native 오류 원문은 보존했지만 server row를 인수 검사 전에 저장하지 않아 정확한 close 오류는 그 보고서만으로 확정할 수 없었다. 관측만 추가한 새 run05에서 **server TLS 완료·thread 완료·0 application bytes·native exit1·명시적인 인증서 검증 오류·성공 문구 없음·key reply 없음**과 `BrokenPipeError`/errno32를 함께 확보했다. 과거 run04의 구체 오류를 이 후속 관측으로 소급 확정하지 않는다.

## Single Changes / Resolution

1. 새 일회용 sandbox에만 `--cap-drop ALL --cap-add SETGID`를 사용했다. `no-new-privileges`를 유지하고 host inspect의 singleton CAP_SETGID와 실제 guest READY의 CapPrm/Eff/Bnd=`0x40`, CapInh/Amb=`0`, NoNewPrivs=`1`을 독립 대조한 뒤 GO를 발급했다. Docker가 제공하는 개별 capability 설정을 사용했다. [Docker runtime capabilities](https://docs.docker.com/engine/containers/run/)
2. native version/case의 stdout·stderr·exit·stage를 고정 이름의 새 private 파일에 보존하고 전체 길이·SHA를 확인했다. 모든 완료 row를 인수 검사 전에 snapshot으로 남겼다. 원문 key·credential을 출력하거나 공개하지 않았다.
3. 잘못된 이름 case에만 **실제로 관측한 BrokenPipe32 조합 전체**를 기대된 음성 close로 인정했다. 고정 hostname·음성 branch·TLS/thread 완료·native exit1/명시적 verification error/성공 문구 없음·bytes0·key/denial reply 없음이 모두 필요하다. raw error와 인정 이유를 유지하고 host도 같은 조건을 재검사했다. 다른 case·오류 type·errno·timeout·추가 application bytes는 계속 실패한다.

운영 Agent·Manager의 capability·filesystem·네트워크 정책을 완화하지 않았다. 동일 image/DEB/certificate pin, network none·loopback만, 공개 포트0, 운영/anonymous volume0, read-only root, 입력6개 read-only bind·새 private output1개, memory384MiB/swap0/tmpfs96MiB를 유지했다. 계정·파일 권한·패키지·실제 등록 key를 바꾸지 않았다.

실제 capability 값은 **host admission 전 `/proc/self/status`의 한 번의 관측**이다. 최종 guest JSON이 그 관측을 다시 포함하므로 post-case capability 재측정을 수행했다고 주장하지 않는다.

## Re-test / Failure Preservation

| 실제 run | 결과 | 인수 범위 / 보존 사유 |
|---|---|---|
| native1515-20261124-03 | BLOCKED | native group EPERM을 실제 stderr로 확인, accepted trust cases0 |
| native1515-20261124-04 | BLOCKED | 두 case만 PASS, 세 번째 상세 server row 미보존 |
| native1515-20261124-05 | BLOCKED | 두 case만 PASS, 세 번째 BrokenPipe32를 실제 보존; 인수 정책은 그대로 유지 |
| native1515-20261124-06 | PASS | 새 native 실행에서 세 case를 아래 범위로 인수 |

| run06 native case | 실제 application bytes | 실제 결과 |
|---|---:|---|
| 승인 CA+DNS | 42, 고정 합성 요청 | manager verified-success·actual cwd 관측 후 stub ERROR 거절. native exit1, key reply 없음 |
| 잘못된 CA | 0 | native SSL certificate rejection, native exit1, key reply 없음 |
| 잘못된 이름 | 0 | native verification error·성공 문구 없음·정확한 BrokenPipe32 조합, native exit1, key reply 없음 |

helper exit0·3/3 case PASS이며 실제 source input pin 재확인·private native output8개 readback·격리 package-root client.keys 불변·소유 clone 제거를 확인했다. application bytes42는 운영 Agent 등록 트래픽이 아니다. stub는 key를 발급하지 않았으며 실제 등록은 **NOT VERIFIED**다.

원래 `.03/.04/.05` 보고서·source·BLOCKED 값을 고치지 않았다. R08의 순수 분류/음성 변형 검사45건은 로컬 코드 검증이며 새 native 실행3건과 구분한다. 그 검사에 과거 실제 row를 입력해도 과거 실행을 PASS로 재분류하지 않았다.

## Evidence

| 원본 private 최종 보고서 | 전체 SHA-256 |
|---|---|
| native1515-20261124-03/report.json | `0e8a4675ada386b72d4d0990fcee8b8f0f319d0075140841a9841a526ec71e24` |
| native1515-20261124-04/report.json | `78f41a338eca8c4487514525625c47bfdbde0761b1448306c74a22cd3ac79743` |
| native1515-20261124-05/report.json | `4154577c2623258c0720c7a52f1e38dca0cccbc9fdc1aae83a3d65ee06cf74fe` |
| native1515-20261124-06/report.json | `7f984738d5869dd80ca1a89a8418bcb124a9890a4397371890ef17dee70c7fd5` |

위 경로의 공통 private 기준은 `runtime/ops-validation-2026-11-24/`다. run06 source는 guest `2b59503a51c39fa9ba932ae370e6df9cdbfd3942ac979dbaeaba9be4b7b80efc`, host `fdec7e179b030de3d4b31e01e885fff5a298e6c8f2b5027400fa697932423492`다. 실제 fixture leaf DER `b6d9ae15587bf7ff319664ed050d8b7e4a7879693337739c3ebbb61fb22f5c75`는 별도 실제 운영 서버 CA 적용 보고서의 public fingerprint와 일치한다. 이 일치가 두 endpoint에서 같은 native 시험을 했다는 뜻은 아니다.

후속 증거에 사용할 private 선별본 `recovery-native-trust-closure-20261124-01/native-trust-summary.json`과 전체 파일 `source-references.json`에 원문·READY/GO·native output·실패 이력을 연결했다. 이 문서에 PEM·key·credential·전체 원문 로그를 복사하지 않았다.

## Phase Result

Phase: 운영 검증2 — 격리 native trust fixture 호환성·음성 분류

Status: PASS

### Completed

실제 group EPERM과 기대된 native identity 거부의 server close를 측정하고, 최소 격리 권한과 정확한 음성 조건으로 새 native3개 case를 검증했다. private 증거·소유 clone 정리·실패 이력을 보존했다.

### Runtime Values

native4.14.7·384MiB/swap0/96MiB tmpfs·초기 CAP_SETGID만·NNP1. 세 native exit1의 거절 의미와 최종 helper exit0을 구분했다.

### Tests

실제 새 run06 trust cases3/3 PASS. 로컬 분류·거부 fixture는 별도 검증이다. 운영 Agent/서버 경로와 새 등록을 fixture로 대신하지 않는다.

### Evidence

위 actual whole-file SHA·READY/GO·native stdout/stderr와 별도 private 선별 summary/source refs.

### Issues

실제 guest1515 TLS·effective Agent 설정·자동 기동·1514·fresh EVE/SIEM은 별도 후속 증거가 필요하다. fresh registration·file-open syscall trace·post-case capability 재측정은 NOT VERIFIED다.

### Changes

새 일회용 시험의 SETGID-only compatibility와 관측·정확한 음성 close 인수 조건. 운영 아키텍처·버전·서비스·포트·원래 registered key는 변경하지 않았다.

### Git

Branch / HEAD: 이 기록에서 별도 새 관측하지 않았다. Commit: NOT CREATED.

### Gate

격리 native CA/DNS fixture: PASS. 전체 1515 운영 단계 / GATE-E2E-01 / Release는 이 기록으로 승격하지 않는다.

### Next Phase

실제 Sensor/Victim의 CA·설정·등록 key 보존과 정상 reboot 후 자동 기동·패킷 가시성·EVE/SIEM을 독립 검증한다.
