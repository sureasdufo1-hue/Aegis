# 등록 자산의 수집 시점 호스트 실행 정보

Date: 2026-11-29 KST. 구현 계약이며 이 문서 작성 시점 native 수집·UI·모델 검증은 NOT VERIFIED다. 승인된 VMware 구조·버전·모델·기존 사건/자산 자료를 유지한다.

## 목적과 원천 경계

`dashboard/asset_runtime_observation.py`는 신뢰된 로컬 실행기가 지정한 수집 결과 JSON을 읽어 별도 주석으로 투영한다. 원 등록 자산, 생산자 binding, 취약점 판정, 기존 AI 입력·초안·검토·보고서 원문과 해시를 덮어쓰지 않는다. IP 일치로 자산을 선택하거나 별도 Debian·patch 자료를 SOC Victim에 합치지 않는다. 최초 구성 대상은 명시 등록한 `soc-victim` 하나다.

주석은 `ASSET_RUNTIME_COLLECTION_ONLY`/`AVAILABLE`이며 수집 당시의 VM·SSH·부팅·서비스 결속만 의미한다. 현재 실행 상태나 사건 발생 시점의 신원, CVE 영향·패치 완료·침해를 입증하지 않는다. `current_identity_verified=false`, `cve_impact=patch_status=NOT_EVALUATED`, `incident_verdict=UNRESOLVED`, `counts_as_accepted_alert=false`, `actions_created=model_calls=0`를 고정한다.

## 신뢰된 입력

`AssetRuntimeObservationSource(root, pin, expected_subject).read(registry_context_sha256)`를 사용한다. root는 `Path`, pin은 기존 `SourcePin(relative_path, byte_length, sha256)`이다. HTTP에서 파일 경로·명령·새 원천·기대 신원을 받지 않는다. 기존 `_read`로 경로 요소·일반 파일·symlink/reparse/hardlink·크기·SHA·동일 FD의 전후 상태를 검사하고 `_json`으로 중복 키·크기·JSON 구조를 검사한다. 읽기 실패는 주석 불가용으로 격리하며 원 자산 경로를 실패시키거나 빈 성공으로 보정하지 않는다.

`expected_subject`의 정확한 키는 `asset_id`, `registry_context_sha256`, `vmx_sha256`, `vmware_bios_uuid`, `guest_dmi_uuid`, `ssh_host_key_sha256`이다. SHA는 lowercase hex64, UUID는 canonical lowercase UUID다. VMX UUID와 guest DMI UUID의 표현·byte order는 수집 전 별도 대조로 정하고 기대값을 명시한다. 모듈이 endian 변환을 추측하지 않는다. registry SHA는 origin 필터별 화면 SHA가 아니라 신뢰된 `registry.detail(asset_id, 'all')`의 canonical SHA와 대조한다.

receipt는 정확히 다음 키를 갖는다.

| 필드 | 내용 |
|---|---|
| `schema_version`, `scope` | `1`, `ASSET_RUNTIME_COLLECTION_RECEIPT` |
| `collected_at_utc` | timezone을 명시한 UTC 수집 시각 |
| `identity` | expected subject의 VMX SHA·VMware UUID·guest DMI UUID·SSH host key SHA 4개와 정확히 일치 |
| `boot_before`, `boot_after` | 동일하고 비어 있지 않은 canonical boot UUID |
| `service_before`, `service_after` | 동일한 `name`, 양의 정수 `pid`·`start_ticks`, `exe_sha256` |
| `packages` | 최대128개. `name`, `status`, `full_version`, `architecture` |
| `loaded_libraries` | 미수집은 `null`. 관측 행이 없으면 `[]`. 최대128개 |

서비스 이름·패키지명·라이브러리명은 제한한 안전 텍스트이며 라이브러리 파일명은 basename만 공개한다. 절대 경로·원 명령·계정·자격증명·raw payload·추가 키는 투영하지 않는다. boot·PID·start ticks·실행 파일 SHA의 전후 차이는 주석을 거부한다. 전후가 같다는 사실은 그 사이 모든 명령의 원자성이나 전체 메모리 무변경을 보장하지 않는다. 신뢰된 수집기·파일 pin에 대한 신뢰도 별도로 필요하다.

## 패키지와 라이브러리

패키지 `status`, `full_version`, `architecture`는 실제 미확보 시 `null`을 보존한다. `installed`는 상태가 정확히 `install ok installed`일 때만 true, 다른 실제 상태는 false, 상태 미확보는 null이다. 버전만 제공된 패키지를 설치 확인으로 승격하지 않는다. 버전 미확보를 최신·수정·취약·안전으로 보정하지 않는다.

라이브러리 행은 `file_name`, `sha256`(미확보 null), `mapping_verified`(실제 bool), `package_owner`(미확보 null)다. owner가 있으면 해당 파일의 소유 패키지 이름·상태·전체 버전·아키텍처만 보존한다. 설치 목록의 버전을 자동 복사하지 않는다. 프로세스 maps에 보인 파일, 파일 SHA, 소유 패키지 버전은 각각 다른 사실이다. 파일 SHA를 메모리 전체 bytes의 해시로 표현하지 않는다. 라이브러리 미수집·빈 결과는 OpenSSL 미사용·취약점 부재의 증거가 아니다.

## 카드·AI·보고서 연결

호출자는 자산 카드 `external_intelligence.asset_runtime_observation` 또는 선택 관측 조사 `runtime_observations`에 주석을 별도로 붙인다. 주석이 없는 대상의 반환·기존 해시는 바꾸지 않는다. 공개 DTO는 binding·boot·service·packages·loaded libraries·미확인 gaps·한계를 구분하고 수집 시각과 원천 SHA를 보인다. 주석 `context_sha256`은 자체 공개 projection만 결속한다. `reference.sha256`/`source_receipt_sha256`은 pin된 원 receipt bytes의 SHA이며 서로 의미가 다르다.

새 AI 문맥에 주석을 넣을 때는 명시적인 대상만 선택하고 새 참고 ID에 별도로 결속한다. 기존 보존 초안/검토가 이 정보를 읽었다고 표현하거나 전 업무로 자동 전이하지 않는다. `append_asset_runtime_report(report, annotations)`는 원 보고서를 정확한 prefix로 보존하고 별도 수집 시점 부록을 붙인다. annotations가 빈 목록이면 원문 그대로 반환한다. 호출자가 주석 실패를 `schema_version=1`, 동일 scope, `status=UNAVAILABLE`, `asset_id`, 고정 오류 `ASSET_RUNTIME_OBSERVATION_UNAVAILABLE`의 정확한 5개 키로 격리한 경우에는 사실 자료 대신 고정 한계 문장만 덧붙인다. 모델 실행·조치 승인·패치·수집 명령·네트워크 요청은 이 모듈이 수행하지 않는다.

## 구현 묶음 뒤 확인

신뢰된 host 선택은 `asset_runtime_observations` manifest로 주입하며 HTTP 경로 등록·수집/모델 시작은 없다. 자산 상세의 `external_intelligence.asset_runtime_registry_context_sha256`은 서버가 별도로 계산한 전체 출처(all) 등록 context다. measured/all 화면의 원 `context_sha256`을 바꾸지 않고 이 기준과 주석을 대조한다. 관측은 asset의 `source_context_sha256`과 대조한다. 명시한 work ID만 최대1개 주석을 받고 기존 업무의 입력/해시는 유지한다. 새 모델 입력 H1은 source receipt SHA와 주석 자체 SHA에 결속하며 기존 SYSTEM/VERSION과 주석 없는 입력은 그대로다. UI도 H1을 검증된 주석과 대조하고 원천/summary/질문 역할의 바꿔치기를 거부한다.

실제 확인 범위와 이전 FAIL은 [실행 기록](../04-deployment/ASSET_RUNTIME_OBSERVATION_EXECUTION_2026-11-29.md)에서 확인한다. 아래 시험 설명은 계약이며 전체 프로젝트 PASS가 아니다.

전용 fixture는 pin/신원 불일치·VM UUID 차이·boot/서비스 변경·상태 없는 버전·라이브러리 미수집/빈 행·누락 owner·raw path/추가 키·중복 JSON 키·원 보고서 prefix·판정 불변을 확인한다. fixture 통과를 native 패키지/로딩 버전 PASS로 사용하지 않는다. 실제 수집 결과와 선택 카드·보고서·AI 흐름은 후행 실행 기록에서 별도 판정한다. 원복은 이번 주석 구성만 해제하고 신규 파일을 변경 전 상태로 복구하며 기존 자산/AI/업무 원장을 유지한다.
