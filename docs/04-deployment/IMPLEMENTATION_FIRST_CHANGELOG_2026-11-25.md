# 구현 우선 1차 변경 기록 — 2026-11-25

[실행 계획](IMPLEMENTATION_FIRST_PLAN_2026-11-25.md)의 첫 소스 묶음이다. **새 시험·운영 적용은 미실행 / NOT VERIFIED**다. 코드 구현과 정적 검토를 실제 동작 검증으로 표시하지 않는다.

## Phase Result

Phase: offline 원문 보관 연결과 보고서의 미관측 기본값 제거  
Status: BLOCKED — 소스는 추가·수정했으며 새 기능 인수는 후행 시험 전이다. 프로젝트는 IMPLEMENTATION IN PROGRESS다.

### Completed

- [offline adapter](../../analyzer/ingestion.py)는 기존 EVE·Snort reader를 호출하고 실제 reader의 raw evidence를 승인된 `RawArchive`에 전달하도록 작성했다. 경보 ID·engine·출처와 원문 digest·observation ID·외부 seal을 연결한다. 원문 bytes를 JSON 재직렬화해 만들지 않는다.
- 새 입력은 `suricata_eve`·`snort_alert`만 선택하며 caller가 정책·권한 guard를 구성한 archive를 직접 제공한다. 기본값은 최대 16개 입력·128개 보관 경보·8MiB이며 실제 archive 한도를 넘기지 않는다. 일반화된 전체 파일 CPU/읽기량 상한은 구현하지 않았다.
- malformed·정규화 실패·중복 alert ID·참조 불일치·예산 초과·reader 중단 시 adapter는 seal이나 성공 receipt를 반환하지 않는다. 부분 사본을 보존한다. 같은 digest의 복수 관측은 유지하며 모든 입력 reader 소비 뒤 한 번 최종화한다.
- [분석 진입점](../../analyzer/main.py)에 `archive=`를 명시한 programmatic opt-in 경로를 연결했다. 보관한 경보 객체로 분석하며 기본 CLI와 미지정 경로는 기존 동작을 유지한다. 자동 저장 승인 옵션·항상 허용하는 policy/ACL callback은 추가하지 않았다.
- [보고서 모델·출력](../../dashboard/incident_report_generator.py)의 미관측 MTTD/MTTR·호스트명·수집 경로는 `NOT VERIFIED`, 서비스 목록은 빈 값으로 바꿨다. 명시적으로 제공된 값은 보존한다. Markdown/HTML에서도 미확인 서비스임을 표시한다.
- [보고서 화면](../../dashboard/templates/index.html)의 고정 0.4s/1.2s·초기 TRUE_POSITIVE/CRITICAL·조치완료 표시를 미확인/UNRESOLVED로 바꿨다. 모든 판정에 붙이던 “위협 입증”과 실측·자동화 수식도 제거했다.

명시적 호출 형태는 다음과 같다. `reviewed_archive`는 호출자가 기존 정책/ACL 계약에 따라 생성한 객체이며 이 예제가 승인을 생성하지 않는다.

```python
batch = run_batch_analysis(eve_path, snort_path, archive=reviewed_archive)
if batch is not None:
    receipt = batch.metadata_receipt()  # 원문 없는 외부 seal·경보별 참조
```

receipt의 보존 위치·실제 접근 통제는 trusted caller 책임이다. 일반 API에 이 객체를 자동 반환하거나 원문을 열람 가능하게 만드는 endpoint는 추가하지 않았다.

### Runtime Values

새 VM·네트워크·SSH·IDS·Wazuh/API·모델·색인 동작 없음. 소스와 문서 파일만 변경했다. 기존 Snort canonical 구성·운영 서비스·주소·승인 버전은 변경하지 않았다. 현재 운영 상태를 새로 측정한 기록도 아니다.

### Tests

**실행하지 않았다:** pytest, source compile/lint, 앱 기동, 새 archive roundtrip, 실제 ACL/분류 정책 시험, native 엔진, 저장/조회, 브라우저, 통합 시험.

후행 시험을 위해 준비한 소스:

- [adapter 회귀](../../tests/test_archived_ingestion.py): framing·digest·복수 관측·출처·오류/중단·예산·참조 변조·기본 원문 비노출·경로·예외 traceback.
- [분석 연결 회귀](../../tests/test_batch_archive_integration.py): 보관한 경보의 재사용, strict adapter 실패 시 분석 중단, 누락 입력의 묵시적 제외 방지.
- [보고서 기본값 회귀](../../tests/test_incident_report_evidence_defaults.py): 미관측 JSON/Markdown/HTML과 명시적 제공값 유지. [기존 API 기대값](../../tests/test_incident_report_api.py)에서도 고정 수치·서비스 발명 기대를 제거했다.

이 목록은 시험의 작성 범위이며 성공 결과·coverage 수치가 아니다. 합성 입력과 fake callback은 실제 NTFS ACL·DLP·권한 인수를 입증하지 않는다. 정적 diff 검토는 코드 실행 결과가 아니다.

### Evidence

변경 전 dirty source를 private `runtime/implementation-first-2026-11-25/preimages/`에 사본·SHA와 함께 보존했다. 새 관측 PASS evidence나 gate 승격은 발행하지 않았다. 이전 [Snort009](../../evidence/EV-SNORT-009/metadata.md) 등 sealed evidence는 변경하지 않았다. 이전 공개자료 QA는 당시의 파일 bytes에 한정하며 이번 신규 변경의 QA로 재사용하지 않는다.

### Issues

- 이 adapter는 **offline alert retention**이다. non-alert filtering은 기존 reader 동작을 따르며 전체 로그 무손실·지속 수집·durable DLQ·실제 ECS writer·WORM을 구현했다고 주장하지 않는다.
- 원문이 자동 export되지 않는다. 원문 조회는 기존 RawArchive의 별도 명시적 인가·검증·release 경계를 유지한다. 단순 metadata receipt는 원문 조회 권한이 아니다.
- Windows UNC/device/drive-relative 문법과 관측된 symlink/reparse 조상은 첫 열기/열거 전에 거절하도록 작성했다. 실제 volume 매핑·로컬 저장소·ACL은 caller가 확인해야 한다. 검사와 사용 사이의 모든 race를 제거했다고 주장하지 않는다.
- adapter 오류 시 partial package는 보존하며 새 archive로 재시도한다. adapter가 성공 seal을 만들지 않는다는 계약이며, 별도 참조를 가진 caller가 RawArchive를 직접 호출하는 행위까지 차단한 것은 아니다.
- 보고서 생성기는 여전히 **SYNTHETIC scenario_template**다. 기존 합성 타임라인·SID·CTI·PCAP hash·판정·격리 예시는 실제 사건의 조사 결과가 아니다. 실제 사건 어댑터와 전체 화면의 CTI/예시 정합화는 다음 구현 대상이다.
- [시간 권위 충돌](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)과 [원 EVE→Manager 표현 차이](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)는 미해결이다. 새 로컬 보관 경로를 native Wazuh Agent에 배포하지 않았다.

### Changes

새 adapter·분석 opt-in 연결, 보고서 모델/화면의 한정 기본값, 해당 회귀 소스와 구현 계획·이 기록이다. 기존 dirty 변경과 원본·sealed evidence를 보존했다. architecture·고정 제품 버전·망·원문/secret 정책·정식 gate 원장은 유지했다.

### Git

Branch: `main`  
Commit: 새 stage/commit/push 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d` — 기존 HEAD이며 이번 구현을 포함하는 새 commit이 아니다.

### Gate

신규 adapter·보고서/UI 동작 인수: **BLOCKED / 시험 미실행**. [정식 원장](../../evidence/runtime-gates.json)의 9개 최소조건 PASS / 5개 BLOCKED는 그대로다. 전체 SIEM/E2E/Release: **BLOCKED**.

### Next Phase

실제 사건의 증거 참조·조사·판정·보고서 어댑터와 남은 로그 source 연결을 구현한다. 시간 결정에 의존하는 ECS writer는 결정 전 비활성으로 유지한다. Core 구현 묶음이 준비되면 [계획의 A–D](IMPLEMENTATION_FIRST_PLAN_2026-11-25.md)를 한 번에 수행하고 실패를 수정한다. Core 인수 뒤 신규 AI 기능 묶음과 E를 진행한다.
