# 안전한 기본값과 외부 자료 채택 실행

사용자의 첫 개선 묶음 및 외부 자료 검색·사용 요청에 따른 실행이다. [설계](../03-design/SAFE_DEFAULTS_2026-11-27.md), [채택 자료](EXTERNAL_RESOURCE_ADOPTION_2026-11-27.md), [EV-INTEL-008](../../evidence/EV-INTEL-008/metadata.md)에 연결한다.

## Phase Result

Phase: 합성 IOC 격리·정직한 readiness·레거시 HTTP 쓰기 차단·공식 KEV 사본 조회  
Status: PASS — 아래 로컬 구현/실행 범위만. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS.

### Completed

- 기본 IOC/CTI 경로에서 합성 악성/안전 판정·점수·공급자 수치를 제외하고 미확인을 유지했다. 원 fixture는 별도 합성 경로로 보존했다.
- health에서 AI 비활성·미확인 구성·보존 초안 캐시와 reader 상태를 분리했다. health 요청이 모델/원천을 탐색하지 않는다.
- 기존 Starlette를 사용한 고정 ASGI 정책으로 레거시 쓰기 요청을 handler 전에 거부했다. 기존 조사·브리핑·로컬 검토·업무 경로의 검사는 유지했다.
- 공식 Trail of Bits sharp-edges를 고정 commit으로 설치·읽고 기본값과 경계 검토에 적용했다. CISA 공식 KEV 사본 1,805건/CC0를 가져와 SHA 검증 후 읽기 API에 연결했다.

### Runtime Values

- 앱: `http://127.0.0.1:8878/`, 새 소유 launcher `runtime/safe-defaults-2026-11-27/start_console.py`, 실행02 PID35660. 실행 당시 관측이며 항상성 보장이 아니다.
- actual health: AI generation=false/ready=false, 사건1·자산1 초안 캐시 CACHED_NOT_REVALIDATED, reader NOT_CONFIGURED, pipeline NOT VERIFIED.
- actual KEV: CVE-2021-44228 IN_CATALOG, snapshot2026.11.25/1,805건, asset_applicability와 incident_verdict NOT_EVALUATED, runtime_verified=false.
- 모델 실행·다운로드·업무/검토/후보 상태 변경은 0건. VM/네트워크·IDS/SIEM/룰·고정 버전은 변경하지 않았다.

### Tests

- 묶음 완성 후 영향 검사232개 PASS/0 skip. 이는 합성 fixture를 사용하는 구현 검사이며 실제 Lab 탐지/모델 성능 검사로 승격하지 않는다.
- 최초232개 중 설명 문구1개 FAIL을 보존했다. 설명 정정 후 같은232개가 통과했다. 최초 lint2개는 Python의 불필요한 시각 치환을 제거해 수정했다.
- 대상 모듈/경계 시험 lint 통과, syntax compile 통과. 기존 app lint23→19·CLI2→2이며 새 진단은0개다. 전체 저장소 lint 통과를 주장하지 않는다.
- 실제 loopback HTTP8건: health, 기본 CTI2건, KEV1건, 무효 본문을 보낸 레거시 쓰기2건의403, 기존 사건/자산 보고서2건.
- 기존 웹 보고서13,670B·자산 보고서4,158B SHA 일치. 업무·사건/자산 검토 journal·후보 파일4개 및 모델/지식/gate/구현 pin8개 SHA 일치.

### Evidence

- 공개 요약: [EV-INTEL-008](../../evidence/EV-INTEL-008/metadata.md).
- private 원본: `runtime/safe-defaults-2026-11-27/`의 preimages manifest, state 사본/ACL, 최초/최종 JUnit, actual HTTP/보존 receipt, launcher 소유권/실행 receipt.
- 외부 원문: `data/intelligence/cisa-kev/`의 JSON·LICENSE·source-manifest. skill 원문/라이선스는 사용자 skill 디렉터리에 설치했다.

### Issues

- 첫 launcher 실행은 기존8878 점유를 발견한 뒤에도 제가 시작해 bind 실패했다. 실행01을 보존하고 기존 receipt·정확한 commandline·loopback listener PID17468 소유권 확인 후 해당 프로세스만 종료했다. 실행02와 실제 HTTP8건으로 교체 결과를 확인했다.
- 테스트의 Starlette/httpx deprecation 경고1건은 남긴다. 이 작업에서 의존성을 업그레이드하지 않았다.
- reader 현재 수집·전체 SIEM/E2E/Release는 미인수다. 공식 KEV는 고정 공개 참고자료이며 현 자산 취약성/침해나 현재 IOC feed의 실측 근거가 아니다.

### Changes

`analyzer/detection/threat_intel.py`, AI threat-intel tool, CLI, `dashboard/cti_engine.py`, app health/CTI/KEV/쓰기 등록, 새 service_boundary/service_readiness/kev_catalog, 관련 시험·자료 출처/라이선스·문서만 변경했다. 읽기 전용 경계 검토에서 수정이 필요한 추가 우회는 발견하지 못했다. 기존 후보/검토/보고서 코드와 봉인 증거는 보존했다.

### Git

Branch: main  
Commit: 새 commit/stage/push 없음. 기존 다수 변경은 유지.  
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: 이 문서의 로컬 안전 기본값/공개 참고자료 구현 묶음  
Result: PASS — 232영향 검사와 실제 HTTP/보존 범위. 정식 gate 원장9개 한정 PASS/5개 BLOCKED는 변경하지 않았다.

### Next Phase

취약점 결과의 CVE를 이 KEV 참고자료와 조사 화면에서 연결할 수 있다. 적용 시에도 공개 등재·현 자산 영향·사건 판정·조치 승인을 분리한다. EPSS·OpenCanary/Cowrie는 채택 검토서의 후속 후보이며 이번 실행에서 설치/기동하지 않았다.
