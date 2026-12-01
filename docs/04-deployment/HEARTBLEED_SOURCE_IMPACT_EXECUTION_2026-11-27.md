# Heartbleed 원천 대조·영향 검토 실행

[설계](../03-design/HEARTBLEED_SOURCE_IMPACT_2026-11-27.md)에 따라 CVE-2014-0160의 원천 패키지·버전·관측 시각과 기존 권고/판정을 대조해 [자산 카드](http://127.0.0.1:8878/#assets)·AI 참고 주석·보고서에 연결했다.

## Phase Result

Phase: 등록된 CVE-2014-0160 source 대조와 읽기 전용 자산 영향 검토 표시  
Status: PASS — 원천 읽기/결속·표시 구현 범위. **현재 자산 영향은 NOT_VERIFIED**이며 전체 프로젝트는 IMPLEMENTATION IN PROGRESS.

### Completed

기존 source pin을 검증한 메모리 SQLite 보충 추출기를 추가했다. 등록 자산/회차·finding83·패키지/아키텍처·관측75·advisory entry106720/snapshot1의 결속을 확인했다. 기존 registry projection·원 context/KEV SHA·생산자 판정·AI 입력/초안/검토는 보존했다.

### Runtime Values

| 항목 | 원천에서 대조한 값 |
|---|---|
| canonical asset / 원천 자산 | assessment-debian-1ec96d5f / DEBIAN-1ec96d5f |
| 원 회차 / finding | AUTO-9abb119babac4483 / 83 |
| 바이너리 패키지 | libssl3:amd64 |
| 소스 패키지 / 배포판 | openssl / bookworm, amd64 |
| binary/source version | 3.0.22-1~deb12u2 |
| 관측 행 / 위치 | 75 / /packages/74 |
| 기록 관측 시각 | 2026-11-22T00:01:33.362219Z = 같은 날09:01:33.362219 KST |
| 반입 시각 | 2026-11-22T00:01:33.431495Z |
| 원 판정 / 시각 | package_patch_confirmed / 2026-11-22T00:01:33.775416Z |
| 원 규칙 / 비교기 | deb-source-version-1 / python-debian NativeVersion1.1.1 |
| 원 권고 snapshot 기준 | 2026-11-21T23:53:43Z |
| 원 권고의 수정 버전 / 상태 | 1.0.1g-1 / resolved |
| 원천 provenance | NOT_VERIFIED 유지 |

등록 DB는39,972,864B/SHA `216f6469c5624839df998f661fca458fd819226e7591baa5628912448028e2f5`다. 원 권고 JSON의 등록 SHA는 `5e17528ed8d0bffd710ccc7c7a5fc2dc4b95858f48a3c4faef363c5ad6ce7e51`이며 새 다운로드나 현재 feed 조회로 해석하지 않는다. 회차 시작/종료 시각은 DB에 관측 UTC와 같은 값으로 기록돼 있으나 관측 시각의 대체값으로 사용하지 않았다.

### 영향 검토

원천 기록의 OpenSSL3 계열은 [OpenSSL 2014-04-07 권고](https://openssl-library.org/news/secadv/20140407.txt)의 영향 브랜치와 다르다. [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2014-0160)의 배포판/source package 기준과 백포트 특성은 [공식 FAQ](https://www.debian.org/security/faq.en.html)를 함께 확인했다. 이 범위 대조를 현재 자산의 안전 판정으로 확대하지 않는다.

원 생산자의 수정 버전 기준 충족 기록은 보존한다. 그러나 실측 source provenance와 현재 실행 제품/로드된 라이브러리를 연결하는 근거가 제공되지 않아 **현재 영향은 미확인**, 침해는 NOT_EVALUATED다. 패치 수행·현재 노출·악용 성공·조치 승인을 새로 판정하지 않았다.

### Tests

- 구현 묶음 후 영향270개가 한 번의 실행에서 PASS/0 FAIL/0 SKIP이었다. fixture는 출처 필터·정확한 결속·누락/충돌·시각 역할·현재 영향 미확인·원 AI 보존·안전한 DOM/같은 보고서 해시를 검사한다. 실측 자산 영향 평가의 PASS가 아니다.
- 좁은 Ruff 최초2건(집합 comprehension·시험 import 형식)을 보존하고 수정 후 통과했다. Python compile·JS 구문을 확인했다. 기존 app/registry lint는 차분으로 따로 기록하며 전체 repository lint 통과를 주장하지 않는다.
- 실제 등록 자료 GET7건으로 카드/브리핑/보고서의 같은 review·정확한 package/version/time·원 context/KEV/생산자 행 보존·기존 Debian 보고서 prefix·patch native AI/보고서·기존 웹 보고서 보존을 확인했다. 업무/검토/후보4파일·기준14pin SHA도 일치했다.
- 실제 브라우저1280px에서 새 원천 대조 카드와 미확인 출처의 읽기 전용 AI 주석, 원 관측/import/회차 시각 분리·모델/기존 검토 범위 밖 표시를 확인했다. 가로 넘침/console error는 없었고 생성·검토 저장·조치 요청은0건이었다.

### Evidence

[EV-INTEL-010](../../evidence/EV-INTEL-010/metadata.md)에 영향 검사·실제 source 대조/브라우저·원 기록 보존·구현 pin을 연결한다. 원 HTTP와 상태 사본·JUnit·공식 원문2개는 보호된 runtime에 보존하고 공개본에는 제한된 결과·URL·SHA만 기록한다. 새 [공식 참고 manifest](../../data/intelligence/heartbleed-reference/source-manifest.json)는 원문 라이선스 불명과 tracker 발행 시각 불명을 그대로 남긴다.

### Issues

기록 관측 시각은 source DB가 제공한 값이다. 현재 해당 자산에서 다시 측정한 시각이 아니다. source 출처·현재 제품/라이브러리 연결 부족은 해소되지 않았다. 기존 Starlette/httpx deprecation 경고1건과 모든 이전 FAIL/봉인 증거는 유지했다.

### Changes

보충 source/impact module·기존 registry의 별도 메서드·app 호출·JS/CSS·관련 시험/문서만 변경했다. 모델 v9 prompt/schema·승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·VMware/IDS/SIEM 버전·원 DB·KEV 사본·상태/승인/정식 gate는 유지했다. 기존 소유 app PID35700을 receipt/commandline/listener와 대조한 뒤 해당 app만 교체했다. 새 app은 loopback8878/PID34040이며 모델을 시작하지 않았다.

### Git

Branch: main  
Commit: stage/commit/push 없음; 기존 다수 변경 유지  
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: 이 문서의 원천 대조·읽기 전용 표시 구현  
Result: PASS. 현재 자산 영향은 NOT_VERIFIED. 기존 원장9개 한정 PASS/5개 BLOCKED·현재 수집/전체 SIEM/E2E/Release 미인수는 유지한다.

### Next Phase

현재 영향 판정을 진행하려면 이 canonical 자산과 연결된 수집 경로 및 현재 제품/라이브러리 버전·관측 시각의 근거가 필요하다. 그 근거가 없으면 현재 표시를 미확인으로 유지한다.
