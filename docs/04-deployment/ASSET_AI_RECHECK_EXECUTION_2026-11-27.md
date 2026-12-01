# 새 자산 AI 신원·근거 오류 수정 실행 기록

Date: 2026-11-27 KST. [출력 계약](../ai/ASSET_BRIEFING_V2_CONTRACT_2026-11-27.md) · [설계 문제 011](../02-architecture/DESIGN-ISSUE-011-ASSET-BRIEFING-SOURCE-SCOPE.md) · [실행 증거](../../evidence/EV-INTEL-004/metadata.md).

## Phase Result

Phase: 새 자산 AI의 신원 재확인·근거 범위 수정과 실제 생성→로컬 검토→같은 보고서.
Status: PASS

### Completed

변경 전13개 복구 사본과 승인 lock·지식 catalog·정식 gate·이전 EV-INTEL-003의 SHA를 확보했다. Win32 직접 관측으로 반복 PowerShell/WMI 의존을 제거하고 listener/process/실행 파일·시작 identity/cache/tag/모델 확인을 유지했다. 요청 전후의9단계·파일 관측18회·owner 관측2회를 기록하며 실패 단계·dispatch/응답/신원 검증 상태를 구분한다. 자동 재시도나 다른 서버 채택은 없다. 예전503의 정확한 예외가 없어 당시 원인을 소급 확정하지 않는다.

자산 AI v7은 실제 제공 행에서 정리한 관측 요약·범위 설명·미확인 문장 중 모델이 선택하고 두 조사 질문만 자유 작성한다. 선택지 SHA·선택 ID·원 native를 보존하고 선택 문장을 수리하지 않는다. 화면과 보고서는 이 작성 방식을 명시한다. 생산자 판정·대응 phase·과거 승인은 trusted 화면/hash에만 보존하고 모델 입력과 구분한다.

### Runtime Values

Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3·context8192와 VMware4VM/3zone·무L3 패시브 Sensor, Suricata8.0.6/Snort3.12.2.0/libDAQ3.0.27/Wazuh4.14.7/ATT&CK19.2는 유지했다. 승인 모델 lock SHA `bebc54253818cb7116d48d5206113138b5973f7e7cf9d91c7c6fed3ea5d18ba8`는 동일하다. 모델/가중치 추가 다운로드와 VM·망·생산자 변경은0이다.

세 자산은 서로 다른 대상이다. SOC Victim의 보존4사건/선택6경보, 별도 Debian의332결과(NOT_VERIFIED), Docker demo-web의 보존 대응1사례와 OpenVEX1참조/제품2행을 같은 서비스나 침해 사건으로 합치지 않는다. Debian은 기본 실측 집계·모델 입력에서 제외한다. 실제 모델 인수 범위는 patch-demo-web 한 자산이며 현재 배포나 패치 완료를 입증하지 않는다.

### Tests

초기 신원/provider/서비스/API/UI/검토/startup 묶음10파일은320 PASS/1 SKIP,22.09초였다. SKIP은 Windows symlink 권한이 없는 기존 검사로 PASS에 합산하지 않는다. 후속 영향 검사는 v3 62 PASS, v4 최초63 PASS/1 FAIL 후 fixture의 누락 인용만 수정한 해당1개 PASS, v5 66 PASS, v6 70 PASS였다. 각 결과를 보존하며 반복 실행 수를 합산하지 않는다.

v7 구현 묶음 후 자산 엔진·API·DOM·공통 보고서/기존 사건/조사 회귀6파일 **170 PASS/0 FAIL**,21.18초다. 질문 prose 입력만 바꾼 v8은 영향2파일 **80 PASS/0 FAIL**,10.62초다. 기술 식별자의 점을 허용한 최종 v9은 같은 영향2파일 **82 PASS/0 FAIL**,12.09초다. 이 수를 중복 합산하지 않는다. 신규/해당 모듈과 시험 Ruff 및 JS 구문 검사가 통과했다. 공용 app 전체 린트는23개 기존 진단으로 실패했으며 변경 전 사본과 code/message/원천 행의 진단이 모두 같음을 별도 대조했다. 전체 app 린트가 깨끗하다고 주장하지 않는다. 기존 Starlette/httpx deprecation warning1개를 유지하고 패키지를 바꾸지 않았다. fixture 통과는 실제 모델 의미 PASS가 아니다.

### Evidence

복구 사본·실제 원 응답·입력·전후 신원·원 GET bytes·리뷰 journal은 보호된 로컬 `runtime/asset-ai-fix-2026-11-27/`에 보존했다. 공개 [EV-INTEL-004](../../evidence/EV-INTEL-004/metadata.md)에는 선택한 실행 projection·SHA·시험 요약·화면·검토/보고서 범위를 기록한다. raw producer DB/state·credential·전체 모델 token context는 공개하지 않는다. 이전 EV-INTEL-003과 모든 FAIL은 유지한다.

### Issues / 실제 실행 이력

모든 실행은 같은 승인 모델의 명시적 브라우저 생성 각1회이며 자동 재요청0/다운로드0이다. 기계적 형식·신원·의미·검토 흐름은 분리해서 판정했다.

| 실행 | 실제 결과 | 보존한 한계 |
|---|---|---|
| v2 | 신원 전269.68ms/후231.05ms PASS, HTTP503·초안0 | 중국어 이탈·제공 사례 누락: 의미 FAIL. 원 POST 본문은 미보존이며 재구성하지 않음 |
| v3 | 신원414.22/499.24ms PASS, HTTP503 | 한국어·사실·인용 정합성 PASS, 과도한 literal 검사와 중복 질문 FAIL |
| v4 | 신원160.74/434.18ms PASS, HTTP503 | 해시 반복으로 이유 길이 초과·부분 제품 관계 대조: FAIL |
| v5 | 신원261.71/162.67ms PASS, HTTP200·초안1 | 행/식별자 오해·지시문 질문·발췌 범위 오류: 의미 FAIL |
| v6 | 신원217.02/250.12ms PASS, HTTP200·초안1·미검토 | 발췌를 전체 문서로 확대·현재 배포 확인에 PCAP 필요 단정·질문 중복: 의미 FAIL |
| v7 | 신원258.80/342.59ms PASS, HTTP200·초안1·미검토 | 선택 문장의 사실·범위·수와 작성 방식 표시는 PASS, 생성 질문의 의미 불명확: 내용 FAIL |
| v8 | 신원195.15/233.56ms PASS, HTTP200·초안1·미검토 | 사실·범위·두 질문 목적 PASS, 버전 표기1.2.6→1,2,6: literal FAIL |

v5는 실제 화면에서 `Codex 위임 검토`의 LOCAL_SELF_REPORTED **REJECT1회**, 별도 수정 의견과 원문 보존을 확인했다. UI·API·다운로드 보고서 SHA는 `04a142ba77c1b759ba4c5e8a29ffc02c24fcd6ea69d56cc083f73959171a0eed`로 같았다. 이 검토/보고서 흐름만 PASS이고 내용 FAIL은 바뀌지 않는다. v6에는 채택/기각을 추가하지 않았으며 NOT_REVIEWED를 유지했다.

### v9 실제 생성·검토·보고서

고정 모델의 실제 브라우저 생성1회는 HTTP200·done/stop·prompt861/eval326이었다. 신원 전209.10ms/후301.96ms와 같은 proof `6176728a93808bef6d03c050a23e43dd26325005cf0dae46851df83c2b52b87c`를 확인했다. 원 source context는 `d8c3e161ecc3415a7597f4524603a20045a51a5303da45755cda86a806875cab`, v9 input은 `914198ed0d8d4260a04c82334805b56367d7606b0e46a588bca59aff1051b4db`다. 원 native와 별도 독립 의미 검토에서 선택 문장의 사실/범위/수, 정확한 minimist1.2.6/CVE 표기, 기록 연결 질문과 현재 버전/관측 시각의 별도 질문이 이 **한 보존 실측 사례 범위에서 PASS**였다. 선택 S1/C2/E2/U3와 원 문장을 그대로 보존했다. 경미한 한국어 조사 표현은 남아 있으나 의미를 바꾸지 않는다.

실제 화면의 `Codex 위임 검토`로 ACCEPT1회/HTTP200을 저장했다. 검토 ID `d17967af-4098-4bde-a953-e8521602817f`, principal은 LOCAL_SELF_REPORTED이며 인증된 운영자 승인이나 사람 신원 증명은 아니다. 수정 요약은 null이고 원 초안 `f9903ce2ebcda57b2aa8735add1e4d38d8817501b809cde34f37fc59e012a8e5`·native 문장·입력/source hash·생산자 판정·phase·과거 승인은 그대로였다. 새 검토는 journal sequence2이며 이전 v5 REJECT를 보존한다. actions_created=0/approval_requests=[]/case_verdict_changed=false다.

화면·API·다운로드의 보고서4,158 UTF8 bytes와 SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`가 같았다. 보고서는 코드 정리 관측/범위 문장 중 모델 선택과 모델 작성 질문을 구분하고 원문·별도 검토 사유를 함께 표시한다. 실제 생성→위임 로컬 검토→같은 보고서 흐름에 PASS다. 자유 생성 요약이나 전체 모델 품질의 인수가 아니다.

소유 모델 서버26148을2026-11-27T01:30:13.840640Z에 종료했고 listener0·cache 보존·generate1/자동 재시도0/추가 다운로드0을 확인했다. 임의의 다른 모델 서버/설치를 종료하거나 변경하지 않았다. 실행 시 승인 모델 가중치·manifest/exe/lock 전체 pin을 검증했고 요청 후에도 같은 신원을 확인했다. 정식 gate/lock/catalog·이전 EV-INTEL-003의30항목과 생산자 원 파일3개의 SHA도 별도 대조해 같음을 확인했다.

실제 검토 뒤 GET의 원 bytes10,871B/SHA `7a21874b55dbb508b168801f3676a9c0321c7a0520188efb2b74127a5366d573`를 보호된 pin으로 보존하고 모델 없이 같은 역사 초안/검토를 복원했다. [검토용 자산 화면](http://127.0.0.1:8878/#assets)의 demo-web을 선택하면 읽을 수 있다. 새 미리보기 PID10524는 loopback이며 generation_available=false다. 보존 runtime identity는 생성 당시의 증거이고 현재 모델이 실행 중이라는 뜻이 아니다.

[복원 뒤 브라우저 확인](../../evidence/EV-INTEL-004/restore-browser-audit.json)에서도 같은 초안/ACCEPT/source 사실·작성 방식 표시·보고서 SHA와 생성 불가를 확인했다. 확인 중 모델/검토 POST는0건이다. 기존 로컬 검토 양식은 계속 사용 가능하며, 운영 조치나 생산자 원 자료를 쓰는 경로는 추가하지 않았다.

CPU 생성 관측 지연은220.40초다. 다른 자산/사례의 모델 품질과 운영 응답 시간, 현재 배포 여부는 미인수이며 모델/장비 변경으로 임의 해결하지 않았다.

### Changes

신원 관측·오류 분류, 실패 source context 결속, 자료 단위/coverage/인용·모델 출력 경계와 명시적 UI/보고서 작성 방식만 변경했다. 원 판정·조치 승인·권한·원 자료 저장/재조회 인수·VMware/고정 버전·통합 이벤트 schema는 변경하지 않았다. actions_created=0/approval_requests=[]를 유지한다.

### Git

Branch: main. HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`와 기존 dirty 작업을 유지했다. Stage/Commit/Push: 없음. SHA: 기존 HEAD 동일.

### Gate

Gate: 본 기능의 v9 보존 실측1사례 실제 생성·내용 검토·로컬 검토·동일 보고서. Result: PASS. 이전 실패·정식 gate의9 PASS/5 BLOCKED는 유지한다. 전체 프로젝트: IMPLEMENTATION IN PROGRESS. 이 한 자산의 후속 성공으로 전체 모델 품질·현재 운영·SIEM/E2E/Release를 PASS로 승격하지 않는다.

### Next Phase

다른 등록 실측 자산/사례로 같은 근거 계약과 명시적 검토를 확대한다. 미확인 Debian 자료를 자동 승격하지 않으며 현재 배포 증거와 CPU 응답 시간은 별도 과제로 남긴다. 현재 요청의 코드·실제 한 사례 검증은 마무리하고 새 인프라나 원문 저장/재조회 인수 작업을 시작하지 않는다.
