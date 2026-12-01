# EV-REPO-024 — 새 offline/보존 사례/단계 상태의 로컬 회귀

Evidence ID: EV-REPO-024  
Requirement: actual/synthetic 분리·원문/flow identity·실패/미검증의 잘못된 인수 방지  
Design: FRESH_SNORT_CASE_REVIEW_2026-11-25  
Implementation Phase: offline/사례/API/화면 구현  
Test: native-bundle-01 / retained-api-01 / shell-01  
Scenario: 로컬 constructed source/packet·fake transport·in-memory DOM  
Timestamp: 2026-11-25, Asia/Seoul  
Component: ignored Snort helpers, retained registry, 기존 app/JS의 제한 확장  
Expected: 정확source/facts 핀·14단계·역사/현재 분리·소유 작업 정리·미검증 라벨/변조 거부  
Actual: native41 passed+5subtests passed(JUnit46entries), API84 passed, shell48 passed  
Result: PASS — 각 로컬 시험 범위만  
PCAP/Rule/Incident/ATT&CK: 이 로컬 결과로 운영 인수하지 않음  
Git Commit: 미커밋, 기준 main 3db8b8af434e824f664f72f4a31957a8afa9f00d

Snort fork는 두 actual 원본을 새로 동결하고 구27flow/합성25를 재사용하지 않는다. 실행기 시험은 launch 불확실/예상밖 phase→exact terminal 관측·collect·cleanup, collect 재시도 금지, source/소유권/자원/SSH종료 실패 시 PASS 거부를 검증했다. 초기 Snort28개 시험의 WindowsPath 모형 결함2FAIL은 보존하고 PurePosixPath 시험으로 고친02의28PASS와 최종 bundle을 구분한다. 46은5개 subtest entry를 포함하며 독립시험46개로 부풀리지 않는다.

Retained 전용43개를 포함한 기존 관련164개 회귀는 선행 결과다. 이후 app 연결을 포함한 최종 API84개와 JS 변경 후 shell48개를 별도 기록한다. 중복된 시험을 합쳐 전체 프로젝트 시험 수로 제시하지 않는다. API/shell 각1개 Starlette TestClient/httpx deprecation warning은 유지했으며 의존성을 임의 업그레이드하지 않았다.

Source/paired PCAP/metadata/facts 변조·다른SID/doc결합·raw/private path노출·unknowncase·다운로드 확대를 거부한다. 기존3case/5alert는 미설정 시 유지하고 명시 registry에서만4case/6alert로 결합하며 현재 collector는 그대로다. 실제 JavaScript validator/render를 Node의 in-memory DOM에서 실행해 네 상태 라벨을 구분하고 unknown/PASS 입력을 거절했다. 브라우저·실제 native 결과는 UI004/SNORT010/ANALYSIS005의 별도 인수다.
