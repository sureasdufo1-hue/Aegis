# EV-INTEL-008 — 기본값 정정과 공식 참고자료 도입

Evidence ID: EV-INTEL-008  
Requirement: 합성 IOC/AI 준비 상태/쓰기 경계 정정·도움 되는 외부 자료 검색과 사용  
Design: [안전한 기본값](../../docs/03-design/SAFE_DEFAULTS_2026-11-27.md)  
Implementation Phase: 기존 앱 안전 기본값과 읽기 전용 공식 KEV 조회  
Test: [최초/최종232검사](implementation-checks.json), [실제 HTTP와 보존](actual-application-checks.json)  
Scenario: fixture 영향 검사와 실제 loopback 앱8요청; 새 Lab 트래픽/모델 실행 없음  
Timestamp: 2026-11-27 KST; 각 JSON UTC 관측 시각 참조  
Component: IOC/CTI·health·ASGI 쓰기 경계·CISA KEV  
Expected: 미확인을 악성/안전/준비로 채우지 않고 기존 조사 기록을 보존  
Actual: 기본 IOC2건 UNKNOWN/null, AI 비활성 false/보존 캐시 구분, 레거시 POST2건403, KEV 등재만 반환, 보고서2개·상태4개·기준8개 동일  
Result: PASS — 한정된 구현·실제 앱 범위; SIEM/E2E/Release 인수가 아님  
PCAP: 변경/새 카빙 없음  
Rule: 변경/배포 없음  
Incident: 기존 사건 판정·AI 검토·미적용 후보·업무 보존  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

외부 skill·Starlette 재사용·KEV 사본의 출처/고정 commit/라이선스와 보류 후보는 [채택 문서](../../docs/04-deployment/EXTERNAL_RESOURCE_ADOPTION_2026-11-27.md)에 기록했다. 공개 참고자료는 현 자산 취약성·침해나 현재 수집의 실측 증거가 아니다. 모델·VMware·IDS/SIEM 고정 버전은 유지했다.

232개는 fixture 기반 구현 검사다. 최초 설명 문구 FAIL1건·lint2건·launcher 첫 bind 실패를 private runtime에 보존하고 최신 성공과 구분한다. [실행 기록](../../docs/04-deployment/SAFE_DEFAULTS_EXECUTION_2026-11-27.md)에 한계·원복·소유 프로세스 전환을 기록했다. 원본 JUnit/API body·상태 사본은 보호된 runtime에 두며 공개본에는 비밀 없는 요약·SHA만 포함한다.

[보존/이전 증거 확인](preservation-checks.json) · [외부 skill 취득](sharp-edges-acquisition.json) · [현 구현 pin](implementation-file-pins.json) · [artifact manifest](artifact-manifest.json)
