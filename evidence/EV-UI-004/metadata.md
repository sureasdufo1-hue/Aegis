# EV-UI-004 — 실제 보존 사례의 조사 화면과 미확인 단계 표시

Evidence ID: EV-UI-004  
Requirement: 실측→조사 근거·보고서 연결, 현재/과거·미검증 상태 구분  
Design: Evidence Console / FRESH_SNORT_CASE_REVIEW_2026-11-25  
Implementation Phase: 자체 관제 콘솔의 제한 UI/조사 회귀  
Test: web-sql-20261125 / 실제 pin 재검증 API·CUA  
Scenario: 승인된 무해 HEAD 표식의 보존 사례  
Timestamp: API2026-11-25 22:39:08 KST / 최종 브라우저 query22:42:48 KST  
Component: 기존 FastAPI/vanilla JS, loopback8866/PID30020 관측  
Expected: 역사 사례4·선택경보6, 새14단계/보고서 표시, 현재 승격·원문 노출 금지  
Actual: API200·14단계·BENIGN·옛UTF8FAIL 보존·현재 해당문서 없음, 브라우저 같은 사례/원문digest/문서/PCAPhash와보고서 확인  
Result: PASS — 관측한 자체 UI/API 범위만  
PCAP/Rule: EV-PCAP-005 / EV-SNORT-010, 새 다운로드 미활성화  
Incident: EV-ANALYSIS-005 / web-sql-20261125  
ATT&CK: 단계11 미확인 / 공식 매핑 미인수  
Git Commit: 미커밋, 기준 main 3db8b8af434e824f664f72f4a31957a8afa9f00d

현재 collector의15분 구간·60초 유효기간·기존 reader 권한/검토기한은 유지했다. 보존 사례는 SourceAdmission/facts를 매 읽기마다 재검증하고 history에만 결합했다. Wazuh API를 재조회한 시각으로 원 source/receiver 시간을 갱신하지 않았다. 완결된 현재 제한 query의0은 해당 범위의 조회 결과일 뿐 전체 SIEM 무경보·센서 정상 인수가 아니다.

첫 브라우저 검사에서 frontend가 FAIL 이외의 모든 단계 상태를 `기존 관측 범위`로 표시함을 발견했다. 원 API의 단계11/13/14는 NOT VERIFIED였다. 상태 allowlist와 별도 라벨을 추가해 NOT VERIFIED=`미확인`, BLOCKED=`검증 대기`, FAIL=`과거 관측 FAIL`, HISTORICAL_SCOPE_ONLY=`기존 관측 범위`로 구분했고 알 수 없는 상태/PASS는 detail을 거부한다. 실제 화면에서11/13/14 미확인과12의 제한된 판정·규칙 대조·펼친 보고서를 재확인했다.

로컬 미리보기 교체 중 준비 명령의 인용 오류가 발생해 소유8866 프로세스만 잠시 종료됐다. 직접 작성한 새 실행 파일로 같은 포트에 복구한 뒤 API/브라우저를 확인했다. 기존8865·native Wazuh Dashboard·VM·IDS/SIEM 서비스는 변경하지 않았다. Raw 원본·private 경로는 API에 없으며 새 PCAP download URL은null, 기존 asset allowlist는 그대로다.

CUA 스크린샷은 대화 도구 출력에 표시했으며 로컬 JPEG 저장을 주장하지 않는다. 자체 UI004를 native Wazuh Dashboard 새 문서 GUI·전체 SIEM/ANALYSIS/TUNE/E2E/Release PASS로 대체하지 않는다.
