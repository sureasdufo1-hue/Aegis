# 조사 후보 테스트의 소스 전달 정리

Status: PASS — 선택 테스트 재현성 범위. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

직전0f97416의 tests/test_host_reviewed_followup.py는 미등록 test_service_observation_work_api.service_row를 import했다. 작업 트리의42개 통과는 이 파일이 있는 환경의 결과였으며 커밋만으로 같은 테스트를 수집할 수 있다는 근거가 아니었다. 신규 host 테스트에 필요한 합성 입력을 명시해 이 의존성을 제거했다.

또한 직전42개 실행에 포함한 tests/test_observation_improvements_api.py 자체가 Git 미등록이었다. 이79줄 기존 파일을 읽어 합성 tmp_path 후보 저장·controller/API fixture·로컬 origin·중복·잘못된 개정/종류/적용 필드 거절·보고서·업무 불변을 시험함을 확인하고 전달에 포함했다. 실제 credentials·원문·네트워크/모델 호출을 추가하지 않는다. 이 파일의 테스트 helper는 이미 등록된 test_observation_briefing_api 등에만 의존한다.

## 실제 별도 소스 확인

기반0f97416의 git archive를 새 Temp 폴더에 풀고 위 두 테스트 파일만 적용했다. private runtime·작업 트리 app.py·미등록 fixture를 복사하지 않았다. 우선 신규 host2개 PASS, 이어 직전과 같은5파일42개가 42 PASS/0 FAIL/0 SKIP, 기존 TestClient deprecation warning1로 끝났다. 두 결과를44개로 합산하지 않는다. Python 패키지는 현재 host 환경을 공유했으므로 새 OS 설치 재현의 증거가 아니다.

신규 API 전달 파일은 CRLF로 시험한 뒤 LF로 정리했다. 전후 AST가 동일함을 확인하고 양쪽 SHA를 보존했다. 현재 두 소유 테스트의 Ruff·stage whitespace 검사도 확인한다. 이번 변경은 production 소스나 실행 중인 콘솔·VM·Wazuh·ELK·모델·규칙·방화벽·업무/후보를 변경하지 않는다. 이전 native 후보·FAIL·게이트를 유지한다.

원장·설정·보존 보고서의 반복 재조회나 새 검증 도구를 만들지 않았다. 선택 테스트가 현재 커밋의 기능을 재현하게 한 전달 수정이다. 전체 Core/AI 품질·관제 E2E·릴리스는 미완성이며 이42건으로 승격하지 않는다.

Evidence: [EV-REPO-036](../../evidence/EV-REPO-036/metadata.md). Git main / 기반0f97416 / 전달 커밋 이력 참조.
