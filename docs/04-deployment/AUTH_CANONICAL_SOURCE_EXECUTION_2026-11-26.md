# 인증 트래픽 빈도 규칙의 저장소 반영

Date:2026-11-26KST. Status:**PASS — canonical source 수정만**.

[REPO028](../../evidence/EV-REPO-028/metadata.md)에서 저장소 `9020-auth-bruteforce.rules`를 고정 native 검사 후보의 정확한1,161B/`4d98…`로 교체했다. 원1,278B/`9c537…`와 diff를 private 사본으로 보존했다. 두 SID·매칭 조건은 그대로이며 rev3·misc-activity·패킷/요청 빈도 메시지로 바꾸고 자동 T1110/Credential Access 선언을 제거했다.

5개 새 actual-source 회귀를 포함한85개 로컬 검사, 정적 SID source49개·Ruff·Git 필터 byte 보존을 확인했다. 새 테스트는 private runtime 자료를 요구하지 않으며 catalog의 SOURCE_ONLY와 live 정보 없음도 확인한다. 최초 공백 비교 실패를 포함한 전체 결과·정확한 snapshot·Git·gate는 [Phase Result](../../evidence/EV-REPO-028/metadata.md)에 연결했다. 기존SURI016 native14/고정12의 근거는 역사 검증이며 이번 새 native 실행은0이다.

운영374B/`43a38d…`는 [HOST031](../../evidence/EV-HOST-031/metadata.md)의 마지막 실측이다. 이번 copy에는 guest 접근·서비스 제어·배포가 없고, 저장소1161B·저장소 전환 전1278B·운영374B를 원복에 혼용하지 않는다. 실제 Root admission/core/operator·primary Ref·시작 준비/재조정·fresh VALIDATION 사본/자원 및 제한 배포·원 EVE/Wazuh는 남아 있다. **IMPLEMENTATION IN PROGRESS**.
