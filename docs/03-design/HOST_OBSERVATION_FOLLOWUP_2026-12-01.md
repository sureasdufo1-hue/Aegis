# 보존 호스트 관측의 후속 조사 안내

등록된 Agent002/soc-victim·soc-wazuh-manager의 고정 인증/웹 metadata를 기존 후속 조사 projection에 연결한다. 현재 reader 만료는 조사 안내 전체를 지우는 이유가 되지 않으며, 현재 원천 연결과 보존된 문맥은 별도 표시한다.

인증은 auth.log/sshd·기존 RULE_OUTCOMES의 규칙/숫자 level/분류 주체가 모두 맞을 때만 상세 안내한다. 인증 성공·실패 분류와 활동 의도·침해 판정을 분리하고, 로그 메시지·수집 사본·비밀번호 호출·상관 경보 수를 구분한다. 웹은 journald/soc-lab-python-http·100130/3·GET 또는 HEAD·유효 숫자 응답 코드에 한정한다. HTTP200은 SQL 실행·침해의 증거가 아니며 같은 요청의 서버/DB 근거가 없으면 미확인을 유지한다.

CURRENT도 SOURCE_REVIEW이며 STALE/UNAVAILABLE는 UNAVAILABLE를 유지한다. 일반 사건·자산·Canary 경로는 유지한다. 출력은 순수 읽기 projection이며 후보 등록·모델 요청·자동 조치·원 판정 변경·재시험 실행이 없다. 기존 UI의 ‘다음 작업에 입력’은 저장 전 문구만 추가하며 별도 사유/작성자와 함께 명시 저장한다. 미래 수용 기준은 PLANNING_ONLY/results_available=false다.
