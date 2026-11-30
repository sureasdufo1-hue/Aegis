# 저장 분석가 결론의 교대 연결

기존 검증된 WorkStore 단일 스냅샷에서 미종결 업무의 타임라인 LOCAL_TIMELINE_ASSESSMENT_ONLY/LOCAL_SELF_REPORTED 의견을 읽는다. 원천 사건 판정·AI 채택·업무 종결에서 로컬 의견을 만들지 않는다. 지원 판정과1~9개 근거 업무를 가진 저장 의견만 축약 표시한다.

교대 projection에는 verdict·scope·principal_trust·evidence_work_count·reassessed=false만 둔다. 상세 사유와 근거 ID는 기존 업무에서 연다. 원천/모델 호출·승인 요청·업무 변경은 없다. CURRENT 재검토나 증거 유효성 재인증이 아니다.

미종결 전체의 결론 기록/미기록 수를50행 표시 제한 전에 집계하고 기본 합성 제외·기존 채널 필터를 동일 적용한다. 무해/침해/승인 건수 집계를 만들지 않는다. UI는 불일치/누락된 새 누계를0으로 보정하지 않고 조회 실패로 표시한다. 미기록은 무해·침해 없음·조사 완료가 아니다.

각 카드와 교대 Markdown에 ‘저장된 로컬 결론·현재 재검토 아님’을 표시하고 판정 대상·근거·한계를 원 업무에서 보도록 연결한다. 텍스트는 textContent/기존 Markdown escape를 사용하며 새 API·저장 schema·원 판정 변경은 없다.
