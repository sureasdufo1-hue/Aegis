# Canary AI 브리핑 구현·실제 생성 기록

Status: **FAIL — 실제 생성 질문 품질**. 구현·검토·보고서·종료 경로의 제한 확인과 답변 품질을 구분한다. 전체 프로젝트 완료나 기존 게이트 승격이 아니다.

## 구현

[전용 계약](../03-design/AI_CANARY_BRIEFING_2026-11-30.md)을 기존 관측 브리핑 서비스에 연결했다. 새 인프라·모델·프런트엔드 경로를 추가하지 않았다. prompt-engineer 스킬의 구조화 출력·근거 ID·실제 사례 평가 방식을 적용했다.

변경 전 console 설정·55건 work journal·기존 AI review 디렉터리를 `runtime/ai-canary-briefing-2026-11-30/`에 복구 사본으로 보존했다. 해당 private 디렉터리는 저장소에 커밋하지 않는다.

## 실제 수행

- 대상 업무: `4530f2e9-048a-41b8-9db6-fddf3fb061f5`, O1 보존 Manager 경보 `1796044330.145955`, Wazuh100136. 원천 NOT_VERIFIED·침해 UNRESOLVED 유지.
- 표준 CLI + 고정 Qwen2.5 7B Q4_K_M/8K·Ollama0.33.3. 모델/실행 파일/manifest SHA를 기존 승인 lock과 확인했다.
- 2026-11-30 22:45:03~22:50:56 KST 소유 세션, 실제 생성 **1회**, 재시도0·추가 다운로드0. ELK는 이전 실행창 종료 후 계속 중지 상태였으므로 ELK 부하 성능 검증이 아니다.
- 생성 시각 22:48:09 KST. 원천 선택 요약과 O1 인용은 유지됐지만 두 질문은 동사·키워드를 슬래시로 나열한 비문이었다. 한국어 조사 질문의 사용 가능성 **FAIL**.
- 22:50:05 KST 브라우저에서 `REJECT`·`LOCAL_SELF_REPORTED` 검토와 사유를 저장했다. draft 원문을 수정 의견으로 덮어쓰지 않았다.
- 실제 UI에서 업무·AI 보고서 12,452B를 내려받아 기각·비문 사유가 포함됨을 확인했다. 조치0·승인요청0.
- stop-file로 CLI exit0, 소유 모델 자식0·잔여 listener0 확인. Ollama 프로세스 exit1은 소유 종료 기록이며 출력 품질 PASS와 무관하다. 이후 표준 model-off 콘솔8878 복귀, 저장 초안 REJECTED 재조회·생성 비활성 확인.

## 시험·보존

최초 로컬 시험은 1 FAIL/84 PASS였다. 무관한 질문의 이유에만 ‘비밀’을 넣어 역할 검사를 통과한 결함을 수정했다. 최종 영향 시험 87 PASS·0 FAIL·0 SKIP(2 warnings), Ruff 통과. 이 합성 시험 결과는 실제 모델 질문 품질 FAIL을 대체하지 않는다.

native 측정: 전체90.050초, 로딩4.320초, 프롬프트47.077초/1,396토큰, 생성38.633초/223토큰. 단일 요청의 런타임 보고이며 냉기동 분류·SLA·성능 개선 PASS를 부여하지 않는다.

55건 journal 바이트 불변. 기존 FAIL과 EV-AI-CANARY-005의 당시 미구현 기록을 보존했다. `evidence/runtime-gates.json` SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7` 불변. Wazuh3종은 실행, ELK3종은 중지 유지.

Evidence: [EV-AI-CANARY-006](../../evidence/EV-AI-CANARY-006/metadata.md). 다음은 질문 생성 제약을 자연스러운 한국어와 정합화하는 수정이다. 기존 기각 기록은 보존한다.
