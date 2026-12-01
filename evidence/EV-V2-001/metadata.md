# EV-V2-001 — v2.0 보고서 정정과 기존 TLS Gateway 포트 실행

Date: 2026-11-30 KST. Scope: 보고서 생성·유한 TLS 검사 API 실행만. 전체 릴리스는 미확정이며 정식10 PASS/4 BLOCKED를 변경하지 않았다.

구현: 포트폴리오의 VMware 기준·원장14행 집계·IN PROGRESS 상태, 기존 Gateway의 명시적 loopback `--port`. 기본8080·TLS1.3·JWT·기존 모델 버전은 변경하지 않았다. 8080의 TNSLSNR.EXE는 조작하지 않았다.

합성 소프트웨어 시험: 보고서21건 및 Gateway 구성/포트21건 통과. Ruff4파일 통과. 과거·반복 시험 수를 더하지 않았다.

Native 입력: 합성 프롬프트2개를 실제 TLS1.3/CA·hostname 검증으로 localhost18080의 `/v1/prompt/inspect`에 전송했다. 기존 private trust를 재사용한 로컬 시험 신원이며 운영자/사람 신원 인수가 아니다. 모델·실제 개인정보·운영 Secret을 입력하지 않았다.

결과: 정상200/ALLOW, 주입403/BLOCK. 로컬 digest 감사6건이 생성됐으며 모두 backend_attempted=false·backend_response_received=false·model_executed=false다. [선별 결과](gateway-component.json)와 [해시 목록](artifact-manifest.json)을 참조한다. 키·JWT·원 응답/감사 본문은 공개하지 않았다.

이 결과의 PASS는 TLS 검사 API·로컬 감사의 한정 동작이다. chat 모델 호출·SIEM 전송·전 구간 backend 우회 방지·성능·전체 E2E의 PASS가 아니다. 전체 HTTP 시간은2378.671/2077.081ms로 기록됐고50ms 충족을 입증하지 않았다. Gateway 감사는 여전히 로컬 파일이며 SIEM 전달이 다음 실제 구현 항목이다.

실패 보존: 최초 잘못된 `/v1/inspect` 호출2건404·감사0·FAIL 영수증을 그대로 보존했다. 올바른 경로의 새 결과와 구분한다. 원 FAIL을 수정하지 않았다.

정리: 소유한 시험 CLI에 Ctrl+C, 세션 종료코드1,18080 리스너 부재를 관측했다. 감사 파일을 삭제하지 않았다. 기존 Wazuh·ELK·VM·방화벽·모델은 변경하지 않았다.

현재 작업·조사 근거의 상세 대응은 [v2.0 마감 기록](../../docs/05-testing/V2_RELEASE_CLOSURE_2026-11-30.md)을 따른다. 기만/AI Canary 구현은0이며 v3.0 일정으로 유지한다.
