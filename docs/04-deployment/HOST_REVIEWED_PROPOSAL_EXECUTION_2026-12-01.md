# 검토된 인증·웹 답의 플레이북 후보 연결

Status: PASS — 변경 소프트웨어와 기존 실제 인증 업무의 후보 생성·화면·보고서 범위. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

## 구현과 범위

기존 ObservationImprovementService는 Canary 이외 관측에 제품/버전·자산 영향 중심의 일반 문안을 사용했다. 인증·웹 source_scope별로 lesson/proposed_change/expected_result를 정리했다. 인증은 유효 분류와 활동 의도·침해, 수집 사본·원천 메시지·독립 요청의 차이를 명시한다. 웹은 HTTP200과 SQL 실행·서비스 침해를 분리하고 동일 요청의 서버/DB 근거가 없으면 미확인으로 남긴다.

기존 고정 플레이북04 path/SHA, 채택 초안·검토·질문2개·저장 답·업무 개정의 결속을 유지한다. 스키마·저장소·allowlist·생성 조건·모델/VMware/고정 버전을 변경하지 않는다. 기존 후보를 다시 쓰지 않으며 후보는 PROPOSAL_ONLY/applied=false다. 지식 승격·규칙 튜닝·조치 승인·운영 적용이 아니다. 고정 플레이북 본문도 이번에 바꾸지 않았다.

## 구현 묶음 후 확인

합성 controller→검토→저장 답→실제 임시 파일 store→미적용 후보의 인증·웹 두 경로를 추가했다. UNKNOWN 답 보존·입력 불변·중복 방지·개정 변경 후 STALE와 기존 파일 보존을 확인했다. 기존 관측/API/Canary/shell 포함 최종42 PASS/0 FAIL/0 SKIP, deprecation warning1. 소유 Python 두 파일 Ruff와 whitespace 검사는 통과했다. 이 fixture의 model proof는 합성이며 native 모델 실행 증거가 아니다.

소유 콘솔의 live handle을 확인한 뒤 stop-file로 정상 종료/exit0, 같은8878 loopback·설정·journal·model/ELK off로 표준 재실행했다. journal과 기존 후보2개의 사본을 먼저 확보했다. 새 트래픽·SSH·VM·모델/ELK 기동·규칙·방화벽 변경은0이다.

기존 실제 인증 업무2e236805-04ad-450c-94fb-2759323cb68b의 개정5에 채택된 실제 초안과 UNKNOWN 답2개가 이미 저장돼 있었다. API200/AVAILABLE와 실제 화면에서 그 답·고정 플레이북SHA를 읽고 명시적으로 후보1개를 생성했다. 새 질문·답·검토를 만들거나 답을 EVIDENCE_RECORDED로 승격하지 않았다.

후보ID e4020ff04e3c24966aa7f34b76f6eaffcbac3abdc728f398359432539c7eb2f0, CURRENT·PROPOSAL_ONLY·applied=false·침해UNRESOLVED·조치0을 화면과 실제 GET200/저장 JSON으로 확인했다. 전후 basis/질문은 동일하며 업무 journal 전체 bytes·이전 후보2개 bytes도 동일하다. 저장 후보는3개가 됐으며 새 파일은 정확히 이 후보1개다. 실제 작성자는 기존 LOCAL_SELF_REPORTED 검토자이며 이번 문구 개선을 새 사람 승인으로 표현하지 않는다.

화면의 ‘업무·질문·후보 보고서’ 버튼으로32712bytes를 내려받았다. SHA256 03f7d29bd90335b70ce01573198cfbda53a5e225a4d471bd7f6f0a5ab39230ef. 최초 원문 문장 비교는 Markdown 구두점 escape를 고려하지 않아 FAIL이었다. 같은 파일을 기존 _md로 비교해 문안·후보ID 포함을 확인했으며 재생성/재다운로드로 실패를 지우지 않았다. 해당 실패와 정정은 summary에 함께 남긴다.

## 남은 작업

웹 경로는 합성 통합 시험만 통과했고 native 후보 생성은 NOT VERIFIED다. 답/검토가 없는 새 업무에 후보를 억지로 만들지 않는다. 현재 reader UNAVAILABLE와 원천NOT_VERIFIED, 원 판정과 이전 FAIL, 정식 전체 게이트를 유지한다. 후보 문안은 향후 계획이며 실제 변경 효과·튜닝·E2E·릴리스 PASS의 근거가 아니다.

Evidence: [EV-INTEL-041](../../evidence/EV-INTEL-041/metadata.md). Git main / 기반fd4d4fb / 추가 커밋 이력 참조. 다음은 기존 후보의 문서 검토·실제 관제 조사 결과 반영이며 새 검증 프레임워크나 모델 재호출을 요구하지 않는다.
