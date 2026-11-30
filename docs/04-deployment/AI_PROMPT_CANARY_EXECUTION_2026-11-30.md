# AI Prompt Canary 첫 구현과 ELK 종료 확인

2026-11-30 KST. [설계 범위](../03-design/AI_PROMPT_CANARY_V1_2026-11-30.md)와 [실측 증거](../../evidence/EV-AI-CANARY-001/metadata.md).

ELK 기존30분 실행창은 기한 도달로 종료됐고21:15:41 KST에 세 컨테이너 정상 정지를 확인했다. 별도 Docker inspect도 세 Running=false다. 볼륨·설정·heap2GiB·이미지와 과거 두 시각 초과 FAIL은 유지했다. 이번 Canary 작업 때문에 ELK 기한을 연장하지 않았다.

Track B 선행 착수는 이번 사용자 직접 지시에 따른 일정 변경이며 v2.0의 미완료 게이트를 PASS로 바꾸지 않는다. 요청별 합성 marker·system 주입·출력 차단·schema4 digest 감사·기존 relay/100136·조사 화면 명시 조회/접수·보고서 연결을 구현했다. 토큰은 프로세스 메모리에만 두고 감사/사용자 차단 응답에는 원문을 남기지 않는다.

합성 backend의 실제 ASGI chat에서 차단403/정상200을 대조했다. 이 시험은 실제 Qwen 추론이 아니다. 두 FINAL 감사를 SYNTHETIC으로 기존 Manager 큐에 전달했고 Canary1796040729.137723/100136의 실제 수신과 model_executed=false를 확인했다. standard8878은 같은 설정·기존 저장소·모델off로 재시작했으며 Canary 패널의 합성 표시→명시 접수→조사 업무→3980B 동일 보고서 다운로드를 CUA/API로 확인했다.

초기 UI 열기는 일반 수신 자료 검증기가 Canary shape를 거부했다. 기존 업무를 삭제/재접수하지 않고 고정 hash/사유/규칙/합성 표식을 확인하는 전용 분기를 추가해 같은 업무를 열었다. 기존50행은 보존하고 접수1행만 추가했다. 원천 NOT_VERIFIED·accepted=false·침해 UNRESOLVED·운영 승인 분리는 유지했다. 선행 테스트의 cursor provenance/legacy assembly 오류, test import/미래 시각 fixture 오류와 첫 화면 실패도 기록했다.

최신 고유 testcase 결과는 증거 summary.json을 따른다. 전체 묶음309 PASS/1 SKIP 후 추가 수정 영향196 PASS/1 SKIP은 중복 합산하지 않았다. Ruff·Node 구문 검사와 실제 화면/보고서 일치를 확인했다. 운영 Gateway의 canary flag는 아직 적용하지 않았고 승인 모델의 실제 Canary 포함 생성·유출/정상 대조는 미검증이다. 이것을 전체 Track B 인수로 표시하지 않는다.

다음 구현 묶음은 기존 소유 Gateway에 명시 flag를 활성화하고 승인 모델을 유지한 정상 chat의 canary 비노출/감사, 제한된 누출 시험 경계를 확인하는 일이다. 합성 시험 결과를 실제 모델 유출 증거로 바꾸지 않는다. 허니팟·Gingerbread Track A는 그 후 별도 미끼 응답 방식을 정해 진행한다. 신규 VM·망·자동 차단은 추가하지 않는다.
