# 보존 관측의 검토 답변 → 미적용 개선 후보 실행

착수: 2026-11-28 KST. 실측·기록 완료: 2026-11-29 KST. private 작업 폴더와 [설계](../03-design/OBSERVATION_REVIEWED_FEEDBACK_2026-11-28.md)·[플레이북 보충04](../../playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md)의 파일명 날짜는 착수일이다. UTC `2026-11-28T15:13` 이후 확인은 KST 11월29일에 해당한다.

[B 실행](OBSERVATION_INTELLIGENCE_EXECUTION_2026-11-28.md)의 실제 AI 초안·로컬 ACCEPT·저장된 UNKNOWN 답2개를 재사용해 묶음C의 PLAYBOOK_UPDATE 후보와 보고서·후속 요약을 연결했다. 증거 묶음은 [EV-INTEL-019](../../evidence/EV-INTEL-019/metadata.md)다.

PASS는 아래 관측1건의 미적용 후보·보존·API/UI 경로와240개 영향 검사 범위에 한정한다. 정식 gate는 기존9 PASS / 5 BLOCKED를 유지하며 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다. 후보 생성은 운영 적용·튜닝·재시험 성공·지식 승격이 아니다.

## 실제 후보 생성과 중복 방지

CUA의 preview8879 업무 화면에서 보존 업무 `50b41d07-a8ae-4058-805e-4ccac64b38cb`의 저장된 UNKNOWN 답2개를 읽고 후보를1건 명시적으로 생성했다. 관측은 `obs-01fd838a23f342fa9d15c14dbd1ba872d33d6200121627729b521e4e3db59739`이며 work revision2를 유지했다.

| 항목 | 실제 결과 |
|---|---|
| kind/status | PLAYBOOK_UPDATE / PROPOSAL_ONLY |
| 적용 | applied=false |
| 원천·판정 | source_origin=NOT_VERIFIED, accepted=false, incident=UNRESOLVED |
| 현재 결속 표시 | basis AVAILABLE, candidate CURRENT. 현재 보존 개정·근거 일치이며 원천 승인/현재 신원 증명이 아님 |
| 저장 답 | UNKNOWN2개. 부족한 신원·원천/영향 근거를 확정 판정으로 바꾸지 않음 |
| 같은 POST 재요청 | HTTP200, 같은 후보1건·같은 JSON bytes 유지 |
| 업무 원장 | 추가 개정0; 기존 revision2와 질문/검토 유지 |
| 모델·운영 조치 | 신규 모델 요청0, 조치0 |

후보 ID는 `d8e9953aed589c3febec8e6b1129c12b90b52b6db4941c351e6d0d6c92f3c1fa`, basis SHA-256은 `4c3a2f33b24df66858048a03715351d3e424a2fc1781b06d000a06479798e54a`다. 저장 JSON bytes의 SHA-256은 `b24335ce6843c25563d7c0d4a8581d3b8277767d26b10853c7c4e506943e111f`다. candidate ID와 파일 bytes hash의 의미를 구분한다.

후보는 접수 source context·인텔리전스·원 draft/input/runtime proof·현재 로컬 review·질문 basis·저장 답·생성 당시 work revision·고정 플레이북 SHA에 결속했다. 임의 문안·경로·적용 승인을 HTTP로 받지 않는다. 정상 INFO metadata와 PCAP 직접 확인을 구분하라는 B의 수정 의견을 원 draft와 별도로 보존했다. 기존 모델을 다시 호출하거나 수정 의견으로 원문을 덮어쓰지 않았다.

## 보고서와 고정 플레이북

브라우저 다운로드 보고서는14933B이며 API UTF-8와 동일했다. SHA-256은 `6be6554f5196ded53daa66e371f423f16a7b6f976ccd42819515cdba71269b45`다.

기존 B 보고서13395B가 새 보고서의 exact prefix인 것을 확인했다. 원 B 보고서 SHA-256 `1fcf50376611397d982db8a741ccc0766ed7783d9e18e5addb9e00f9d0402119`의 내용 뒤에 후보 부록을 붙였으며 원 초안·별도 검토·질문 답을 수정하지 않았다.

고정 보충04는 브라우저 다운로드와 저장소 원문 bytes가 동일했고 SHA-256은 `6a892e30af61ac9a54caffd229cc888b4bb17df09132e927a321752ec30a9ba6`다. route는 `04-observation-reviewed-followup`이다. 기존 플레이북을 교체하지 않았으며 이 새 파일을 지식으로 등록하거나 서비스 운영에 적용하지 않았다.

## 표준8878 재시작과 화면

preview 확인 뒤 모델 옵션 없는 [표준 host 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)을 main8878 PID6868로 다시 실행했다. API5개에서 후보·보고서·같은 B draft/ACCEPT·저장 후속 요약을 확인했다. candidate1건과 보고서 SHA·work revision2가 유지됐고 bootstrap은 model NOT_REQUESTED, model_started=false, ai_generation_enabled=false였다.

최종 runtime 기록은 localhost8878 PID6868만 표시했고11434/8879 listener0, Ollama process0이었다. C를 위해 새 모델·공격 트래픽·VM/게스트 실행을 하지 않았다.

CUA main 대시보드에서도 저장 질문4개·UNKNOWN3개·EVIDENCE_RECORDED1개·미적용 관측 후보1개를 확인하고 해당 사용자 탭을 유지했다. 이 집계는 열린 업무의 **저장 상태**다. 질문4개는 현재 관측의 새 질문4개나 프로젝트 경보 수가 아니다. EVIDENCE_RECORDED1개도 현재 관측의 영향·검증 성공을 증명하지 않는다.

summary의 scope는 LOCAL_INVESTIGATION_FOLLOWUP_ONLY, question scope는 SAVED_ANSWERS_NOT_CURRENT_REVIEW_ATTESTATION, candidate scope는 RETAINED_OBSERVATION_CANDIDATES_ONLY다. 현재 AI 검토·원천을 재확인한 집계나 운영 적용 효과로 표시하지 않았다. 다른 case 후보를 관측 후보 수에 섞지 않았다.

## 검사와 초기 오류 보존

| 기록 | 실제 결과와 범위 |
|---|---|
| 최초 시험 호출 | 잘못된 파일명을 지정해 수집0·ERROR, 0.04초. 시험 본문이 실행되지 않았으므로 제품 FAIL로 집계하지 않음. 원 출력 보존 |
| 수정한 묶음 시험 | 240 passed / 0 failed, 16.71초. 관련 domain/store·API·UI·기존 영향 범위 |
| JS 선행 구문 확인 | 초기 괄호 오류를 수정한 후 node 구문 검사2개 exit0. 초기 오류를 숨기지 않음 |
| 선택 파일 lint | 첫6개 finding을 수정한 뒤 All checks passed |
| app 기존 lint | 복구 사본과 현재 파일의 Ruff code/message 다중집합이 동일한9개임을 후행 대조. 신규 finding0 |

240개 영향 검사는 합성 fixture/경계 확인이며 위 실제 CUA·후보·다운로드·재시작 결과와 구분한다. 수집 오류나 수정 전 lint를 원천/게이트 실패로 혼합하지 않으며 이전 프로젝트 FAIL도 지우지 않는다. 선택 파일 clean을 저장소 전체 lint clean으로 확대하지 않는다.

## 원본과 권한 보존

`2026-11-28T15:14:37.096033Z`의 최종 보존 기록에서 보호13파일 SHA가 동일했다. 범위는 승인 모델 lock, 정식 gate, work journal 전체, 기존 사건/자산 AI reviews, EV-INTEL-018의5파일, B의 원 draft/state/reviews3파일이다.

work journal 전체13records는 bytes 동일했고 C에서 업무 개정을 추가하지 않았다. B의 기존 ACCEPT·원 초안·상태와 이전 업무/FAIL을 후보 생성 때문에 수정하지 않았다. stage/commit/push는0이다.

후보의 상태는 계속 PROPOSAL_ONLY·applied=false·source NOT_VERIFIED이며 actions_created=0, approval_requests=[], case_verdict_changed=false, knowledge_promoted=false, counts_as_accepted_alert=false, incident_verdict=UNRESOLVED다. 새 모델·공격·VM 실행·원문 저장/재조회 인수·규칙 운영 적용·새 재시험·지식 등록은0이다. 승인 VMware 구조·고정 버전과 기존 정식 gate9/5는 그대로다.

이 결과는 선택 보호 파일과 대표 경로의 확인이며 전체 저장소 무결성·모든 자산 영향·미완료 gate의 인수가 아니다.

## 선택 영수증 고정

원 후보·보고서·응답은 private 영역에 보존하고 공개 문서에는 선택 이름·hash만 기록한다. credentials나 운영자 private 경로/설정 원문을 복사하지 않았다.

| 영수증 이름 | SHA-256 |
|---|---|
| native-acceptance.private.json | `787103c5590ce0d9a136d4659115a753d99c0e41cfa9478bbbc9a76739f7e474` |
| preservation-final.private.json | `b0165a98a138cde4b4b71ecca35d3cc8d061fc54fed22df1ee6d8d88bc997a76` |
| runtime-final.private.json | `786acdd245a52ef5816638196a58e071424e8accdffde19265f79884ac96561d` |
| standard-candidates.private.json | `9b95ad3c86a0bd7d9a9b527de5c50e0adcb769e17791cba6b4c0da97a3efc156` |
| standard-report.private.json | `b6e8e9171e02c56ab0ce6a2e81607b8a34c5ac989492e79657f4793c28f9e66b` |
| standard-summary.private.json | `dcc8c56035bd927e01fe137f2117eacf43fc53ccf10b7ebb3e341e9813269050` |
| tests-initial.private.txt | `911cef9de44737eb7a02ffb5ad8e4019c16987dd47214788420be4a15731bad9` |
| tests-bundle-01.private.txt | `3253179e1f80b32264f8a56bbf0bb8b8e70483ffb0b5a5cd637c3d13d5064da8` |
| lint-final.private.txt | `a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0` |

## 운영과 원복

표준 host 설정의 선택 observation_feedback_directory만 전용 관측 후보 저장소로 사용한다. 기본 null·기동 모델0·서버 측 등록 관측 ID 범위·strict3키 POST를 유지한다. 문제가 생기면 선택 연결을 해제해 Core·기존 업무/초안/검토/질문을 유지하고 후보 파일을 삭제하지 않는다. 이전 launcher로 돌아갈 때도 정확한 소유 PID·listener를 확인하고 같은 private 자료를 사용한다. 후보 생성 취소를 모델/VM/volume/원장 삭제나 권한 완화로 구현하지 않는다.

## Phase Result

Phase: 묶음C — 저장된 검토 답변의 PLAYBOOK_UPDATE 후보·보고서·업무 요약 연결  
Status: PASS — 관측1건의 명시 후보/중복/보존/API/UI와240개 영향 검사 범위만.

### Completed

- 현재 같은 ACCEPT와 UNKNOWN 답2개를 미적용 후보1건으로 명시 연결하고 동일 POST 중복 방지를 확인했다.
- B 보고서13395B exact prefix·고정 보충04·다운로드/API 동일·모델 없는 표준8878 재시작과 화면 요약을 확인했다.
- 보호13파일과 journal13records를 동일하게 보존했고 새 업무 개정·모델/조치·운영 적용은 만들지 않았다.

### Runtime Values

- 표준 localhost8878 PID6868, model NOT_REQUESTED/started=false. 11434/8879 listener0, Ollama process0.
- work revision2, candidate1 PROPOSAL_ONLY/applied=false/NOT_VERIFIED, 보고서14933B.
- 열린 업무 저장 질문4개: UNKNOWN3/EVIDENCE_RECORDED1. 현재 원천/AI 검토를 재확인한 집계가 아님.

### Tests

- 최초 파일 지정 오류는 수집0/ERROR로 보존. 수정 후240 PASS/0 FAIL·16.71초, JS 구문 검사2개 exit0.
- 선택 lint6개 수정 후 clean. app 복구 사본/현재 Ruff code·message9개가 동일하며 신규 finding0이다.
- 실제 CUA 후보 생성·중복 POST·보고서/플레이북 다운로드·표준 프로세스 복원과 요약 표시를 별도 확인했다.

### Evidence

- EV-INTEL-019 및 위 선택 영수증·candidate/basis/file/report/playbook hash. 원문과 민감 설정은 private 보존.

### Issues

- 원천 실측 승인·현재 자산 신원/침해·운영 적용·튜닝 효과·새 재시험·지식 승격은 이번 결과가 아니다.
- 기존5 BLOCKED gate·이전 FAIL과 app 기존 lint9개를 유지한다. 전체 release 인수나 저장소 전체 lint clean을 주장하지 않는다.

### Changes

- 관측 개선 domain/store·strict API·고정 보충·후속 요약/보고서·UI·선택 bootstrap 구성과 영향 시험. 이 기록 단계에서는 이 문서만 추가했다.

### Git

Branch: main  
Commit/SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`  
새 stage/commit/push 없음.

### Gate

Gate: 대표 관측 개선 후보의 한정 기능 확인; 정식 gate 원장 변경 없음.  
Result: 기존9 PASS / 5 BLOCKED 유지. 전체 프로젝트 IMPLEMENTATION IN PROGRESS.

### Next Phase

새 기능 확장에 앞서 남은 SIEM 화면·Analysis·Tuning·E2E·Portfolio5개 gate의 기존 실측과 실제 미완성 부분을 항목별로 연결한다. 최신 관측으로 뒷받침할 수 있는 범위만 닫고 부족한 구현·근거를 구분한다. 후보를 만들었다는 이유로 gate를 통과시키거나 새 검증 도구/원문 재조회 인수를 선행 조건으로 늘리지 않는다.
