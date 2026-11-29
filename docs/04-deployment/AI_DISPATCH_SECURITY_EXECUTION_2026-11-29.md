# 실제 AI 호출 보호와 검토 교훈 입력 전달

2026-11-29 KST. 사용자가 [ADR-020 A안](../02-architecture/ADR-020-AI-INSPECTION-POLICY.md)과 새 교훈의 등록 시점부터30일 유효기간을 명시 선택했다. 승인 VMware·Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·제품 pin·원천/사건 판정·AI 검토·운영 승인 경계를 유지했다. [EV-INTEL-031](../../evidence/EV-INTEL-031/metadata.md)을 따른다.

## 구현된 경계

사건·자산·관측 브리핑은 같은 payload builder를 사용해 SYSTEM·schema·prompt까지 cache head/sequence·inflight·기존 초안을 바꾸기 전에 검사한다. 실제 generator와 owned transport도 budget 예약·기록·전송 전에 재검사한다. NFKC/zero-width·bounded JSON leaf/URL/Base64/hex 검사 복사본은 실제 payload나 이미 확정된 hash를 몰래 바꾸지 않는다. 정상 payload·기존 model_info는 유지한다.

입력 거부는 typed403·NOT_DISPATCHED/모델false/예산0으로 분리하고 기존 검토·파일을 유지한다. 최종 template가 달라졌다면 과거 ACCEPT를 current로 보이지 않는다. UI는 같은 input SHA·실제 무전송일 때만 이전 화면/질문을 복원한다. 출력은 완료/신원 확인 여부를 구분하고 첫 response 기록/반환 전에 검사한다. 검사 실패는 원문·unsafe 예외를 반사하거나 retry/fallback하지 않는다.

승인6PII·20Secret의 deterministic 구성요소는 지원 형식·Luhn/생년월일/명시 맥락·겹친 span과 반복 위치를 구분한다. Secret은 BLOCK, PII는5건 이상 BLOCK/1~4건 MASK다. 선택 AES-GCM vault는 암호화된 메모리 매핑만 유지한다. 원문 복원 인증·NER·모든 외부 형식은 별도다. **실제 masked prepared/전송 pipeline은 아직 미구현**이므로 현재 생성 경로에서 MASK가 필요하면 `DLP_MASK_PREPARATION_REQUIRED`로 무전송 중단한다. 이를 PII 정책을 모두 BLOCK으로 바꾼 것으로 해석하지 않는다.

새 owned 영수증 schema_version2는 요청 JSON body encoder의 bytes/SHA와 응답 재인코딩의 bytes/SHA·고정 검사 metadata만 저장한다. 응답 hash는 HTTP wire bytes hash가 아니다. 옛 raw 영수증/FAIL은 그대로 보존한다. 보안 주석은 기존 draft/hash/검토 밖의 process metadata이며 보고서 전체 뒤에 부록으로 붙인다. 이 주석을 영속 SIEM/WORM 감사로 표현하지 않는다.

## 교훈의 등록과 선택

[검토 기록](../ai/OBSERVATION_KNOWLEDGE_REVIEW_2026-11-29.md)의 새1문서·독립 publication은02:39:33.839903Z부터12월29일 같은 시각까지30일 유효하다. APPROVED는 Codex LOCAL_SELF_REPORTED 문안 검토·사용자 위임이며 사람 인증·원천·운영 승인이 아니다. 기존2문서/catalog와 원근거4개를 보존했다.

trusted selector의 기본값은None이다. 명시한 auth5760 업무·범위·문서 pin·검토·기간이 맞을 때만 D1을 새 준비본에 넣는다. 다른 업무/기간/불가용은 기존 준비를 빈 지식으로 덮지 않는다. 현재 운영 controller의 선택은 자동 변경하지 않았다.

실제 보존 auth 업무 `2e236805-04ad-450c-94fb-2759323cb68b`에서 기본 input SHA `50ce2619dd5e7285072ad72dacd005229ac0339720887bcb35715c20dd61a370`는 그대로였고, 별도 명시 선택 입력은 `372e751e3a5d621dd57d29749a1bbfa51b202fa327be6e21660f4fea3e7e8b4c`였다. O1 사실·원 context를 바꾸지 않고 O1/A1/R1/R2/R3/D1/H1을 연결해 최종 preflight ALLOW를 확인했다.

## 실제 모델1회·전달 결과

위 별도 준비본으로 고정 모델을 최대1회 호출했다. 새 설치/pull·retry0, 기존 앱 cache/검토/업무 변경0이다. 요청 body22735B/SHA `f3b6cfa90b0d9ca6d38c7ada932d2d1cb9f84d89c65c0de03b4df3dff45036e9`는 최종 builder/encoder에서 같은 bytes로 재현됐다. 실제 request897B/response925B 파일은 원문 대신 schema2 metadata였고 정상 compact 출력은 검사·원천 역할/한국어 계약을 통과했다.

새 출력은 [별도 검증 artifact](../../evidence/EV-INTEL-031/native-validated-briefing.json)이며 기존 앱 초안을 덮거나 ACCEPT하지 않았다. 요약·첫 질문은 서버 제공 선택이고 추가 질문은 모델 작성이다. D1은 입력에 있지만 출력 인용은O1/A1/H1뿐이다. D1 인용·분석 기여·원천 사실/침해·범용 품질을 확인했다고 표시하지 않는다.

지연은238340.1927ms였다. 이는 이 보존 입력의1회 결과이며 TC-E2E-001의 같은run15초 시험/성능 인수로 전용하지 않는다. 소유 server24656의 exit1·cache 보존·11434 listener 없음과 원 environment 복귀를 확인했다. 정상 exit0 또는 전체 운영 DR 인수는 주장하지 않는다. native 이후 `re.I`→같은 `re.IGNORECASE` 표기만 정정했고 이전 source bytes도 private 보존했다.

표준8878의 정확한 소유 PID14668만 종료하고 같은 private 설정으로 재기동했다. 모델은 NOT_REQUESTED/started=false이며 실제 bootstrap·자산 보고서·기존 auth 초안·업무가 HTTP200이었다. 기존8업무·22개 journal과 보호파일11개의 bytes는 같았다. 자산 보고서82539B/SHA `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`도 동일했다. 실제 브라우저에서 과거 로컬 ACCEPT·원천/운영 승인 분리와 생성 비활성·오류0을 확인했다. 신규 차단 패널의 동작은 합성 서비스/API/DOM 회귀 범위다.

이후 Git index만 분리한 소스 전달 확인에서 기존 합성 시험 helper 누락1건과 Windows cache 경로 실패1건을 발견했다. helper를 포함하고, 실제165자 디렉터리에서 기존268자 임시경로의 생성 실패/독립207자 임시경로의 생성 성공을 확인했다. 초안 임시명만 같은 디렉터리의 `.obs-UUID.tmp`로 줄였다. 최종 초안 이름·hash·O_EXCL·잠금·identity·fsync·원자적 교체는 유지했고 OS 설정은 바꾸지 않았다. 분리 소스의 새8시험 파일162개가 통과했다. 불변 파일 충돌·교체 실패 시 원본 및 잔여 파일 보호도 포함한다. 이 결과를 앞선416개와 합산하지 않는다.

cache 수정 반영을 위해 정확한 소유 PID15328만 같은 설정으로 재기동했다. 03:16:02Z에 bootstrap·자산 보고서·기존 auth 초안·업무 HTTP200, 기존 bootstrap/보고서·보호11파일 bytes 일치와8업무를 재확인했다. 새 모델 요청·검토 변경은0이다. native1회는 이 임시명 수정 이전이며 당시 별도 무cache 준비본의 호출이었다. 최종 payload builder와 원천·출력 계약은 같고 추가 추론은 하지 않았다.

## Phase Result

Phase: 실제 AI 호출 검사·digest-only 기록·명시 교훈 준비 전달  
Status: PASS — 위 한정 구성요소/실제1회/기존 보존 범위만.

### Completed

- 사용자 승인 기준을 정합화하고 입력 전 검사·출력 검사·무전송 시 cache/검토 보존·별도 UI/보고서를 연결했다.
- 새 교훈1문서의30일 등록과 실제 보존 업무의 별도 준비본·native1회 전달을 확인했다.

### Runtime Values

- 기본 표준127.0.0.1:8878/현재 PID20568·모델 비활성. 별도 native server24656 종료·11434 listener 없음.
- 기존 `.28/.29` reader/2026-11-30T00:00Z 검토 종료·VMware·모델/제품 pin 유지.

### Tests

- 최종416 passed/skip0. 후속35/86은 중첩 확인이며 합산하지 않는다. 첫408 passed/4 failures/4 setup·teardown errors를 보존했다.
- 최종 분리 소스162 passed/skip0. 앞선 분리 소스의 collection error1건 및159개 중 failure1건도 원 XML/해시로 보존했다.
- 실제 URL leaf decoding 우회를 수정했다. email 구분자·Windows의 긴 pytest ID·바뀐 template에서 과거 ACCEPT를 current로 기대한 시험은 제품 경계를 약화하지 않고 정정했다.
- 새/변경 Python lint와 JS 구문 통과; app.py의 기존9개 지적은 별도다. native/실제 API/UI 확인은 위 범위다.

### Evidence

- EV-INTEL-031 공개 요약·source hash·compact 출력, 새 지식 검토/publication. 원 XML·사본·native SDK 영수증은 private 보존.

### Issues

- 실제 MASK 준비/전송 왕복·복원 인증·NER·의미 유사도·인라인 gateway/우회 방지·영속 SIEM 감사·전체 모델 품질/성능은 미인수다.
- 현재 운영 controller의 D1 선택·새 출력 채택/보고서는 미적용이며 과거 입력/검토를 유지한다. 전체 gate와 이전 FAIL은 별도다.

### Changes

- 공통 검사/민감 검사·세 generator/general provider/owned trace, 서비스 preflight·typed403·UI/보고서와 optional 지식 selector, 독립 publication·회귀·승인 문서 정합화.

### Git

Branch: main  
Commit: 이 실행 문서·EV-INTEL-031을 포함한 기능 commit  
SHA: Git의 해당 commit 및 exact source-hashes.json 참조  
Push: 없음. 무관한 기존 변경과 모든 private 원본은 보존한다.

### Gate

Gate: 정식 원장14개  
Result:10 PASS/4 BLOCKED 유지. 이번 구성요소를 전체 AI gateway/DLP/E2E/Release 완료로 승격하지 않는다.

### Next Phase

실제 전송 준비 단계의 PII MASK·schema/선택지·새 fingerprint 결속과 지식 선택의 운영 흐름을 마무리한다. 이후 실제 출력 인용·검토·보고서에 연결하며 기존 원문 저장 인수나 과거 PCAP/GUI 시험을 반복 선행하지 않는다.
