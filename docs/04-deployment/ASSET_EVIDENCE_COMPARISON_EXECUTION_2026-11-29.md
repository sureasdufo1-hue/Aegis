# 등록 자산의 다중 CVE 근거 대조 전달

2026-11-29 KST. 승인 VMware·고정 제품/모델 버전을 유지하고 기존 표준8878 host 콘솔에 자산 근거 대조를 연결했다. [설계](../03-design/ASSET_EVIDENCE_COMPARISON_2026-11-29.md)와 [EV-INTEL-030](../../evidence/EV-INTEL-030/metadata.md)을 따른다. 원문 저장·재조회 인수를 새 선행 작업으로 만들지 않았다.

## 구현과 보존 경계

기존 등록 finding에서 명시 CVE만 선택하고 고정 KEV 등재를 먼저 표시한다. 최대16개를 같은 자산·원천 asset/run/SHA/CVE·binary package/architecture에 결속한다. 같은 원천은 한 번 읽어 메모리 SQLite를 재사용하며64MiB·관측512개 상한과 기존 읽기 전용 제한을 유지한다. 복수 관측은 AMBIGUOUS로 두며 관측 시각이 없으면 다른 시각으로 채우지 않는다.

원천 패키지/버전·관측 시각, 생산자 판정, KEV 등재, 같은 등록 자산의 수집 시점 정보, 부족한 근거와 조사 순서의 이유를 카드·별도 AI 주석·보고서에 연결했다. 버전은 문자열만 대조하며 순서·backport·CVE 적용 여부를 계산하지 않는다. 원 Heartbleed 경로·원 context/생산자 결과·보존 AI 초안/검토는 유지한다. 선택 주석의 실패는 해당 부분만 불가용으로 둔다.

새 주석은 APPLICATION_SOURCE_COMPARISON_ANNOTATION이며 NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT다. 기존 AI가 읽었다고 표시하지 않는다. 원본 보고서는 그대로 prefix로 보존하고 부록만 더한다. 명시 CVE가 없는 자산은 기존 화면/보고서 bytes를 유지한다.

## 실제 전달 결과

01:54:20Z의 실제 등록 상세/보고서 조회에서 Debian332개 중16개가 원천과 결속됐고316개 생략을 명시했다. 고정 KEV의 CVE-2014-0160을 첫 행에 표시했다. 선택 기록의 보존 binary version은3.0.22-1~deb12u2, 원 관측 시각은2026-11-22T00:01:33.362219Z였다. 출처 NOT_VERIFIED·현재 신원 NOT_VERIFIED·해당 자산 실행 정보 NOT_PROVIDED·영향 NOT_EVALUATED를 유지했다. 다른 Victim의 실행 근거를 Debian에 전이하지 않았다.

실제 화면에서 카드·원천/실행 정보 부족·생략 수를 확인했다. 기존 통합 보고서 버튼으로 받은82539B의 SHA는 `622fa78ddececfb550c5d1c38694efe6e8b6536423a4350608f7eca75d296e15`이며 API 보고서와 정확히 같았다. 이전71547B 전체가 새 보고서의 prefix였다. 브리핑 API의 별도 주석도 같은 비교 SHA `37181273b9070938d049abb9ceea3ba6af4c4b06baca22878df69d9e4f7c84ab`에 결속됐다.

soc-victim4428B·patch-demo-web3031B 보고서는 이전 bytes 그대로였고 세 자산의 원 context·기존 KEV/Heartbleed 결과·보존 AI 초안도 유지됐다.22개 journal 기록의 전체 bytes/SHA `b57942e5ec3310dd0c0cba444130342ea5df6029a91dda8dbeec9730c8f57f85`도 같았다. 새 모델 요청·검토 저장·운영 조치0이다.

## 확인과 한계

구현 묶음 후 전용4파일과 기존 영향7파일을 확인했다. 첫135개 수집 결과는133 passed/1 failed/1 skipped였다. 실패는 새 UI 시험이 기존 읽기 전용 근거 이동 버튼을 금지한 assertion이었다. 허용된 reference ID를 가진 이동 버튼만 인정하도록 시험을 바로잡은 뒤 해당 UI 파일21개가 통과했다. 중첩 실행은 합산하지 않는다. Windows symlink 권한에 따른 기존 skip1개는 미검증으로 남긴다.

node --check와 변경 Python 파일의 lint를 확인했다. app.py는 exact 편집 전 사본과 비교해 기존9개 lint 지적이 전후 동일했으며 전체 lint clean으로 표시하지 않는다. 실제 HTTP 소요 시간은 부하/성능 인수가 아니다. 기존 KEV 사본의 최신성·모든332개 평가·현재 Debian 신원/버전·CVE/패치/침해·새 모델 품질은 이번 결과의 범위 밖이다.

## Phase Result

Phase: 표준 관제의 자산 CVE 근거 대조 전달  
Status: PASS — 위 선택 자료·API/화면·보고서·보존 범위만.

### Completed

- 기존 등록 원천과 다중 CVE 대조를 연결하고 실제 카드·별도 브리핑 주석·동일 다운로드를 확인했다.
- 선택16/생략316·미확인 출처/현재 신원/실행 자료·생산자 판정과 영향 판정을 분리했다.

### Runtime Values

- 표준 실행 `scripts/run_soc_console.py`,127.0.0.1:8878; 모델 NOT_REQUESTED/started=false.
- VMware·세 zone·무L3 Sensor·제품/모델 고정 버전과 Wazuh 배포 경로 유지.

### Tests

- 최초133 passed/1 failed/1 skipped, 잘못된 UI assertion 수정 후 해당21개 통과. 중첩 합산 없음.
- 실제3자산 상세/보고서·별도 브리핑·브라우저 다운로드와 원 context/보고서/journal 보존.

### Evidence

- EV-INTEL-030의 공개 요약·소스 해시; raw DB/다운로드/시험 XML/사본은 private 보존.

### Issues

- Debian 현재 신원·실행 버전·CVE 영향은 미확인이다. 새 모델은 이 주석을 읽지 않았다.
- 전체 조사·튜닝·E2E·포트폴리오/Release 미인수와 이전 FAIL·skip 유지.

### Changes

- 기존 자산 registry/extractor의 별도 대조, bounded projector, 기존 API/UI/보고서 연결과 전용 시험.

### Git

Branch: main  
Commit: 이 문서·EV-INTEL-030을 포함한 자산 대조 기능 commit  
SHA: Git의 해당 commit 및 evidence의 exact source hash 목록으로 확인  
Push: 없음. 다른 누적 변경은 보존한다.

### Gate

Gate: 정식 원장14개  
Result: 기존10 PASS/4 BLOCKED 유지. 선택 기능 PASS를 전체 gate로 승격하지 않는다.

### Next Phase

기존 실제 웹·인증 조사/튜닝의 부족한 조건만 연결하고, 게시 교훈의 다음 조사 재사용과 실제 AI 호출 보호로 이어간다. 이미 확인한 PCAP·GUI·원문 저장 인수를 다시 선행하지 않는다.
