# 관련 등록 업무 탐색 전달

기존 [조사 타임라인](../../dashboard/static/investigation-work.js)에 읽기 탐색을 연결했다. [설계](../03-design/REGISTERED_WORK_RELATED_NAVIGATION_2026-11-29.md)·[EV-INTEL-038](../../evidence/EV-INTEL-038/metadata.md)을 따른다. 새 조회·저장소·모델 입력·자동 사건 병합은 없다.

관련 값/전체/같은 출처 필터는 기존 등록 업무만 다룬다. src↔src·dst↔dst·agent↔agent 주소의 정확한 일치, 명시된 같은 출처 안의 규칙/SID·rev 일치를 근거로 표시한다. SSH 계정 SHA 가명은 같은 auth 원천/Agent/decoder와 명시 분류가 있을 때만 비교한다. 누락을 wildcard로 취급하지 않으며 주소 일치를 같은 신원·공격으로 표시하지 않는다.

탐색 구역은 CLOSED의 편집 불가 fieldset 밖에 있다. 필터는 읽기 목록만 바꾸고 질문·업무 폼·비교 선택/메모를 유지한다. 업무 이동은 기존 open/GET 경로를 사용하며 미저장 입력·진행 중 저장·개정/맥락 변경을 다시 확인한다. 분석가 결론·AI 검토·조치 승인을 대신하지 않는다.

## 실제 확인

- 영향73 PASS: 합성 Node/DOM과 기존 타임라인의 선택·보존·API 회귀다.
- 실제 표준8878/IAB에서 SYN 업무 `58be8912-7ab2-424d-a59c-386730ecbd5d`의 CLOSED/개정5를 열었다. 관련 값5·다른 전체9·명시 출처0을 확인했다. 출처 누락의0건에는 안전/관련 사건 없음 판정을 붙이지 않았다.
- 같은 탐색 구역에서 웹 업무 `ff905cba-82d0-484b-8ea5-4ad50f079db3`의 CLOSED/개정3으로 이동했다. 첫 접근의 stale AX node는 최신 화면에서 다시 찾았으며 쓰기를 반복하지 않았다. 생성한 확인 탭은 닫았다.
- 업무 journal131172B/SHA `9b44c19f0ab2c0c938082c878501b39de8f08a43d1a90bfa811de2fedab2e406`와 기존 보고서/검토/판정을 유지했다. 실제 UI에서 폼 입력·저장·새 AI 요청은0이다. 미저장 입력의 이동 거부는 합성 DOM 회귀의 확인 범위다.
- 동일 표준 경로의 후행 기동에서 root/overview/업무 목록/JS의200과 실제 JS bytes 일치를 확인했다. 재기동 중 최초 포트 충돌은 HITL 실행 기록과 private 영수증에 보존했다. 승인/모델·VMware/버전 변경은 없다.

## Phase Result

Phase: 기존 등록 업무의 관련 근거 탐색·읽기 이동  
Status: PASS — 위 구현·영향·실제 읽기 화면 범위.

### Completed
- 기존 타임라인 후보의 명시 근거·읽기 필터·CLOSED 업무 이동·미저장 입력 보존 경계.

### Runtime Values
- 표준127.0.0.1:8878, 기존10업무. 관련5/전체9/같은 출처0은 선택 SYN 업무의 해당 조회에 한정.

### Tests
- 73 PASS, 실제 IAB 필터·웹 업무 이동·기존 journal 불변. 모델/저장 요청0.

### Evidence
- EV-INTEL-038, 관련 XML·browser 영수증·원본/후행 기동 핀.

### Issues
- 일치 값은 현재 신원·동일 사건·실측 원천 승인이 아니다. 새 관련 자료를 과거 AI가 읽었다고 표시하지 않는다.

### Changes
- JS1개·영향 시험·문서. API·업무 schema·저장 방식은 유지.

### Git
Branch: main. Commit / SHA: 이 문서를 포함한 실제 전달 commit 이력 참조.

### Gate
Gate: 공식10 PASS/4 BLOCKED 불변. Result: 이 탐색으로 전체 조사·튜닝·E2E·Release를 PASS로 바꾸지 않음.

### Next Phase
기존 조사 결과·개선 후보를 이어서 활용하되 출처/판정·AI 검토·조치 승인을 분리한다.
