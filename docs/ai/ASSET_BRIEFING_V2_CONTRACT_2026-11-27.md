# 새 자산 AI 브리핑의 신원·근거 정합화

Date: 2026-11-27 KST. 사용자 요청은 이전 실패를 보존하면서 신원 재확인과 근거 오류를 수정하고 실제 생성·검토·보고서를 확인하는 것이다. 승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192와 VMware·고정 IDS/SIEM은 유지한다. 이 문서는 구현 계약이며 실행 PASS 증거가 아니다.

## 이전 실패와 변경 범위

[EV-INTEL-003](../../evidence/EV-INTEL-003/metadata.md)의 HTTP503·원 native 응답·의미 FAIL·artifact manifest는 변경하지 않는다. 당시 flags의 제어 흐름은 첫 post-request 신원 재확인에서의 중단을 가리키지만 정확한 exception이 없어 원인을 소급 확정할 수 없다. 후속 신원 확인 성공이나 offline 형식 검사로 당시 실패를 PASS로 바꾸지 않는다.

이번 구현은 반복 PowerShell/WMI 관측에 의존하던 로컬 소유 서버 확인을 개선하고, 단계별 고정 오류 분류를 보존한다. 소유 process·시작 identity·실행 파일·정확한 loopback listener·cache/model/tag·활성화 파일 식별값은 계속 확인한다. 과거 activation epoch를 현재 신원 확인으로 대체하지 않는다. 신원이 바뀌거나 확인할 수 없으면 응답이 완성됐어도 초안을 등록하지 않는다. 자동 재요청·다른 서버 채택·fallback은 없다.

구현은 Windows의 IPv4/IPv6 owner-PID listener table과 읽기 권한 process handle의 실행 경로/생성 시각/생존 상태를 조회한다. listener를 process 관측 전후에 대조하고 HTTP version/tag 관측도 owner/file 관측으로 감싼다. port는 DWORD의 낮은16bit를 network byte order로 해석한다. 구조와 API 계약은 [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable), [IPv4 row](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid), [IPv6 row](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcp6row_owner_pid), [QueryFullProcessImageNameW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew), [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)의 공식 정의를 따른다. 이 출처는 API 계약의 근거이며 실제 호스트에서의 PASS 증거가 아니다.

## 문서와 결과 항목의 단위

모델 입력은 기존 실측 행과 allowlist 관측 필드를 사용한다. 여기에 실제 참조별 문서 종류/수, 결과 행의 종류/단위/제공 필드, 제공·생략 수와 없는 자료 종류를 명시한다. 하나의 OpenVEX 참조에 제품2개가 있으면 문서1개·제품 항목2개로 구분한다. 참조의 수를 전체 원본 문서 수로 확대하지 않는다.

생산자 판정·phase·과거 승인·수동 검토 사유는 trusted 화면/hash에 보존하고 모델 관측 입력에는 전달하지 않는다. 설치 버전은 보존된 active artifact의 관측이며 현재 배포 증거가 아니다. 같은 자산 등록이나 취약점 ID가 같다는 이유로 다른 자산·사건·현재 상태를 합치지 않는다. NOT_VERIFIED/SYNTHETIC 자료는 모델 입력에 포함하지 않는다.

초기 v2–v6은 한국어 요약·비교 질문·증거 확인 질문을 실제 모델이 자유 생성했다. 아래 v7 보정이 현재 자산 출력 계약이며 이전 단계를 소급 변경하지 않는다. 입력의 단위/범위 구조를 확인하고 해당 내용을 metadata에 보존한다. 구조의 일치는 의미적 진실성의 증거가 아니다. 모델 문장의 수리·번역·실패 출력의 고정 답변 대체는 하지 않는다.

## 생성·검토·보고서

요청 전 신원, 실제 dispatch/응답, native 완성 여부, 요청 후 신원, 형식/범위 검증 단계를 분리한다. 완성 응답이 있다는 관측과 승인 모델 신원 재확인 성공을 혼동하지 않는다. 실패의 source context/input hash·고정 오류 분류만 반환하며 원 예외 문자열·private 경로·native 본문을 오류 응답에 노출하지 않는다.

기존 AssetBriefingService·CaseAIReviewStore·같은 자산 보고서 경로를 사용한다. 실제 브라우저의 명시적 생성1회, 보존 원문과 입력의 독립 의미 검토, LOCAL_SELF_REPORTED 채택/기각1회, 보고서 다운로드와 API/화면 일치를 확인한다. AI 검토는 패치 운영자의 승인이나 원 판정 변경이 아니다. actions_created=0/approval_requests=[]를 유지한다.

구현 묶음이 완성된 뒤 영향 검사와 실제 위 흐름만 수행하며 결과는 [실행 기록](../04-deployment/ASSET_AI_RECHECK_EXECUTION_2026-11-27.md)에 별도 기록한다. 예전 FAIL·정식 gate·승인 lock은 보존한다.

## v3 보정 범위

v2 첫 실제 응답은 신원 재확인은 통과했지만 중국어 이탈·state 관측 누락으로 FAIL이었다. 이 결과를 보존하고 v3에서는 단위 배열을 출력에 다시 복사시키는 요구를 제거한다. 단위/범위 원장은 실제 입력과 metadata/hash에 유지한다. 실제 관측에서만 짧은 한국어 원장을 만들며 모델이 작성한 요약으로 표시하지 않는다.

자유 문장에는 단순 anchored Hangul/ASCII 문자 범위를 native JSON schema와 수신 후 검사에 적용한다. 이는 번역·텍스트 수리·고정 답변 선택이 아니다. 제공된 관측 종류마다 실제 짧은 관측 식별값을 요약에 포함하고, 비교 질문은 제공된 자료를 먼저 다룬다. 추가 자료의 부재는 별도 미확인 항목으로 구분한다. 원 enum/field를 복사했다는 이유만으로 의미 PASS를 인정하지 않는다. 새 실제 결과도 별도 의미 검토와 실제 검토/보고서 증거를 요구한다.

## v4 문맥·질문 역할 보정

v3 실제 응답은 한국어·원천 사실·인용이 정합했지만, 질문마다 식별자를 다시 써야 한다는 검사가 문맥에 근거한 질문을 차단했다. 또한 두 질문은 같은 비교 내용을 반복했다. 당시 기계적 FAIL과 질문 유용성 FAIL, 별도의 사실 정합성 PASS를 각각 보존한다.

v4는 요약의 실제 관측 식별값 검사를 유지하고 질문은 검증된 요약·실제 인용·이유의 문맥을 함께 사용한다. 비교 질문은 보존 기록의 연결을 묻고 증거 질문은 현재 배포/실행/수집·관측 시각의 추가 기록을 묻는다. 후자에는 native 문자 pattern과 Python에서 해당 역할 표현을 요구하되 문장 자체는 모델이 자유 생성한다. source/count/citation·한국어·판정/승인 분리는 유지하며 일반 문장의 사실성이나 두 질문의 실용성을 pattern만으로 PASS 판정하지 않는다.

## v5 관측 입력과 문장 길이 보정

v4 실제 응답은64자리 SHA를 반복해 이유177자가 기존160자 제한을 넘었고, 두 자료의 일부 해시만 대조해 공통 제품 관계를 가렸다. 원 응답과 FAIL을 유지한다. v5는 full SHA와 불투명 자산 UUID를 모델용 원장에서만 생략한다. 원 source·분석가 화면·trusted context·전체 input hash에는 그대로 보존하며, 모델 입력에도 원 자료에 없는 값이 아니라 모델에서만 생략한 값임을 명시한다. 모델에는 패키지·버전·CVE와 제공 행/참조 수를 유지한다.

문자 pattern 내부에 유한 반복 길이를 넣어 summary12–240자, 일반 질문6–120자, 이유6–100자, 미확인6–200자로 제한한다. 증거 질문은 기존 역할 단어 앞뒤 각0–50자로 제한한다. 수신 후에도 길이·언어·근거를 확인한다. 원 문장의 삭제·축약·번역·자동 재요청은 수행하지 않는다.

## v6 실패와 v7 출력 경계

v5는 HTTP200으로 등록됐지만 같은 CVE가 반복된 제품2행을 취약점2개로 오해할 표현·질문 형식·발췌 범위 오류 때문에 의미 FAIL이었다. 실제 화면의 REJECT와 별도 수정 의견·동일 보고서 저장/다운로드는 확인했다. v6은 식별자 수를 구분했지만 발췌를 전체 OpenVEX 문서 내용으로 확대했고 현재 배포 확인에 원문/PCAP가 필수라고 단정해 의미 FAIL이다. 원 native·HTTP 결과·검토 상태를 각각 보존한다.

[DESIGN-ISSUE-011](../02-architecture/DESIGN-ISSUE-011-ASSET-BRIEFING-SOURCE-SCOPE.md)에 따라 v7의 요약은 실제 제공 행·고유 식별자 수·관측값을 코드가 정리한 문장 두 종류에서 모델이 선택한다. 이유와 미확인도 보존 관측의 범위·실제 없는 자료에 한정한 선택지다. 특정 사례의 정답을 하드코딩하지 않는다. 질문 두 개만 모델이 자유 작성한다. 요약은12–400자, 질문은6–120자이며 한 질문 내부의 마침표·느낌표·물음표를 금지하고 정중한 의문형 종결을 요구한다. 형식 통과가 질문의 의미 PASS를 대신하지 않는다.

native schema에 문장 enum을 주고 Python에서도 정확한 선택 일치를 검사한다. 원 native 문장을 그대로 보존한다. metadata는 `summary_mode=SOURCE_FACT_SELECTION`, `reason_mode=SOURCE_SCOPE_SELECTION`, `unknowns_mode=SOURCE_SCOPE_SELECTION`, `questions_mode=GENERATED_READ_ONLY_QUESTIONS`와 선택지 SHA·선택 ID를 기록한다. 화면/보고서에 “관측 요약·범위 설명은 실측값에서 정리한 문장 중 모델 선택, 조사 질문은 모델 작성”임을 명시한다. 따라서 이 기능의 통과를 자유 생성 요약의 품질 보증으로 해석하지 않는다. 전체 trusted source hash와 원 자료/분석가 화면의 제품 해시·UUID·원 판정·승인은 보존한다.

## v8 질문 입력 보정

v7 실제 생성은 신원·선택 문장의 실제 근거·범위·수 구분이 통과했지만 모델이 긴 범위 설명을 질문으로 옮겨 붙여 의미가 불명확했다. HTTP200/미검토와 질문 유용성 FAIL을 보존한다. v8은 같은 선택 schema·Python 검사를 유지하고, 긴 이유/미확인 선택 문장은 prose prompt에서 제거해 질문 재료로 복사되는 경로를 줄인다. 이 문장들은 native schema의 enum으로 그대로 선택한다. prose 입력은 실제 짧은 관측값·참조 범위이며, 비교 질문은 기록 연결을 위해 대조할 필드/근거, 현재 질문은 새로 확보할 실행 버전/관측 시각 기록을 긍정형 조사 목적으로 묻도록 명시한다. 새 출력 검사·자동 재요청·문장 수리는 추가하지 않는다. 실제 질문의 의미는 다시 독립 검토한다.

## v9 기술 식별자의 점 보존

v8 실제 응답의 두 질문은 각 조사 목적이 분명했지만 질문의 버전 표기가 원 관측 `1.2.6`에서 `1,2,6`으로 바뀌었다. 당시 문자 제약은 점 전체를 금지했으며 기술 표기와 문장 마침표를 구별하지 못했다. 이 실제 literal FAIL을 보존한다.

v9는 native 질문 문자 범위에 점을 허용하고 Python에서는 점의 양쪽이 ASCII 영숫자일 때만 허용한다. 버전/IP/도메인 내부의 점은 사용할 수 있고 문장 끝이나 한국어 문장 사이의 마침표는 거절한다. 입력 기술 식별자의 문장부호를 그대로 보존하도록 지시한다. v8의 긍정형 질문 목적·자료 입력·선택지·정확 일치 검사·UI·보고서·고정 모델은 그대로다. 어떤 응답도 점/쉼표를 자동 교정하지 않는다. 이 문자 검사는 일반 의미나 임의 버전 값의 정확성을 보증하지 않으며 실제 원 응답을 검토한다.
