# 진단 요약의 탐지·분류·판정 주체 계약 — 현재 v6와 이전 실패 이력

Date: 2026-11-26 KST. 적용 사례는 `diagnostic-20261124` 하나다. 현재 구현 계약은 `reviewed-ko-v6-diagnostic-source-selection`이며 [기존 v4 계약](CASE_AI_REVIEW_CONTRACT.md)의 **진단 입력·요약 부분만** 보완한다. 파일명은 최초 v5 문서의 경로를 유지한다. 웹 v4, 공통 사건 schema, 모델·runtime·VMware 구조·IDS/SIEM 버전은 바꾸지 않는다. 이 문서는 구현 계약이며 실제 v6 생성·의미 검토의 PASS 증거가 아니다. 실제 인수와 이전 실패는 [별도 실행 결과](../04-deployment/DIAGNOSTIC_AI_ATTRIBUTION_EXECUTION_2026-11-26.md)에서 판정한다.

## 원인과 입력 변경

원 보존 사례의 판정 사유에도 유효한 EVE 이벤트와 Wazuh의 잘못된 분류를 혼동할 수 있는 문장이 있었다. v4가 이를 `existing_review_not_to_override`의 자유문 사유로 전달하면서 모델도 모호한 주어를 반복했다. 원 source·판정·분석가 귀속·지식 문서와 이전 FAIL은 수정하지 않는다.

진단 모델 입력에서만 모호한 자유문 사유·분석가 문자열을 제외한다. 기존 `BENIGN`·`FALSE_POSITIVE`, `decision_authority=FOLLOW_UP_CASE_REVIEW`, `analyst=null`을 전달하고, 제외한 원 review의 canonical SHA256을 `source_review_sha256`으로 연결한다. 원 source card와 전체 facts/hash는 그대로 보존한다. 웹의 모델 입력은 이 변경을 적용하지 않는다.

## 세 역할

| 역할 | 주체 / 대상 | 뜻 |
|---|---|---|
| 탐지 기록 | Suricata / ICMP 진단 이벤트 | 유효한 진단 탐지다. 정상 트래픽을 정보로 기록한 이벤트 자체를 오류·오탐으로 부르지 않는다. |
| 분류 오류 | Wazuh / 정찰 분류 | 정상 ICMP에 정찰 분류를 붙였던 것이 오탐이다. 기록된 탐지의 존재와 분류 적합성을 구분한다. |
| 판정 주체 | 후속 사례 검토 | `FALSE_POSITIVE`는 후속 사례 검토의 분류 판정이다. Wazuh가 스스로 오탐을 판정했다거나 이름 미확인 분석가가 판정했다고 생성하지 않는다. 트래픽의 기존 판정은 `BENIGN`이다. |

`summary_attribution`에 위 producer·subject·assessment와 `FOLLOW_UP_CASE_REVIEW`·원 분석가null을 분리한다. 이 값은 검토된 보존 사례 범위이며 다른 SID/트래픽 전체에 일반화하지 않는다.

## 이전 v5·v5.1 실패 이력

v4의 원 요약은 유효한 EVE 이벤트와 잘못된 분류의 주어가 모호해 FAIL로 남겼다. 이어 v5는 세 표제를 나눈 자유 요약을 지시하고 native schema에 줄바꿈 정규식을 적용했지만, 실제 응답에 JSON 문자열 밖의 중복 행이 있어 strict JSON 검사에서 거절됐다. 이 한 실행을 runtime 전체의 정규식 지원 여부로 일반화하지 않는다.

v5.1은 native pattern을 제거하고 JSON 문자열 안의 줄바꿈 escape를 지시했다. 실제 JSON은 유효했지만, 요약의 첫 두 표제가 누락되고 문자 그대로의 역슬래시 줄바꿈과 혼합 문자가 나타나 한국어·귀속 수신 후 검사에서 거절됐다. v4·v5·v5.1의 원 응답과 FAIL은 보존하며 새 출력으로 소급 PASS를 부여하지 않는다. 서버가 잘못된 문자열을 삭제·번역·수리해 채택하지 않는다.

## 현재 v6의 선택·거절

진단 요약은 자유 문장 생성 대신 `summary_choices`에 제공한 검토 서술문을 정확히 선택한다. 현재 후보는 다음1개이며, 기존 보존 사례·등록 지식의 탐지/분류/검토 판정을 구분한 한국어3줄이다.

```text
탐지 기록: Suricata의 ICMP 진단 이벤트는 유효한 진단 탐지입니다.
분류 오류: 정상 진단에 부여된 Wazuh 정찰 분류가 오탐입니다.
판정 주체: 후속 사례 검토가 해당 분류를 FALSE_POSITIVE로 판단했습니다. 트래픽의 기존 판정은 BENIGN입니다.
```

native schema는 `summary`를 길이12~240자의 JSON string과 위 선택지의 `enum`으로 제한하며 native `pattern`은 사용하지 않는다. 수신 뒤에는 strict JSON·정확한 후보 문장 일치·한국어·세 표제·줄 구분·역할 검사를 함께 적용한다. 탐지 절에 오류/오탐/무효를 붙이거나 판정 주체·숫자·기존 판정을 바꾸면 거절한다. 사실에 부합할 수 있는 바꿔쓰기라도 허용 후보에 없으면 이 좁은 계약에서는 채택하지 않는다. 불일치 출력을 서버가 정답 문장으로 교체하지 않는다.

현재 후보가1개인 이 경로는 검토된 서술문의 선택·전달·출처 결속을 확인하는 기능이다. 모델이 새 요약이나 새로운 분석가 판정을 추론한 능력의 인수로 표시하지 않는다. 원 후보의 근거 부합 여부와 실제 선택 응답은 원 사건·EVE/PCAP 연결·등록 지식에 별도로 대조해야 한다. 문장 일치·정규식·역할 표식은 자료 자체의 진실성을 증명하는 일반 판별기가 아니다.

## metadata와 화면 표시

진단 출력에는 `model_info.summary_generation_mode=EXACT_REVIEWED_ATTRIBUTION_SELECTION`을 기록한다. 실제 모델 호출 여부·고정 모델 신원·입력 SHA는 기존 실행 metadata로 별도 기록하며, 문장 선택을 모델 미실행으로 바꾸거나 자유 생성의 품질 PASS로 표시하지 않는다.

화면은 이 경우 제목을 **입력 근거에서 선택한 진단 요약**으로 표시하고, 검토된 서술문 선택이며 모델이 새 판정을 생성한 문장이 아님을 설명한다. 웹 v4의 자유 요약 표시는 유지한다. 진단의 원 응답·이전 기각·검토자 수정 의견·새 초안은 서로 다른 기록으로 보존한다. 새 초안의 채택 여부도 별도 검토이며 자동 승인하지 않는다.

사실·가설·미확인·다음 조사의 원 문장 선택, 위험null·ATT&CK/조치 빈 배열·`analysis_status=partial`·요약 검토 필요는 유지한다. 모델 신원과 전체 SHA는 [승인 ADR-019](../02-architecture/ADR-019-MODEL-RUNTIME-ACTIVATION.md)·[승인 lock](approved-model-runtime-lock.json)을 따른다. 원 사건 판정·규칙·서비스·knowledge·정식 gate를 자동 변경하지 않는다.
