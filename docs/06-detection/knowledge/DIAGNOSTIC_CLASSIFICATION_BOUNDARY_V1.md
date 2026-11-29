# Diagnostic classification boundary v1

범위: diagnostic-20261124의 과거 Lab 실측. 검토: Codex 증거 대조. 모델 검증·사람 추가 승인 아님. 원사건 분석가명은 NOT VERIFIED다.

## 사실·교훈
정상 ICMP echo3개는 Suricata SID9000020r2 진단 이벤트3건으로 기록됐다. 당시 Wazuh100101/level6/T1046 분류3건은 FALSE_POSITIVE이며 트래픽은 BENIGN이다. 정보 탐지와 분류 오류를 구분하고 정상 ICMP에는 T1046을 매핑하지 않는다.

## 한계·읽기 전용 다음 조사
당시 넓은 ^9000 조건과 진단 SID의 연결을 원규칙·EVE·PCAP·같은 Wazuh 문서 ID로 대조한다. 현재 배포·전체 오탐률·침해 성공·튜닝 후 개선은 이 baseline의 인수가 아니다. 진단 정보 유지와 정찰 분류 분리는 개선 검토 사항이며 자동 적용하지 않는다.

## 근거
- [EV-ANALYSIS-003 범위](../../../evidence/EV-ANALYSIS-003/metadata.md)
- [조사 사실](../../../evidence/EV-ANALYSIS-003/investigation-summary.json)
- [이벤트·문서 연결](../../../evidence/EV-ANALYSIS-003/event-document-links.json)
