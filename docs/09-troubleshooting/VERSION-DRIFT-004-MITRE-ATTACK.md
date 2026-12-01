# VERSION-DRIFT-004 — MITRE ATT&CK

Observed: 2026-11-24 (Asia/Seoul)

Baseline Version: 19.2
Detected Version: 조사 기준은19.2 유지. 실제 신규 정찰 시나리오의 ATT&CK 매핑은 NOT VERIFIED.
Current Official Stable: 20.1, 2026-10-13 이후 현재 버전으로 공식 목록에서 확인.
Compatibility Impact: 현재 페이지의 정의·갱신일을19.2의 정의로 사용하면 재현성이 달라질 수 있다.
Security Impact: 버전 변경 없이 기준19.2의 공식 STIX 객체에 근거해 관측 행동을 매핑한다. 이 기록은 공격 탐지·침해 성공의 증거가 아니다.
Decision: KEEP_BASELINE
ADR Required: NO — 기준 버전 변경 없음. 업그레이드를 제안할 때는 별도 변경 검토 필요.

공식 근거: [MITRE Version History](https://attack.mitre.org/resources/versions/). 기준19.2의 원문은 공식 `mitre-attack/attack-stix-data` 태그의 commit `6cda5ad8462c79e14fbb872f4e09059b18e0cfc4`로 고정했다([immutable STIX 원문](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/6cda5ad8462c79e14fbb872f4e09059b18e0cfc4/enterprise-attack/enterprise-attack.json)). 추출 결과와 입력 SHA는 ignored `runtime/recon-validation-2026-11-24/attack-19.2-T1046-source.json`에 보존한다. T1046은 Discovery 전술이며, Lab 정찰이라는 일반 표현을 ATT&CK Reconnaissance 전술 매핑으로 바꾸지 않는다.
