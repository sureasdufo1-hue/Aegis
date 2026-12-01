# 승인된 정찰 사례의 후속 재시험 인수

기준일: 2026-11-24, Asia/Seoul. 사례 `RECON-CASE-20261124-01`의 [baseline 조사서](RECON_CASE_INVESTIGATION_2026-11-24.md)와 [EV-ANALYSIS-003](../../evidence/EV-ANALYSIS-003/metadata.md)은 변경하지 않았다. 이 문서는 이후 실제 적용·새 live 재시험의 결과를 별도로 연결한다.

전체 승인 사례의 **BENIGN** 판정은 유지한다. baseline의 정상 ICMP 정찰 분류3건은 당시 실제 **FALSE_POSITIVE**였으며, 원문을 수정해 지우지 않았다.

| 후속 실측 | 실제 결과 | 증거 |
|---|---|---|
| 새 live SYN3개 | Suricata9000005 경보1개 → Wazuh100101/level6/T1046 유지; 같은 원문·패킷·문서 추적 | [EV-WAZUH-003](../../evidence/EV-WAZUH-003/metadata.md) |
| 새 정상 ICMP3왕복 | 진단9000020 경보3개 → Wazuh100121/level3 정보 분류3건; 잘못된 정찰 분류0건. Manager 원문과 Indexer·Dashboard 검색 API에서 `rule.mitre` 부재 확인 | [EV-TUNE-002](../../evidence/EV-TUNE-002/metadata.md), [EV-WAZUH-003](../../evidence/EV-WAZUH-003/metadata.md) |
| 실제 Sensor native Snort 재시험 | 보존한 baseline SYN2 원본:0건, 새 SYN3 원본:1건, 새 진단3 원본:3건.3.12.2.0/libDAQ3.0.27·고정 구성 유지 | [EV-SNORT-003](../../evidence/EV-SNORT-003/metadata.md) |

이 결과는 **진단 오분류 제거와 SYN 패턴 탐지 유지**를 함께 확인한 범위의 인수다. 정상 진단 이벤트 자체는 보존했다. 새 live SYN 음성 대조군을 실행했다고 주장하지 않으며, 표의 SYN2개 음성 결과는 실제 보존한 baseline 원본을 사용한 오프라인 재시험이다.

최종 native 재시험 원문은 `runtime/suricata-integration-2026-11-24/recon-snort-native-retest-01.json`에 보존한다. SHA256은 `bd456ba940ca2932d6a1c4a96f8a6869e17e9c5f8ac745b6a23350e1b540512d`이며 실제 결과0/1/3건을 재확인했다. 새 SYN·진단 Sensor 원본 SHA는 각각 `090dcebf9311a14666527e6ec6f4208ca5163e92a63f129c3d5f6e37d6eff9a9`, `f5a2eb9341fbc190adfce8c472ccb05f6da9457c66482473752921127fb6b1cd`다.

실제 Dashboard **검색 API**의 동일 문서 검증과 브라우저 시각 검증을 구분한다. 전체 네트워크 손실·모든 탐지 규칙·다른 공격 시나리오·침해 성공·전체 E2E/Release를 이 사례로 승격하지 않는다. 프로젝트 상태·운영 복원·Git·전체 게이트는 [주 실행 기록](../04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md)을 따른다.
