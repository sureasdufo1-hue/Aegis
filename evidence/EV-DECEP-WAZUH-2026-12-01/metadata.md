# EV-DECEP-WAZUH-2026-12-01 — Wazuh 4.14.7 Track A Deception Rules 엔진 검증

- **Date:** 2026-12-01 (Asia/Seoul)
- **Component:** `soc-wazuh-manager` (`wazuh/wazuh-manager:4.14.7`), `wazuh/rules/deception_rules.xml`
- **Scope:** Track A Gingerbread & Honey-Token 상관 규칙(`100140`, `100141`, `100142`) 배포·문법 검사(`wazuh-analysisd -t`) 및 `wazuh-logtest` 엔진 실측.

## 1. 검증 결과
- **문법 검사:** `/var/ossec/bin/wazuh-analysisd -t` → `exit code 0` (오류/경고 0건).
- **엔진 결함 조기 발견 및 수정:** 최초 `<same_source_ip />` + `<if_matched_sid>100140</if_matched_sid>` 조합은 JSON 동적 필드 `src_ip`에서 상관 규칙 `100142`가 트리거되지 않음을 `wazuh-logtest`로 확인. `<same_field>src_ip</same_field>` + `<if_matched_sid>100141</if_matched_sid>`로 수정 후 재검증 통과.
- **`wazuh-logtest v4.14.7` 실측 결과 (합성 Suricata EVE JSON 입력):**
  1. `signature_id: 9031001` → **`Rule 100140` (Level 12)**, `groups: ['aegis_deception', 'gingerbread_tripped', 'deception_early_warning']`
  2. `signature_id: 9031004` (1회차) → **`Rule 100141` (Level 14)**, `groups: ['aegis_deception', 'gingerbread_tripped', 'deception_token_use']`
  3. `signature_id: 9031004` (2회차, 동일 `src_ip`) → **`Rule 100142` (Level 15, `frequency: 2`)**, `groups: ['aegis_deception', 'gingerbread_tripped', 'deception_chain_confirmed']`

## 2. 한계 / 미확인
- 본 증적은 Wazuh Manager 규칙 엔진 검증이며, `soc-victim` 미끼 엔드포인트 배치 및 `soc-sensor` Suricata 실트래픽 포착(`TC-DECEP-01 ~ 04`)은 별도 VM 적용 단계로 남는다.
