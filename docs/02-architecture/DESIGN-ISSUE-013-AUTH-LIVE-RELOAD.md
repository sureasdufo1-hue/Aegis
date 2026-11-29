# DESIGN-ISSUE-013 — 인증 규칙 반영의 수동 live reload 경로

Date: 2026-11-29 KST. Status: 구현 방법 결정·실제 적용 전. 승인 아키텍처/버전 변경 없음, ADR로 기준선을 재정의하지 않음.

후행 [실제 실행](../04-deployment/AUTH_RULE_LIVE_RELOAD_EXECUTION_2026-11-29.md)에서 측정12개 정합화·동일 primary의 단회 r3 반영·실제 두 빈도 경보를 확인했다. 아래는 적용 전 관측/결정의 이력이며, 원 적용 영수증의 후속 로그 수집 BLOCKED와 미검증 CLI·전체 인수 범위는 보존한다.

## Original Design

Primary Suricata8.0.6·패시브 AF_PACKET·기존5개 rule-files·Wazuh4.14.7을 유지한다. 기존 auth cold-start 계획은 stop/start·새 PID·STATE 측정값 정합화·복구를 포함한다. 그 transaction의 미완성 draft나 역사 proof를 실제 권한으로 사용하지 않는다.

## Observed Problem / Root Cause

현재 운영 auth는374B/9020001 rev2이며 검증된 저장소 후보는1161B/9020001·9020010 rev3다. cold-start 구현에는 미완성 factory와 미검증 `suricatasc` CLI가 얽혀 있다. 원본 패키지 무결성/소유권 차단은 해결되지 않았다.

fresh 관측에서는 기존 입력9개 SHA·실행 중 PID1605의 exe/argv·AF_PACKET/workers·ens38·loaded52601/failed0/skipped0을 확인했다. 기존 controller의 방화벽/주소/라우팅/설정 조건은 동일하지만 Gateway5개·Sensor7개의 서비스 PID/단조 시작시각 기록이 현재 관측과 달라 원래 fullguard가 BLOCKED다. 원인을 재부팅으로 단정하거나 옛 PRE/POST proof를 재사용하지 않는다.

## Proposed Change / Implementation Decision

공식 [8.0.6 rule reload](https://docs.suricata.io/en/suricata-8.0.6/rule-management/rule-reload.html)의 단회 SIGUSR2 경로를 사용한다. 이는 실행 중인 엔진 교체이며 승인 플랫폼·버전·NIC·방화벽·수집 모드를 바꾸지 않는다. `suricatasc` CLI·ExecStop·옛 cold-start draft를 실행하지 않는다. PID/unit 시작 identity가 유지되면 이번 규칙 재로드를 이유로 STATE를 다시 쓰지 않는다.

그 전에 현재 관측과 정확히 다른12개 측정 leaf만 별도 수동 검토로 정합화한다. 고정 controller·guard·정책을 수정하지 않고, 기존 협력 락·실제 원문 사본·현재 kernel/unit identity·후보의 원래 fullguard·원자 교체/readback·실제 fullguard를 사용한다. 주소/라우팅·다른 서비스 속성·mode/generation/phase·설정·NFT·이력은 보존한다. 이 작업은 현재 측정 기록 갱신이며 재부팅 인수나 서비스/정책 변경이 아니다. 다른 차이가 있으면 쓰지 않는다.

## Requirement / Security / Test Impact

- 사본·실측 구성 검사·현재 자원·원래 whole guard·대상 탐지/EVE·증거와 이전 FAIL 조건을 유지한다. 실패한 가드를 생략하지 않는다.
- 전체 rule-related 입력이 재읽히므로 YAML/기존 모든 규칙/보조 파일과 실제 primary를 고정한다. 추가 엔진 메모리를 고려한다.
- 신호 전달 성공은 완료 판정이 아니다. 같은 primary/socket peer에서 reload 시각의 진전·52602/failed0/skipped0·실제 r3 경보를 확인한다. 네트워크 빈도를 인증 실패/성공으로 판정하지 않는다.
- 복구 시374B 파일 원문과 실행 중 엔진의 복귀를 따로 확인한다. 불확실한 신호/교체를 자동 재시도하거나 새 PID에 옛 STATE 전체를 복사하지 않는다.
- 기존 SURI016의 동일1161B·12고정조건/미정2행동과 이전 FAIL을 유지한다. 전체14 재시험·새 검증 프레임워크를 만들지 않는다.

## Migration Impact

기존 cold-start 계획·미검증 CLI 복구 작업은 해당 범위로 보존한다. 이번 선택은 [수동 변경 검토](../04-deployment/AUTH_RULE_LIVE_RELOAD_REVIEW_2026-11-29.md)의 구체적인 입력·자원·사본과 실제 결과에 한정한다. 새 패키지 설치/업그레이드·VM/망/모델·Agent/Manager 재시작·원문 저장 인수는 포함하지 않는다.
