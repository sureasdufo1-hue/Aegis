# DESIGN-ISSUE-012 — C2 지표를 실행·침해로 확정하는 설명

Date:2026-11-29 KST. Status: OPEN. 설명 수정·native 적용의 후행 범위를 별도로 기록한다.

## Current Result

[후행 실행](../04-deployment/C2_INDICATOR_CLASSIFICATION_EXECUTION_2026-11-29.md)·[WAZUH013](../../evidence/EV-WAZUH-013/metadata.md)에서100104·한국어 해석의 단정을 수정하고 기존 Manager 적용·합성 native4입력·최종124회귀·실제 사전 GET을 확인했다. 이 설명 결함의 한정 수정은 인수했으며 실제 C2 행위/침해·전체 탐지 품질은 미확인이다. retired 해석 POST403은 유지했다. OPEN은 최초 계획 시점이며 이 기록이 후행한다. 승인 구조·모델·고정 버전은 그대로다.

## Original Design

AGENTS§19/20은 관측 근거에 따른 판정과 ATT&CK 매핑을 요구한다. 승인 LLD §AI 입력은 객관적 관측만을 사용하며 네트워크 탐지를 실제 host 실행 결과로 대신하지 않는다. 기존 CorrelationEngine/BatchCorrelationEngine은 이 지표를 조사 후보 `SUSPICIOUS_ATTEMPT`/`UNRESOLVED`로 다룬다.

## Observed Problem

Wazuh100104는 `^9030` 전체에 Active Malware C2 / Reverse Shell Established와 T1071/T1059.004를 붙인다. 실제 Suricata 규칙은 긴 DNS label·Lab 도메인·4444 연결 시도·`/bin/sh` 문자열·HTTP/TLS 지표처럼 서로 다른 조건이다. 모든 입력이 셸 실행이나 유출을 입증하지 않는다. 한국어 CRITICAL 설명도 즉시 격리·차단이 필요한 침해 사고로 단정한다.

## Root Cause

규칙 family와 심각도 우선순위를 실제 실행 결과·분석가 판정·조치 승인과 혼합했다. signature에 담긴 상위 설명도 검증된 host 결과를 대신할 수 없다.

## Proposed Change

100104의 SID·level13·parent·selector를 유지하고 설명만 C2 관련 네트워크 지표·실행/침해 미확정으로 바꾸며 포괄 MITRE 두 선언을 제거한다. CRITICAL의 한국어 우선순위 설명도 같은 판정/승인 경계를 따른다. 기존 상관 엔진은 이미 후보/UNRESOLVED를 보장하므로 새 엔진·새 positive 상관을 만들지 않는다.

## Requirement Impact

근거 없는 확정을 제거하는 구현 수정이며 VMware/IDS/SIEM/모델·고정 버전·원천 스키마·망분리·탐지 조건·level을 변경하지 않는다. 새 아키텍처 결정/ADR이 필요한 변경은 없다. family의 정확한 행위 분류와 성공 여부는 여전히 추가 근거·분석가 검토 대상이다.

## Security Impact

경보 우선순위와 수집 범위는 유지한다. metadata·critical 우선순위가 자동 조치 승인이나 침해 증명이 될 수 없다. 과거 사건/FAIL·vendor 규칙·Lab 표식·기존 승인 조건은 보존한다. 새 공격·외부 통신·방화벽/계정 변경은 없다.

## Test Impact

같은 합성 EVE 지표의 native 변경 전후 설명·MITRE·rule/level을 대조하고9039001 정상 canary·auth/진단 분류를 유지한다. 기존 상관 후보·한국어/API 소비 경계는 좁은 회귀로 확인한다. 합성 sandbox와 실제 전송/침해 입증은 별도다.

## Migration Impact

직전 b911 소스·native 설정/key 사본과 기존 컨테이너/바인딩을 접근 제한된 `runtime/c2-classification-2026-11-29/`에 보존한다. 설정 검사 후 정확한 기존 Manager 서비스만 재시작하며 다른 컨테이너·version/volume을 바꾸지 않는다. 당시 b911 snapshot/EV-WAZUH-012는 수정하지 않는다. 원복은 이전 XML의 native 검사 후 소유 서비스 재시작이 필요하며, 이전의 잘못된 설명이 다시 나타나는 의미도 기록한다.
