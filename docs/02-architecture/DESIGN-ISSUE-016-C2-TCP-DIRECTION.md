# DESIGN-ISSUE-016 — C2 문자열 규칙의 TCP 역할 반전

Date: 2026-11-29 KST. Decision: **규칙 구현 결함 수정; 아키텍처 기준 변경 없음**. 후속 결과는 [EV-TUNE-003](../../evidence/EV-TUNE-003/metadata.md)에 연결한다.

## Original Design

승인된 구조는 passive Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27의 보조 offline 분석이다. 승인 설계의 Malware Traffic/Offline PCAP 범위는 `from_server` literal이나 Victim의 TCP 역할을 강제하지 않는다. 실제 구현9030010/r2·9100030/r2는 `HOME_NET → EXTERNAL_NET:4444–9999`와 `from_server,established`·`/bin/sh`를 결합했다.

## Observed Problem

서로 다른 TCP 역할의 정상/문자열 입력4개를 고정하고 두 엔진에서 실제 offline 처리했다. 내부 Victim이 연결을 시작한 표식은 두 엔진 모두0건, 외부 Attacker가 시작한 연결의 Victim 응답 표식은 각각1건이었다. 정상 두 입력은0이었다. 모두 합성 문자열이며 실제 셸·침해·송신은 없다.

## Root Cause

SYN 발신자로 확인한 내부 client의 송신을 server 응답 조건으로 검사하고 있었다. 공식 [Suricata8.0.6 flow](https://docs.suricata.io/en/suricata-8.0.6/rules/flow-keywords.html#flow)와 [Snort flow](https://docs.snort.org/rules/options/non_payload/flow)는 `to_server`를 client 요청 방향, `from_server`를 server 응답 방향으로 정의한다. 사설 IP 또는 높은 목적 포트만으로 TCP 역할을 결정하지 않는다.

## Proposed Change / Decision

기존 두 SID의 established·주소/포트·문자열·분류 조건은 유지하고 방향을 `to_server`로 맞췄다. rev는 각각3으로 올렸고 문구는 문자열 관측·실행 미확정으로 정합화했다. 다른 Suricata6개·Snort13개 active rule 행은 byte 단위로 같다. 이는 AGENTS §12/13/17의 규칙 수정 범위이며 hypervisor·망·엔진 역할·고정 버전·capture/모델 기준을 재정의하지 않는다.

## Requirement / Security Impact

목표는 내부 TCP initiator의 외부 고포트 송신에 포함된 문자열을 조사 지표로 제공하는 것이다. `/bin/sh`라는 텍스트는 호스트 명령 실행이나 악성 C2의 증명이 아니다. rule metadata의 ATT&CK도 원천 제공 참고이며 이 입력의 실제 기법 수행은 NOT VERIFIED다. 자동 차단·격리·지식 승격은 없다.

## Test Impact

같은4개 PCAP의 SHA·체크섬·SYN/SYNACK·SEQ/ACK·payload·FIN은 바꾸지 않았다. 수정 후 두 엔진은 outbound 표식1·반대 방향0·정상 둘0을 기록했다. 모든 파일은853B/10records, provenance SYNTHETIC다. Suricata의 stream 검출 시점 frame과 문자열 포함 frame을 구분하며 전체 production 규칙 상호작용·실제 C2 세션·EVE→Agent→Wazuh 전송으로 확대하지 않는다.

## Migration Impact

Snort는 후보 `-T`·fsync한 복구 사본 후 `/usr/local/etc/snort/rules/9100-local.rules` 한 파일만 반영하고 canonical `-T`·동일4입력을 별도 rule override 없이 확인했다. 원 config/defaults·권한·다른 행은 유지했다. 해당 Suricata custom 파일의 live 배포는 수행하지 않았다. 원복 시 현재 Snort SHA와 복구 사본을 확인하고 기존 root:root0644로 복원한 뒤 고정 prefix의 `snort -T`를 수행한다. 실제 원복은 미실행이다.
