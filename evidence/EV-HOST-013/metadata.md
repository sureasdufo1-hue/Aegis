# EV-HOST-013 — 승인 설치 미디어 해시 검증과 Ubuntu 교정 확보

Evidence ID: EV-HOST-013  
Requirement: AGENTS.md 6/9/15/17/18/28; 승인 LLD v1.0 p2/6/42 및 구현계획 v1.0 p11  
Design: gateway/victim/sensor Ubuntu Server 22.04.5, attacker Kali 2026.2 유지  
Implementation Phase: Phase 0 / Phase 3 설치 준비  
Test: 기존 ISO 전체 SHA-256·ISO9660 라벨·공식 checksum 대조·새 다운로드 길이/해시  
Scenario: 파일명만으로 승인 OS 미디어를 판정하지 않도록 교정  
Timestamp: 2026-11-24T07:53:37+09:00 ~ 08:02:11+09:00; 공식 checksum 재조회 08:08  
Component: 로컬 ISO / 공식 Ubuntu·Kali 배포 미디어  
Expected: 승인 버전의 공식 SHA-256과 실제 전체 파일 해시 일치  
Actual: 기존 Ubuntu FAIL; 기존 Kali PASS; 새 공식 Ubuntu PASS  
Result: 미디어 바이트 무결성 PASS; OS 설치·부팅 NOT VERIFIED  
PCAP / Rule / Incident / ATT&CK: 해당 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d; 신규 커밋 없음

## Phase Result

Phase: Phase 0 / 승인 설치 미디어 확보  
Status: PASS

### Completed

기존 Ubuntu 파일은 이름이 `ubuntu-22.04.5-live-server-amd64.iso`지만 내부 volume ID가 `Ubuntu-Server 24.04.4 LTS amd64`이며 승인 22.04.5의 공식 SHA-256과 불일치했다. 해당 파일을 보존하고 새 경로에 공식 22.04.5 ISO를 확보했다. 기존 파일의 출처나 24.04.4 정품 여부는 확인하지 않았다.

### Runtime Values

| 대상 | 실제 SHA-256 | 바이트 검증 |
|---|---|---|
| 기존 C: Ubuntu 이름 22.04.5 / 내부 라벨 24.04.4 | `e907d92eeec9df64163a7e454cbc8d7755e8ddc7ed42f99dbc80c40f1a138433` | FAIL |
| 기존 C: Kali 2026.2 installer | `6dbefacc95e3b556c19c48e8bae39b8b505e2d3a1aba0bfb7ab62b036c3d2ba3` | PASS |
| 새 I: Ubuntu Server 22.04.5 | `9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0` | PASS |

새 파일: `I:\SOC-Lab-Media\ubuntu-22.04.5-live-server-amd64.iso`, 2,136,926,208bytes, volume ID `Ubuntu-Server 22.04.5 LTS amd64`.

### Tests

공식 [Ubuntu 22.04.5 SHA256SUMS](https://releases.ubuntu.com/22.04.5/SHA256SUMS)와 [Kali 2026.2 SHA256SUMS](https://cdimage.kali.org/kali-2026.2/SHA256SUMS)의 정확한 installer 행을 대조했다. Ubuntu 다운로드는 새 partial 파일에 기록하고 크기·SHA-256 일치 후 새 최종 경로로 승격했다. 기존 대상 덮어쓰기는 허용하지 않았다. 서명 검증은 NOT VERIFIED이며 checksum 일치를 서명 검증으로 표현하지 않는다.

### Evidence

[media-integrity-review.json](media-integrity-review.json)에 기존 해시 관측·다운로드 결과·공식 checksum 관측·후속 자원 표본과 원문 SHA-256을 기록했다. [VERSION-DRIFT-002](../../docs/09-troubleshooting/VERSION-DRIFT-002-OS-MEDIA.md)에서 기준선 유지 결정을 기록했다. ISO는 Git에 추가하지 않는다.

### Issues

미디어 무결성은 OS 설치·부팅·Saved 복원·Hyper-V 또는 packet gate의 PASS가 아니다. 새 Ubuntu를 기존 Saved VM의 DVD에 연결하지 않았다. 기존 C: 오표기 파일도 삭제·교체·이름 변경하지 않았다.

### Changes

공식 공개 ISO 새 다운로드 및 문서·증거만 추가했다. VM·NIC·디스크 체인·Saved·체크포인트·서비스·설치 버전은 변경하지 않았다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: GATE-HOST-01  
Result: BLOCKED — 볼륨별 실행·중단·복구 예산 인수는 별도다.

### Next Phase

배포 스크립트가 신규 VM에 연결하려는 ISO의 고정 SHA를 쓰기 전에 검증하도록 보완한다. HOST 인수 후 승인 Phase 순서를 따른다.
