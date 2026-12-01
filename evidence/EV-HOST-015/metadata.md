# EV-HOST-015 — 4 VM 편의 패키지 설치와 독립 재확인

- Requirement: 기존4대 VM에 `open-vm-tools-desktop` 등 편의 도구 설치. VM5·새 desktop environment·전체 OS/kernel 업그레이드는 범위 밖이다.
- Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 네 역할·고정 버전, [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)의 통제된 ONLINE 경로. [WEB 검증 EV-NET-011](../EV-NET-011/metadata.md) 후 수행했다.
- Implementation Phase: 승인된 편의 패키지 유지보수. IDS/SIEM 배포·통합 단계가 아니다.
- Test / Scenario: reviewed apt simulation의 exact dependency/version manifest, 삭제/보호 패키지/전체 DE 차단, 실제 dpkg 전후 delta, 별도 현재 dpkg 전체 map·raw query SHA 대조, 빈 dpkg audit, Tools 서비스·holds·DNS/route/forwarding, 신규 인증서 검증 HTTPS200.
- Timestamp: **2026-11-24 05:53:24–05:53:33 UTC**, 각 역할별 실제 관측 시각은 [summary.json](summary.json)에 기록했다.
- Component: soc-gateway / soc-victim의 attempt01, soc-attacker attempt02, soc-sensor attempt03.
- Expected: 각 역할의 편의11패키지 설치, reviewed manifest 외 변경·삭제 없음, 네트워크/보호 서비스 유지와 pinned IDS/Agent 유지.
- Actual: 네 역할 모두 collector PASS/exit0, 현재 installed map과 저장된 APPLY-after map이 일치하고 raw dpkg query SHA도 같다. Tools/core+desktop은 Ubuntu3대 `2:13.0.10-0ubuntu0.24.04.2`, Kali `2:13.0.10-1+b2`; Tools 서비스 active/enabled, 각 canonical source의 HTTPS200·TLS verify0를 확인했다. Sensor Suricata`1:8.0.6-0ubuntu0`/hold, Victim Wazuh Agent`4.14.7-1`/hold를 유지했다.
- Result: **PASS — 4대의 요청 패키지 dpkg 설치와 해당 시각의 읽기 검증 범위만**. Desktop clipboard·drag/drop·해상도·shared-folder 기능은 **NOT VERIFIED**다.
- PCAP / Rule / Incident / ATT&CK: 해당 없음. 패키지 설치·benign HTTPS를 탐지/공격 증거로 취급하지 않는다.
- Git Commit: 이 작업에서 commit을 생성하지 않았다. raw 원문/전체 설치 목록/명령 출력은 ignored runtime의 보호 자료이며 공개본은 필요한 필드만 추렸다.

## 실제 변경과 원문 추적

| 역할 / attempt | 실제 package delta | 독립 최종 원문 SHA-256 |
|---|---|---|
| gateway / 01 | 신규61·업데이트1·삭제0 | `6b54d65eda22426b893f68bf24c2d302110f793cd65c73d3605ece817499df6f` |
| victim / 01 | 신규61·업데이트4·삭제0 | `053f91f6e8eca7344c64d637cf8f9b612ddd043995b8001cc14e5c84e99af892` |
| sensor / 03 | 신규8·업데이트4·삭제0 | `5548a851c26ee9e6c29a7e51b7c9fa8365ea103d9db04e7fe968e135c0d4dc65` |
| attacker / 02 | jq 신규·libjq1 업데이트·삭제0 | `2bf13de3aa66086aad27c2386986d22c501a9a24d3d68ba999e59c2866871a76` |

원문은 `runtime/vmware-web-2026-11-24/{role}-packages-final-collect.json`이며, 각 원문 안에 root-private APPLY/plan/전후 dpkg 출력의 경로·hash가 연결돼 있다. 공개 summary는 선택한11패키지 버전과 **실제 변경한 package의 before/after**만 포함하고 전체 기존 설치 목록이나 인증 프롬프트를 복제하지 않는다. 새 GTK/X11 라이브러리·아이콘 dependency가 포함되며 full desktop/디스플레이 매니저 설치로 부풀리지 않는다. Kali의 DNS 도구는 실제 설치된 provider `bind9-dnsutils 1:9.20.23-1`를 사용했다.

## 실패·정리 이력과 한계

Sensor의 오래된 metadata update가 apt-list lock을 보유한 최초 계획과, 이후 unattended-upgrade PID66173의 frontend lock으로 거절된 attempt02를 성공으로 바꾸지 않았다. 후자의 SIGTERM 요청은 package inventory 불변이었으나45초 내 종료하지 않아 **BLOCKED**였고, 같은 PID/start identity·metadata 분석·자식 없음·기존 정지 요청을 확인한 후 SIGINT 종료와3개 lock 해제·dpkg inventory 불변·감사 빈값을 별도 검증했다. Lock 파일 삭제나 SIGKILL로 해결한 것으로 기록하지 않는다.

Sensor 두 APT timer의 최초 ActiveState=active / UnitFileState=enabled와 최종 관측값이 일치하고 `timers-restored.json`의 before/after도 같다. 추가로 회수한 최초 stale-update 원문은 PID23481의 `apt-get -qq -y update`, 경과577770.11초, SIGINT1회, 프로세스 종료·list lock 해제·동일 dpkg inventory SHA·감사 빈값을 직접 기록한다. 이 최초 updater에는 method 자식 프로세스6개가 있었으며, 후속 PID66173의 **자식 없는 metadata 분석**과 혼동하지 않는다.

추가 회수 원문 `runtime/vmware-web-2026-11-24/sensor-maintenance-records.json` SHA는 `d82f9f2739832e50524206ba3371c24fb2b223927e89e756ce9a7a8a1e147d28`이다. 그 안의 최초 결과 SHA `fb0d7386265f805dae1e7aa1790e2fa25dbbd1d338e85c5e531115e0ddf94b03`, timer 복원 결과 SHA `f7b95a4fe59e774a8e40e9f9bfdebfe8890ef73cfdb210ac3e645fe119be570a`를 summary에 연결했다. 상세는 [편의 패키지 실행 기록](../../docs/04-deployment/CONVENIENCE_PACKAGES_EXECUTION_2026-11-24.md)을 따른다.

설치 스크립트는 재부팅·전체 업그레이드·autoremove·광범위 sudo 변경을 실행하지 않았다. 재부팅 복구·UI 통합·runtime binary 버전·passive capture·탐지·Wazuh 전체 전달·E2E는 이 증거의 PASS 범위가 아니다. **IMPLEMENTATION IN PROGRESS**와 미검증 의존 gate를 유지한다.
