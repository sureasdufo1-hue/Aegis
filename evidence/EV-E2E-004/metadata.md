# EV-E2E-004 — 정비 후 한정 재현과 ONLINE 운영 복원

Evidence ID: EV-E2E-004  
Requirement: AGENTS.md7·9·14·17·18·28; 승인된 운영 검증의 복구·CA·재기동 후 증거 사슬  
Design: 승인 ADR-013·ADR-014, VMware 네 역할·세 zone·Default Deny·무L3 passive sensor와 고정 버전  
Implementation Phase: 운영 검증 재개와 아래 세 사례의 종료 상태. 전체 Phase27/Release 인수 아님  
Test: Sensor PRE/POST 비교, 세 fresh 원본의 PCAP/EVE/native Snort, POS1+DIAG3 동일 SIEM 문서, 네 HTTPS·최종 상태·소유 터널 종료  
Scenario: 승인10.77.20.20→10.77.30.20의 SYN2·SYN3·ICMP3; 공개 대상 공격 없음  
Timestamp: 각 원본 UTC를 각 JSON과 source-index에 보존. 최종 소유 터널 종료 관측2026-11-24T15:32:36.961703Z; KST는2026-11-25  
Component: Suricata8.0.6/AF_PACKET, Snort3.12.2.0/libDAQ3.0.27/offline, Wazuh4.14.7  
Expected: Sensor CA·설정·자동 시작 보존, 선택 EVE와 Snort0/1/3, 동일 양성·진단4문서, ONLINE·정기 작업·관리 연결 복원  
Actual: 명시한 결과를 실제 원본·전체 해시·마지막 서비스/프로세스 관측으로 연결하고, 소유 PID24572·22122/22125/22126 listener 부재를 확인  
Result: **PASS — 이 재개 단위의 명시한 시험·운영 복원 범위**  
PCAP: [EV-PCAP-004](../EV-PCAP-004/metadata.md)의 원본6개2990B; checksum 보정·재주입·카빙으로 원본을 대체하지 않음  
Rule: Suricata9000005/rev1·9000020/rev2, Snort9100023/rev1·9100001/rev2, Wazuh100101·100121. 이번 종료 작업에서 규칙 변경 없음  
Incident / Verdict: 승인 시험 BENIGN. 정상 ICMP는 정보 이벤트이며 침해 성공·악성 행위자 주장 없음  
ATT&CK: 관측 SYN 서비스 탐색만 T1046/Discovery; 정상 ICMP 매핑 없음  
Git Commit: main 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d; 새 stage/commit/push 없음

[closure-proof.json](closure-proof.json)은 실제 별도 관측의 선택 요약이다. 원시 명령 실행 기록으로 가장하지 않으며 [source-index](source-index.json)의 원본 bytes·SHA와 다음 자료를 연결한다.

- [Sensor 실제 재부팅 비교](sensor-reboot-comparison.json)와 [CA 적용 후 새 사본·부팅 사슬](sensor-reboot-chain.json). 새 archive는27critical/32persistent-network member만 검증했으며 전체 VM 또는 새 archive의 별도 복원 시험이 아니다.
- [Agent CA·native trust](../EV-WAZUH-005/metadata.md), [세 fresh EVE](../EV-SURI-004/metadata.md), [같은 원본의 실제 Snort](../EV-SNORT-004/metadata.md), [같은4건 SIEM 검색 API](../EV-SIEM-003/metadata.md).
- [네 새 HTTPS와 적용 proof](online-mode-proof.json), [최종 guest 상태](final-guest-observations.json), [native Agent·선택 잔류 프로세스 관측](native-process-observations.json), [소유 터널 종료](owned-tunnel-cleanup.json), [호스트 최종 관측](host-observation.json).

## Phase Result

Phase: Agent CA·Sensor 새 부팅·한정 탐지 재현 및 종료 운영 복원

Status: PASS — 위 범위. **전체 GATE-E2E-01/GATE-PORTFOLIO-01/Final Release는 BLOCKED**.

### Completed

두 Agent CA 적용·신뢰는005, Sensor 새 boot와 config/package/network 비교는 본 증거에 연결했다. 세 fresh live 입력의 EVE·같은 PCAP native 결과0/1/3과 POS1+DIAG3의 실제 문서4개를 연결했다. Gateway/Sensor ONLINE generation11/finalized/unarmed·네 HTTPS200/TLS0, 네 APT timer쌍 enabled/active/waiting, Sensor 무L3/forwarding0, 두 실제 Agent daemon과 이번 소유 터널 종료를 확인했다.

### Runtime Values

Sensor 최종 boot a736428e-4bc6-4b38-9529-8f357b86fb79, Suricata PID1312/start1872·ens38. 최종 실제 Agentd/logcollector는 Sensor1469/1578, Victim3076/3104이며 MainPID0과 별도로 native exe/PID/start/cgroup을 확인했다. 호스트 네 승인 VM은 각4096MiB/2vCPU, canonical Wazuh3개는 기존 ID/image/mount/port/restart policy와 일치했다. 별도 기존 다섯 번째 VM은 관측만 했으며 승인 역할로 편입하지 않았다.

### Tests

각 source SHA·완전한 helper 수신·원문 JSON 일치, 최종 서비스/정기 작업·mode proof/finalizer·native daemon 두 snapshot·소유 listener 부재를 검증했다. Ctrl-C의 SSH exit1은 소유 세션 종료 결과이며 guest 서비스 실패가 아니다. 원래 Sensor disabled/inactive FAIL과55.45초 readiness BLOCKED를 소급 PASS로 바꾸지 않는다.

### Evidence

위 파일과 [manifest](artifact-manifest.json), [최신 실행서](../../docs/04-deployment/OPERATIONS_VALIDATION_POSTBOOT_EXECUTION_2026-11-24.md). 기존 [cold 사본](../EV-HOST-016/metadata.md)·[선택 복원](../EV-HOST-017/metadata.md)·[Manager 한정 복원](../EV-HOST-018/metadata.md)은 해당 과거 인수 범위로 유지한다.

### Issues

새4건의 browser rendering은 세션 만료로 사용자 로그인 대기다. 검색 API 성공을 UI 성공으로 바꾸지 않는다. Victim CA 적용 뒤 추가 정상 reboot, 새 Agent 등록, 전체 OS/VM 복원, 일반 무손실·전체 catalogue·전체 E2E는 이 증거에서 인수하지 않는다. 음성 EVE0을 전체 Manager/Indexer0으로 확대하지 않는다. native 잔류 부재는 명시한 executable/process 필터와 두 관측 순간뿐이다.

C:/I:는 기존에 확인한 동일 물리 디스크다. full-restore job의 C29GiB 조건을 낮추거나 이 종료 작업에서 새 전체 복원 작업을 입장시키지 않았다. [저장소 지침](../../docs/04-deployment/WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)을 유지한다.

### Changes

검토된 기존 ONLINE owned 정책과 persistent 차분을 적용하고 새 proof로 finalize했다. 이번 소유 터널만 종료했다. 복구 사본·다른 VM/프로세스·아키텍처·주소·고정 버전은 변경하지 않았다.

Git의 core.autocrlf=true를 관측해 새로 봉인한13개 증거 폴더만 .gitattributes의 -text로 지정했다. 증거 bytes는 바꾸지 않았고 git check-attr에서 text:unset을 확인했다. 다른 소스·README의 attribute는 unspecified로 유지했다.

### Git

Branch: main. Commit: 새 commit 없음. SHA: 위 기존 HEAD는 이 작업의 새 commit이 아니다.

### Gate

Result: PASS — 정비 후 세 사례 재현·선택 서비스 지속성과 종료 운영 상태. 전역 gate는 별도 요구·시나리오 커버리지 인수가 필요하다.

### Next Phase

실제 gate 추적표를 정리하고 웹·인증 사례, 최소 AI 안전경계와 독립 평가를 진행한다. 새 browser 인수는 로그인 이후 별도 증거로 남긴다.
