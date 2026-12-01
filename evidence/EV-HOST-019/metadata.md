# EV-HOST-019 — 현재 Windows·VMware·WSL2·Docker와 관리 경로

Evidence ID: EV-HOST-019  
Requirement: AGENTS.md4·8·9·14·17·18의 기존 승인 Lab 운영 준비와 실제 관리 노출  
Design: 승인 ADR-013·ADR-014; 기존 네 역할·세 zone·고정 버전·Wazuh single-node  
Implementation Phase: 기존 운영 환경의 Host readiness 근거 정리. 재설치·새 VM 배치 아님  
Test: native Windows 제품 metadata, WSL version/list, 명시 desktop-linux Docker context/info/version, 현재 네 VM·canonical3 snapshot, Windows 양 store IP/route·실제 listener  
Scenario: CURRENT_EXISTING_APPROVED_LAB_HOST_READINESS_METADATA_ONLY  
Timestamp: source별 실제 수집 시각과 native stdout 파일 시각은 각 JSON에 보존. Windows 관리 관측2026-11-24T16:04:05.1637944Z  
Component: Windows host·VMware Workstation·Docker Desktop/WSL2·기존 승인4VM·canonical Wazuh3  
Expected: 승인 플랫폼·기존 VM 실행/구성·local Linux Docker/WSL2·정확한 관리 IP/route·지정 서비스 노출  
Actual: native metadata와 현재 snapshot·양 store IP/route·listener를 대조. 별도 최초 docker info20초 timeout은 보존하고 명시 context의 새 읽기 전용 관측으로 후속 검증  
Result: **PASS — 기존 승인 환경의 아래 준비·바인딩 최소 조건**  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 이 증거는 패킷·IDS·SIEM·실제 침해를 인수하지 않음  
Git Commit: main 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d; 새 commit 없음

[platform-observation.json](platform-observation.json)은 실제 native 관측 원문 JSON이다. Windows11 Education/10.0.26100, Workstation17.5.2 build23775571, Docker Desktop4.96.3.244472, Docker client/server29.9.2/Linux/API1.56과 명시한 local npipe·WSL2 kernel을 기록했다. 버전은 관측값이며 최신 공식판이라고 주장하거나 자동 업그레이드하지 않는다. 일부 지역화된 버전 설명은 최초 native 출력의 replacement character를 그대로 보존하며 원문을 추정 복원하지 않는다. WSL2 판정은 모호하지 않은 docker-desktop Running/version2 행과 실제 Docker kernel/context에 근거한다.

[host-snapshot.json](host-snapshot.json)은 기존 frozen collector의 실제 원본이다. 네 승인 VM은 각4096MiB/2vCPU이며 선택 NIC/MAC/segment·canonical3의 ID/image/mount/port/restart policy가 기존 기준과 같다. 별도 기존 VM1개는 관측만 했고 승인 배치로 편입하거나 기동/종료하지 않았다. 컨테이너는 running을 확인했으며 미관측 healthcheck 상태를 만들어내지 않았다.

[host-network.json](host-network.json)의 ActiveStore/PersistentStore에는 유일한10.77.10.10/24/if10, 두 canonical 경로의 next hop10.77.10.1/metric50가 있다. 실제 Windows listener는443/1514/1515가10.77.10.10,55000/9200이127.0.0.1이다. 이 조회에서 IP·route·방화벽·VMnet 설정을 변경하지 않았다.

## Phase Result

Phase: 현재 기존 Lab의 Host 최소 운영 준비·관리 바인딩

Status: PASS — 위 관측 범위. 전체 프로젝트·최종 Release는 BLOCKED.

### Completed

native OS/제품·WSL2·local Docker engine과 기존 승인 VM/stack·관리 주소/route·실제 listener를 연결했다. `docker info` 최초20초 timeout과 원본을 보존했다. 후속 명시 context 조회는 성공했지만 context 선택이 timeout의 원인이었다고 단정하지 않는다.

### Runtime Values

버전과 실제 용량/RAM 표본은 각 JSON을 따른다. C:/I:는 이전에 확인한 동일 물리 디스크이며 독립 DR가 아니다. full-restore C29GiB guard를 낮추거나 새로운 전체 복원·모델·VM·대형 workload를 입장시키지 않았다.

### Tests

collector 원문 SHA/length·native exit0·명시local npipe/WSL2·네 VM와canonical stack 동일성·두 PolicyStore의 정확한 IP/route·실제 listener를 검증했다. 기존 동작 환경의 준비 인수이지 모든 미래 작업의 자원 보장은 아니다.

### Evidence

위 세 실제 JSON과 [source-index](source-index.json), [manifest](artifact-manifest.json). 복구·재부팅·최종 guest 상태는 [EV-E2E-004](../EV-E2E-004/metadata.md)의 별도 범위다.

### Issues

guest OS drift와 다른 시나리오·성능·모델 자원은 별도 검증 대상이다. 이 기록을 모든 traffic의 무손실·≤1ms 또는 IDS/SIEM 인수로 확대하지 않는다. 최초 collector timeout은 후속 성공으로 지우지 않았다.

### Changes / Git

읽기 전용 수집·선택 증거 작성만 수행했다. service/VM/container/policy/IP/route/upgrade 변경 및 stage/commit/push 없음.

### Gate

GATE-HOST-01 최소 조건의 근거. 전체 release 판정은 실제 gate registry의 미인수 조건과 분리한다.

### Next Phase

canonical 방화벽·동일 패킷·IDS/EVE/Snort·Wazuh의 별도 실제 근거를 gate별 연결한다.
