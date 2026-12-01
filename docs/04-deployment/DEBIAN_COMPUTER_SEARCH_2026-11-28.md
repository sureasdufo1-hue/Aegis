# Debian 대상의 컴퓨터 유즈 검색

사용자의 직접 검색 지시에 따라 Windows Computer Use skill의 `node_repl + @oai/sky`로 Docker Desktop·VMware Workstation 화면을 확인했다. [이전 CLI/원천 조사](DEBIAN_CURRENT_IDENTITY_EXECUTION_2026-11-27.md)와 날짜·조회 방식을 구분한다.

## Phase Result

Phase: GUI를 통한 현재 Debian 대상 탐색  
Status: BLOCKED — 원 asset와 현재 실행 대상의 동일성 미확인. 현재 OpenSSL 버전/관측 시각은 null이며 영향은 NOT_VERIFIED.

### Completed / Runtime Values

- Docker Desktop에서 Only show running containers 필터를 해제하고 `debian`, `brief`를 각각 검색했다. 둘 다 **No containers found**를 직접 확인했다. 이는 해당 UI의 이름/이미지 검색 결과이며 역사 대상의 삭제를 입증하지 않는다.
- Images에서 `bookworm`을 검색해 `node:22-bookworm-slim`(e9f565d32859), `python:3.12-slim-bookworm`(935c3c5b1235)을 확인했다. 두 이미지 모두 **Unused**였다. 이미지 존재를 원 자산 신원이나 현재 실행 라이브러리의 증거로 사용하지 않았다.
- 실행 목록의 soc-lab-approved 그룹을 펼쳐 기존 Wazuh dashboard/manager/indexer3개와 각각4.14.7을 확인했다. 이 컨테이너의 라이브러리를 Debian 자산 값으로 대체하지 않았다.
- VMware 라이브러리의 기존9개 이름에 해당 Debian 이름이 없었다. soc-victim 요약은 **Powered off**였다. Guest OS나 장비 신원을 이름만으로 판정하지 않았고 전원을 켜지 않았다.
- 별도의 제한된 역사 실행기 탐색에서도 원 target ID/endpoint를 얻지 못했다. 생산자 저장소는 Git 이력이 없고, 다른 collector4/106패키지 사례를 원 collector2/105패키지 사례에 연결하지 않았다.

### Changes / Issues

Docker Desktop과 VMware의 기존 GUI를 열었다. Docker GUI를 여는 과정에서 **Engine starting → Engine running**이 관측됐고 기존 Wazuh 컨테이너들의 새 시작 시각도 표시됐다. 따라서 이번 작업을 엔진 기동이 전혀 없었던 조회로 기록하지 않는다. 컨테이너별 Start/Stop/Restart, 이미지 Run·Update·Delete는 누르지 않았으며 VM 전원/설정·패키지/모델/고정 버전은 변경하지 않았다.

검색 후 Docker의 검색어와 Images 검색어를 비우고 running-only 필터/그룹 접힘을 원래 상태로 복구했다. 새 app GUI는 열어 두었다. 기존 제품 코드·자산 등록·원 source·AI/검토·이전 FAIL·정식 gate는 유지했다.

### Tests / Evidence

제품 코드를 변경하지 않아 영향 시험을 다시 실행하지 않았다. 실제 창의 AX/스크린샷으로 위 결과를 관측했다. 도구의 늦은 창 표시·겹침/좌표 오류는 새 창/화면을 다시 관측해 복구했으며 다른 앱에 입력하지 않았다. [EV-INTEL-012](../../evidence/EV-INTEL-012/metadata.md)에 한정 요약과 Docker 화면을 보존한다. 원 AX·VMware 화면·상세 receipt는 private `runtime/debian-computer-search-2026-11-28/`에 둔다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음; 기존 다수 변경 유지  
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate / Next Phase

Gate: 현재 Debian 대상 신원·loaded OpenSSL 관측  
Result: BLOCKED. GUI 검색으로도 동일 대상을 식별하지 못했으므로 현재 버전·시각을 만들지 않는다. 과거 inventory는 기존 미확인 출처의 보존 자료로 유지하며 현재 관측 근거와 혼합하지 않는다. 동일 대상이 식별되는 근거가 확보되면 해당 대상에만 읽기 전용 조회를 이어간다.
