# 모델 캐시 SSD/NVMe 이전 가능 여부 — 2026-11-30

**별도 SSD/NVMe 이전 및 그에 따른 냉기동 재검증: BLOCKED.** 현재 Windows에 연결돼 사용 가능한 대상 장치가 없다. 저장소 조회는 실제 명령 출력으로 확인했으며, 이전 성능 FAIL을 변경하지 않았다. 근거는 `evidence/EV-AI-STORAGE-001/`에 결속한다.

## 실제 조회

`Get-PhysicalDisk`, `Get-Disk`, `Win32_DiskDrive`, `Get-Partition`, `Get-Volume`, 현재 연결된 DiskDrive PnP 장치를 대조했다.

| 대상 | 실제 값 | 결정 |
|---|---|---|
| 물리 디스크 0 | HGST HUS722T2TALA604, SATA HDD, 약 2TB, Online | SSD/NVMe 아님 |
| C: | Disk 0 / Partition 3, NTFS | 기존 HDD 볼륨 |
| I: | Disk 0 / Partition 5, NTFS | C:와 같은 HDD; 별도 장치 대체 불가 |
| 디스크 1 | AMI Virtual HDisk0 USB Device, No Media, offline, 용량 0 | 사용할 미디어 없음; backing media가 SSD인지 추정하지 않음 |
| E: | Removable, 파일 시스템 Unknown, 용량 0 | 사용 가능한 캐시 볼륨 아님; 디스크 1과의 매핑은 미확인 |
| F: / G: | CD-ROM, 용량 0 | 캐시 대상 아님 |
| 별도 사용 가능 SSD/NVMe | 조회된 대상 0개 | 이전·새 냉기동 측정 미실행 |

장치가 현재 연결돼 사용 가능한지 확인한 결과이며, 미연결 장치 보유 여부나 추가 슬롯 유무까지 판단한 것은 아니다. 초기화·포맷·온라인 전환·드라이브 문자 변경은 수행하지 않았다.

## 유지한 상태

원본 캐시는 `C:/Users/user/.ollama/models`에 보존했다. 이전 조건이 성립하지 않아 이번에는 복구 사본 생성이나 캐시 복사·경로 변경을 하지 않았다. 현재 모델 파일 크기 4,683,073,952 bytes와 기존 운영 시작 시점의 전체 SHA 확인 receipt를 대조했다. 이번 조회에서 4.68GB를 다시 읽어 새 SHA 검증을 했다고 주장하지 않는다.

승인된 모델 SHA: `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730`.

Gateway TLS health200, 기존 ELK/Wazuh 6개 컨테이너 실행·OOM 없음, VMware VM 프로세스 4개를 확인했다. 운영 모델 수명의 요청 수는 여전히 0이며 새 추론·preload는 하지 않았다. 기존 구조·모델·고정 버전·볼륨·실행 설정·16:03:12 KST ELK 종료 시각을 유지했다. 이전 52.32초·15초 목표 FAIL은 과거 측정으로 보존하며 이번 재측정 값으로 부르지 않는다. 공식 gate 레지스트리는 변경하지 않았다.

## 재개 조건과 이전 순서

1. 별도 SSD/NVMe를 연결한 뒤 디스크 번호·미디어 유형·온라인 상태·마운트 경로·여유 공간을 다시 실측한다. 같은 HDD의 새 파티션은 대상으로 채택하지 않는다.
2. 현재 캐시·설정·경로 바인딩의 복구 사본과 manifest를 확보하고 원본은 유지한다. 캐시 총량과 대상 공간을 확인한 후 blob과 manifest를 복사한다.
3. 대상 파일 전체 SHA·크기·manifest를 승인 lock 및 원본과 대조한다. 새 cache root의 신뢰된 실행 바인딩과 실제 대상 볼륨 여유 공간 확인을 함께 반영한다. 모델·런타임·문맥·서비스 메모리 설정은 유지한다.
4. 기존 종료 신호 경로로 소유 Gateway/모델 수명만 정리하고 자식·리스너 종료를 확인한 뒤, 대상 경로에서 신원 검증을 거쳐 기동한다. ELK/Wazuh·VM 부하는 유지한다.
5. 같은 요청 바이트·resident model 0·60초 자동 unload 조건으로 최소 두 번 측정한다. 전체 왕복·native load·prompt·RAM·물리 I/O·부하 상태를 구분하고 OS 캐시 통제 한계를 기록한다. 실측 전에는 이전·성능 PASS를 선언하지 않는다.

이번 단계는 읽기 전용 가능 여부 확인과 기록만 수행했으므로 새 애플리케이션 회귀 검사는 추가하지 않았다. 연결 가능한 대상이 확인되면 이 순서부터 재개한다.
